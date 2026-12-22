import { z } from 'zod';
import { applyTenantOrOrgFilter, resolveActiveOrgId } from '../../src/lib/serverSecurity';
import { DEFAULT_PROTECTED_ASSETS, checkProtectedAsset } from '../lib/cidr';
import { LlmGateway } from './gateway';
import {
  type ClaimValidationSummary,
  type EvidenceRow,
  type StructuredClaim,
  validateClaims,
} from './validator';

export const InvestigatorClaimSchema = z.object({
  text: z.string().min(1).max(240),
  eventIds: z.array(z.string().min(1)).min(1).max(10),
  referencedIp: z.string().max(64).nullable().optional(),
  referencedPort: z.number().int().min(0).max(65535).nullable().optional(),
  referencedProtocol: z.string().max(16).nullable().optional(),
});

export const InvestigatorReportSchema = z.object({
  verdict: z.enum(['ESCALATE', 'NEEDS_HUMAN_REVIEW', 'LIKELY_BENIGN']),
  confidence: z.number().min(0).max(1),
  summary: z.string().min(1).max(1500),
  claims: z.array(InvestigatorClaimSchema).min(1).max(8),
});

export interface InvestigationResult {
  verdict: 'ESCALATE' | 'NEEDS_HUMAN_REVIEW' | 'LIKELY_BENIGN';
  confidence: number;
  summary: string;
  claims: ClaimValidationSummary['allClaims'];
  verified_claims: ClaimValidationSummary['verifiedClaims'];
  unverified_claims: ClaimValidationSummary['unverifiedClaims'];
  verification_rate: number;
  evidence_event_ids: string[];
  asset_criticality: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  ioc_hit_count: number;
  degraded: boolean;
}

export async function gatherTenantEvidence(params: {
  alert: Record<string, any>;
  tenantId?: string | null;
  supabaseClient?: any;
  maxEvents?: number;
}): Promise<{
  evidenceRows: EvidenceRow[];
  iocMatches: any[];
  assetCriticality: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  protectedMatch: boolean;
}> {
  const { alert, tenantId, supabaseClient, maxEvents = 15 } = params;
  const alertIp = String(alert.ip || alert.source_ip || '').trim();
  const alertId = String(alert.id || `alert-${Date.now()}`);
  const evidenceRows: EvidenceRow[] = [
    {
      id: alertId,
      owner_id: tenantId ?? null,
      source_ip: alertIp || null,
      destination_ip: alert.dest_ip || alert.destination_ip || null,
      ip: alertIp || null,
      source_port: alert.source_port ?? null,
      destination_port: alert.destination_port ?? null,
      protocol: alert.protocol || null,
      severity: alert.severity || null,
      event: alert.event || null,
    },
  ];
  const iocMatches: any[] = [];

  if (supabaseClient && alertIp) {
    try {
      const orgId = tenantId ? await resolveActiveOrgId(supabaseClient, tenantId) : null;
      let evQ = supabaseClient
        .from('network_events')
        .select('id, owner_id, source_ip, destination_ip, source_port, destination_port, protocol, event_type, timestamp')
        .or(`source_ip.eq.${alertIp},destination_ip.eq.${alertIp}`)
        .order('timestamp', { ascending: false })
        .limit(maxEvents);
      evQ = applyTenantOrOrgFilter(evQ, tenantId, orgId);

      let tiQ = supabaseClient
        .from('threat_indicators')
        .select('origin, indicator, risk_score, risk_label, attack_type')
        .or(`origin.eq.${alertIp},indicator.eq.${alertIp}`)
        .limit(5);
      tiQ = applyTenantOrOrgFilter(tiQ, tenantId, orgId);

      const [evRes, tiRes] = await Promise.all([evQ, tiQ]);
      if (Array.isArray(evRes?.data)) {
        for (const row of evRes.data) {
          if (row?.id && !evidenceRows.some((e) => e.id === String(row.id))) {
            evidenceRows.push(row);
          }
        }
      }
      if (Array.isArray(tiRes?.data)) {
        iocMatches.push(...tiRes.data);
      }
    } catch {
      // Non-fatal fallback to alert row evidence
    }
  }

  const assetStr = String(alert.asset || alert.destination_ip || '').toLowerCase();
  const isProtected = checkProtectedAsset(alertIp || assetStr, DEFAULT_PROTECTED_ASSETS).protected;
  const assetCriticality: 'CRITICAL' | 'HIGH' | 'MEDIUM' =
    isProtected || ['db-cluster', 'auth-gateway', 'core-router', 'dc-'].some((k) => assetStr.includes(k))
      ? 'CRITICAL'
      : String(alert.severity || '').toUpperCase() === 'HIGH'
        ? 'HIGH'
        : 'MEDIUM';

  return {
    evidenceRows,
    iocMatches,
    assetCriticality,
    protectedMatch: isProtected,
  };
}

export async function runGroundedInvestigation(params: {
  alert: Record<string, any>;
  tenantId?: string | null;
  supabaseClient?: any;
  gateway: LlmGateway;
  similarCases?: any[];
  sendRawIdentifiers?: boolean;
}): Promise<InvestigationResult> {
  const { alert, tenantId, supabaseClient, gateway, similarCases = [], sendRawIdentifiers = false } = params;

  const gathered = await gatherTenantEvidence({
    alert,
    tenantId,
    supabaseClient,
    maxEvents: 15,
  });

  const primaryId = gathered.evidenceRows[0].id;
  const alertIp = String(alert.ip || alert.source_ip || '').trim() || null;

  const buildDeterministicFallback = (): z.infer<typeof InvestigatorReportSchema> => {
    const claims: StructuredClaim[] = [
      {
        text: `${String(alert.severity || 'MEDIUM').toUpperCase()} alert "${alert.event || 'Security Event'}" recorded on asset ${alert.asset || 'internal-asset'}.`,
        eventIds: [primaryId],
        referencedIp: alertIp,
        referencedProtocol: alert.protocol ? String(alert.protocol) : null,
      },
    ];
    if (gathered.evidenceRows.length > 1) {
      claims.push({
        text: `${gathered.evidenceRows.length - 1} correlated network event(s) observed for this entity.`,
        eventIds: gathered.evidenceRows.slice(1, 4).map((r) => String(r.id)),
        referencedIp: alertIp,
      });
    }
    const verdict =
      gathered.iocMatches.length > 0 || String(alert.severity || '').toUpperCase() === 'CRITICAL'
        ? 'ESCALATE'
        : 'NEEDS_HUMAN_REVIEW';
    return {
      verdict,
      confidence: gathered.iocMatches.length > 0 ? 0.88 : 0.72,
      summary: `Evidence-grounded assessment across ${gathered.evidenceRows.length} event(s), ${gathered.iocMatches.length} IOC match(es), asset criticality=${gathered.assetCriticality}.`,
      claims: claims as any,
    };
  };

  const gwRes = await gateway.generateStructured({
    task: 'grounded-investigator',
    instruction:
      'You are an evidence-grounded SOC investigator. Every claim in `claims` MUST cite exact `eventIds` from the provided evidence_rows and only state IPs/ports/protocols present in those rows. Return strict JSON: {"verdict":"ESCALATE|NEEDS_HUMAN_REVIEW|LIKELY_BENIGN","confidence":0.0-1.0,"summary":"...","claims":[{"text":"...","eventIds":["..."],"referencedIp":"...","referencedPort":null,"referencedProtocol":null}]}',
    untrustedData: {
      alert,
      evidence_rows: gathered.evidenceRows,
      ioc_matches: gathered.iocMatches,
      asset_criticality: gathered.assetCriticality,
      similar_cases: similarCases.slice(0, 3),
    },
    schema: InvestigatorReportSchema,
    fallback: buildDeterministicFallback,
    tenantId,
    sendRawIdentifiers,
    jsonMode: true,
    maxOutputTokens: 700,
  });

  const validated = validateClaims(gwRes.data.claims, gathered.evidenceRows, tenantId);

  return {
    verdict: gwRes.data.verdict,
    confidence: gwRes.data.confidence,
    summary: gwRes.data.summary,
    claims: validated.allClaims,
    verified_claims: validated.verifiedClaims,
    unverified_claims: validated.unverifiedClaims,
    verification_rate: validated.verificationRate,
    evidence_event_ids: gathered.evidenceRows.map((r) => r.id),
    asset_criticality: gathered.assetCriticality,
    ioc_hit_count: gathered.iocMatches.length,
    degraded: gwRes.degraded,
  };
}
