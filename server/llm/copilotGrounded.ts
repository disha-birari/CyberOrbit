import { z } from 'zod';
import { applyTenantOrOrgFilter, resolveActiveOrgId } from '../lib/serverSecurity';
import { LlmGateway } from './gateway';
import { type EvidenceRow, type ValidatedClaim, validateClaims } from './validator';

export const GroundedCopilotClaimSchema = z.object({
  text: z.string().min(1).max(300),
  eventIds: z.array(z.string().min(1)).min(1).max(10),
  referencedIp: z.string().max(64).nullable().optional(),
});

export const GroundedCopilotOutputSchema = z.object({
  answer: z.string().min(1).max(2500),
  claims: z.array(GroundedCopilotClaimSchema).min(1).max(8),
});

export interface GroundedCopilotResult {
  reply: string;
  grounded: true;
  insufficient_evidence: boolean;
  cited_event_ids: string[];
  verified_claims: ValidatedClaim[];
  unverified_claims: ValidatedClaim[];
  verification_rate: number;
  degraded: boolean;
  cached: boolean;
  redacted: boolean;
}

export async function gatherTenantCopilotEvidence(params: {
  tenantId?: string | null;
  supabaseClient?: any;
  context?: Record<string, any>;
  maxRows?: number;
}): Promise<EvidenceRow[]> {
  const { tenantId, supabaseClient, context, maxRows = 15 } = params;
  const rows: EvidenceRow[] = [];
  const seen = new Set<string>();

  const pushRow = (r: EvidenceRow) => {
    if (!r?.id || seen.has(String(r.id))) return;
    seen.add(String(r.id));
    rows.push({ ...r, id: String(r.id) });
  };

  if (supabaseClient) {
    try {
      const orgId = tenantId ? await resolveActiveOrgId(supabaseClient, tenantId) : null;
      let alQ = supabaseClient
        .from('alerts')
        .select('id, owner_id, org_id, ip, dest_ip, source_port, destination_port, protocol, severity, event, timestamp')
        .order('timestamp', { ascending: false })
        .limit(maxRows);
      alQ = applyTenantOrOrgFilter(alQ, tenantId, orgId);

      let evQ = supabaseClient
        .from('network_events')
        .select('id, owner_id, org_id, source_ip, destination_ip, source_port, destination_port, protocol, event_type, timestamp')
        .order('timestamp', { ascending: false })
        .limit(maxRows);
      evQ = applyTenantOrOrgFilter(evQ, tenantId, orgId);

      const [alRes, evRes] = await Promise.all([alQ, evQ]);
      if (Array.isArray(alRes?.data)) {
        for (const r of alRes.data) pushRow(r);
      }
      if (Array.isArray(evRes?.data)) {
        for (const r of evRes.data) pushRow(r);
      }
    } catch {
      // Non-fatal fallback
    }
  }

  // Only accept context-supplied evidence rows when no database client is configured (offline/test mode).
  // When Supabase is configured, cited evidence must come strictly from tenant-scoped DB queries.
  if (!supabaseClient) {
    const ctxRows = Array.isArray(context?.evidenceRows)
      ? context.evidenceRows
      : Array.isArray(context?.topAlerts)
        ? context.topAlerts
        : [];
    for (const item of ctxRows) {
      if (item && item.id) {
        if (tenantId && item.owner_id && String(item.owner_id) !== String(tenantId)) {
          continue;
        }
        pushRow({
          id: String(item.id),
          owner_id: item.owner_id ?? tenantId ?? null,
          source_ip: item.source_ip || item.ip || null,
          destination_ip: item.destination_ip || item.dest_ip || null,
          ip: item.ip || item.source_ip || null,
          destination_port: item.destination_port ?? null,
          protocol: item.protocol || null,
          severity: item.severity || null,
          event: item.event || item.event_type || null,
        });
      }
    }
  }

  return rows;
}

export async function runEvidenceGroundedCopilot(params: {
  message: string;
  tenantId?: string | null;
  supabaseClient?: any;
  gateway: LlmGateway;
  context?: Record<string, any>;
  history?: Array<{ sender: string; text: string }>;
  sendRawIdentifiers?: boolean;
}): Promise<GroundedCopilotResult> {
  const {
    message,
    tenantId,
    supabaseClient,
    gateway,
    context,
    history = [],
    sendRawIdentifiers = false,
  } = params;

  const orgId =
    supabaseClient && tenantId ? await resolveActiveOrgId(supabaseClient, tenantId) : null;
  const evidenceRows = await gatherTenantCopilotEvidence({
    tenantId,
    supabaseClient,
    context,
    maxRows: 15,
  });

  if (evidenceRows.length === 0) {
    return {
      reply:
        'Insufficient tenant evidence: no persisted alerts or network events were found in your tenant store to answer this query.',
      grounded: true,
      insufficient_evidence: true,
      cited_event_ids: [],
      verified_claims: [],
      unverified_claims: [],
      verification_rate: 1,
      degraded: false,
      cached: false,
      redacted: !sendRawIdentifiers,
    };
  }

  const buildDeterministicGrounded = (): z.infer<typeof GroundedCopilotOutputSchema> => {
    const top = evidenceRows.slice(0, 3);
    const claims = top.map((r) => ({
      text: `${r.severity || 'TELEMETRY'} ${r.event || r.event_type || 'event'} (${r.source_ip || r.ip || 'unknown-src'}) [event:${r.id}]`,
      eventIds: [r.id],
      referencedIp: r.source_ip || r.ip || null,
    }));
    const citedList = top.map((r) => r.id).join(', ');
    return {
      answer: `Based strictly on tenant evidence [${citedList}]: ${claims.map((c) => c.text).join('; ')}.`,
      claims,
    };
  };

  const gwRes = await gateway.generateStructured({
    task: 'copilot-grounded',
    instruction: [
      'You are Orbit AI, an evidence-grounded SOC Copilot. Answer ONLY from the tenant evidence rows provided.',
      'Do NOT engage in free-form chat or invent events, IPs, or facts not present in the evidence.',
      'Every claim MUST cite exact eventIds from the evidence.',
      'Return strict JSON: {"answer":"...","claims":[{"text":"...","eventIds":["..."],"referencedIp":"...|null"}]}',
    ].join(' '),
    untrustedData: {
      user_message: message.slice(0, 500),
      tenant_evidence: evidenceRows.slice(0, 12).map((r) => ({
        id: r.id,
        source_ip: r.source_ip || r.ip,
        destination_ip: r.destination_ip,
        destination_port: r.destination_port,
        protocol: r.protocol,
        severity: r.severity,
        event: r.event || r.event_type,
      })),
      untrusted_user_history: history.slice(-4).map((h) => ({
        sender: 'user',
        text: String(h?.text || '').slice(0, 300),
      })),
    },
    schema: GroundedCopilotOutputSchema,
    fallback: buildDeterministicGrounded,
    tenantId: tenantId ?? null,
    sendRawIdentifiers,
    temperature: 0.2,
    jsonMode: true,
  });

  const validation = validateClaims(gwRes.data.claims, evidenceRows, tenantId, orgId);
  const citedIds = Array.from(
    new Set(validation.verifiedClaims.flatMap((c) => c.resolvedEventIds))
  );

  // If the LLM only produced unverified/hallucinated claims, fall back to deterministic cited evidence
  if (validation.verifiedClaims.length === 0) {
    const det = buildDeterministicGrounded();
    const detVal = validateClaims(det.claims, evidenceRows, tenantId, orgId);
    const detIds = Array.from(new Set(detVal.verifiedClaims.flatMap((c) => c.resolvedEventIds)));
    return {
      reply: det.answer,
      grounded: true,
      insufficient_evidence: false,
      cited_event_ids: detIds,
      verified_claims: detVal.verifiedClaims,
      unverified_claims: validation.unverifiedClaims,
      verification_rate: validation.verificationRate,
      degraded: gwRes.degraded,
      cached: gwRes.cached,
      redacted: gwRes.redacted,
    };
  }

  const citationSuffix = citedIds.length > 0 ? ` [Cited events: ${citedIds.join(', ')}]` : '';
  const finalReply = gwRes.data.answer.includes(citedIds[0] || '')
    ? gwRes.data.answer
    : `${gwRes.data.answer}${citationSuffix}`;

  return {
    reply: finalReply,
    grounded: true,
    insufficient_evidence: false,
    cited_event_ids: citedIds,
    verified_claims: validation.verifiedClaims,
    unverified_claims: validation.unverifiedClaims,
    verification_rate: validation.verificationRate,
    degraded: gwRes.degraded,
    cached: gwRes.cached,
    redacted: gwRes.redacted,
  };
}
