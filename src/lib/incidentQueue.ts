import { AnomalyEvent, SeverityLevel } from '../types';

export interface VerdictClaimSummary {
  text: string;
  eventIds: string[];
  reason?: string;
}

export interface IncidentVerdictCardData {
  verdict: string;
  confidencePct: number;
  verifiedEvidence: VerdictClaimSummary[];
  unverifiedClaims: VerdictClaimSummary[];
  verificationRate: number | null;
}

export interface IncidentQueueGroup {
  id: string;
  entity: string;
  windowStartIso: string;
  windowEndIso: string;
  severity: SeverityLevel;
  priorityScore: number;
  alertCount: number;
  alerts: AnomalyEvent[];
  leadAlert: AnomalyEvent;
  verdictCard: IncidentVerdictCardData;
}

const SEVERITY_RANK: Record<SeverityLevel, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

function parseTs(ts?: string | null): number {
  if (!ts) return 0;
  const ms = Date.parse(ts);
  return Number.isNaN(ms) ? 0 : ms;
}

function extractVerdictCard(alerts: AnomalyEvent[], lead: AnomalyEvent): IncidentVerdictCardData {
  const withDebate = alerts.find((a) => Boolean(a.triage_debate)) ?? lead;
  const debate: any = withDebate?.triage_debate;

  if (!debate) {
    return {
      verdict:
        lead.severity === 'CRITICAL' || lead.severity === 'HIGH'
          ? 'NEEDS_HUMAN_REVIEW'
          : 'PENDING_AI_TRIAGE',
      confidencePct: Math.round(lead.confidence || 0),
      verifiedEvidence: [
        {
          text: `${lead.severity} alert "${lead.event}" on ${lead.asset || lead.ip}`,
          eventIds: [lead.id],
        },
      ],
      unverifiedClaims: [],
      verificationRate: null,
    };
  }

  const rawConf = Number(debate.arbiter?.calibrated_confidence ?? (lead.confidence || 0) / 100);
  const confidencePct = rawConf <= 1 ? Math.round(rawConf * 100) : Math.round(rawConf);

  const allClaims: any[] = Array.isArray(debate.claims) ? debate.claims : [];
  const verifiedRaw: any[] = Array.isArray(debate.verified_claims)
    ? debate.verified_claims
    : allClaims.filter((c) => c?.verified === true);
  const unverifiedRaw: any[] = Array.isArray(debate.unverified_claims)
    ? debate.unverified_claims
    : allClaims.filter((c) => c?.verified === false);

  const mapClaim = (c: any): VerdictClaimSummary => ({
    text: String(c?.text || 'Claim'),
    eventIds: Array.isArray(c?.eventIds) ? c.eventIds.map(String) : [],
    ...(c?.reason ? { reason: String(c.reason) } : {}),
  });

  return {
    verdict: String(debate.arbiter?.final_verdict || 'NEEDS_HUMAN_REVIEW'),
    confidencePct,
    verifiedEvidence: verifiedRaw.map(mapClaim),
    unverifiedClaims: unverifiedRaw.map(mapClaim),
    verificationRate:
      typeof debate.verification_rate === 'number' ? debate.verification_rate : null,
  };
}

/**
 * Groups raw alerts into a ranked incident queue by (entity, time window).
 */
export function groupAlertsIntoIncidentQueue(
  alerts: AnomalyEvent[],
  windowMinutes = 15
): IncidentQueueGroup[] {
  if (!Array.isArray(alerts) || alerts.length === 0) return [];
  const windowMs = Math.max(1, windowMinutes) * 60_000;
  const buckets = new Map<string, AnomalyEvent[]>();

  for (const alert of alerts) {
    const entity = (alert.ip || alert.asset || 'unknown-entity').trim();
    const tsMs = parseTs(alert.timestamp);
    const bucketIdx = Math.floor(tsMs / windowMs);
    const key = `${entity}::${bucketIdx}`;
    const list = buckets.get(key) || [];
    list.push(alert);
    buckets.set(key, list);
  }

  const groups: IncidentQueueGroup[] = [];
  for (const [key, list] of buckets.entries()) {
    const sorted = [...list].sort((a, b) => {
      const sevDiff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
      if (sevDiff !== 0) return sevDiff;
      return parseTs(b.timestamp) - parseTs(a.timestamp);
    });
    const lead = sorted[0];
    const maxSev = lead.severity;
    const entity = (lead.ip || lead.asset || 'unknown-entity').trim();

    let minTs = Infinity;
    let maxTs = -Infinity;
    let maxConf = 0;
    for (const item of sorted) {
      const ms = parseTs(item.timestamp);
      if (ms > 0) {
        if (ms < minTs) minTs = ms;
        if (ms > maxTs) maxTs = ms;
      }
      if (item.confidence > maxConf) maxConf = item.confidence;
    }

    const priorityScore = Number(
      (
        (SEVERITY_RANK[maxSev] || 1) * 20 +
        Math.min(15, sorted.length * 3) +
        (maxConf / 100) * 10
      ).toFixed(1)
    );

    groups.push({
      id: key,
      entity,
      windowStartIso: Number.isFinite(minTs) ? new Date(minTs).toISOString() : lead.timestamp,
      windowEndIso: Number.isFinite(maxTs) ? new Date(maxTs).toISOString() : lead.timestamp,
      severity: maxSev,
      priorityScore,
      alertCount: sorted.length,
      alerts: sorted,
      leadAlert: lead,
      verdictCard: extractVerdictCard(sorted, lead),
    });
  }

  return groups.sort((a, b) => b.priorityScore - a.priorityScore);
}

export interface GroupedAlertRow {
  key: string;
  representative: AnomalyEvent;
  count: number;
  alertIds: string[];
  firstSeen: string;
  lastSeen: string;
}

/**
 * Collapses repeated occurrences of the same alert event (event, ip, asset,
 * ruleId/attackVector, severity, status) into a single row with a repeat count.
 */
export function groupRepeatedAlerts(alerts: AnomalyEvent[]): GroupedAlertRow[] {
  const byKey = new Map<string, AnomalyEvent[]>();
  for (const alt of alerts) {
    const sig = [
      String(alt.event || '').trim().toLowerCase(),
      String(alt.ip || '').trim(),
      String(alt.asset || '').trim().toLowerCase(),
      String(alt.ruleId || alt.attackVector || '').trim().toLowerCase(),
      String(alt.severity || '').trim(),
      String(alt.status || '').trim(),
    ].join('|');
    const bucket = byKey.get(sig) || [];
    bucket.push(alt);
    byKey.set(sig, bucket);
  }

  const rows: GroupedAlertRow[] = [];
  for (const [key, items] of byKey.entries()) {
    const sorted = [...items].sort((a, b) => parseTs(b.timestamp) - parseTs(a.timestamp));
    const rep = sorted[0];
    const oldest = sorted[sorted.length - 1];
    rows.push({
      key,
      representative: rep,
      count: sorted.length,
      alertIds: sorted.map((i) => i.id),
      firstSeen: oldest.timestamp,
      lastSeen: rep.timestamp,
    });
  }
  return rows;
}
