import crypto from 'node:crypto';
import { z } from 'zod';
import { checkProtectedAsset, type ProtectedAssetEntry } from '../lib/cidr';

export const PolicyActionSchema = z.object({
  kind: z.enum(['BLOCK_IP', 'RATE_LIMIT', 'ISOLATE_HOST', 'MONITOR_HOST', 'UNBLOCK_IP']),
  target: z.string().min(1).max(128),
  ttlMinutes: z.number().int().min(1).max(43200).optional().nullable(),
  tier: z.union([z.literal(0), z.literal(1), z.literal(2), z.literal(3)]).optional(),
  collateralRisk: z.enum(['LOW', 'MEDIUM', 'HIGH']).optional(),
});

export type PolicyActionInput = z.infer<typeof PolicyActionSchema>;
export type AutonomyLevel = 'auto' | 'approve' | 'observe';

export interface PolicyContext {
  protectedTargets: ProtectedAssetEntry[];
  autonomy: AutonomyLevel;
  actionsLastHour: number;
  rateCap: number;
}

export interface PolicyDecision {
  allowed: boolean;
  outcome: 'allow' | 'need_approvals' | 'deny';
  requiredApprovals: 0 | 1 | 2;
  tier: 0 | 1 | 2 | 3;
  autonomy: AutonomyLevel;
  reasons: string[];
}

export function inferActionTier(
  kind: PolicyActionInput['kind'],
  collateralRisk: 'LOW' | 'MEDIUM' | 'HIGH' = 'LOW'
): 0 | 1 | 2 | 3 {
  if (kind === 'MONITOR_HOST' || kind === 'UNBLOCK_IP') return 1;
  if (kind === 'ISOLATE_HOST' || collateralRisk === 'HIGH') return 3;
  return 2; // BLOCK_IP, RATE_LIMIT
}

export function deriveAutonomyFromDrift(params: {
  driftStatus?: string | null;
  psiScore?: number | null;
  modelConfidence?: number | null;
  collateralRisk?: 'LOW' | 'MEDIUM' | 'HIGH';
  earnedAutonomyUnlocked?: boolean;
}): { autonomy: AutonomyLevel; reason: string } {
  const status = String(params.driftStatus || 'HEALTHY').toUpperCase();
  const psi = Number(params.psiScore ?? 0);
  const conf = Number(params.modelConfidence ?? 0.85);
  const risk = params.collateralRisk || 'LOW';
  const unlocked = Boolean(params.earnedAutonomyUnlocked);

  if (status === 'DRIFT_DETECTED' || status === 'DRIFTED' || psi >= 0.25) {
    return {
      autonomy: 'observe',
      reason: `High model drift detected (status=${status}, PSI=${psi.toFixed(2)} >= 0.25) — downgraded to observe-only.`,
    };
  }
  if (!unlocked) {
    return {
      autonomy: 'approve',
      reason: `Advisory-only mode (v1 default): recommends containment for human approval; automatic blocking is earned later via drift-gating (PSI=${psi.toFixed(2)}).`,
    };
  }
  if (status === 'WARNING' || status === 'MODERATE' || psi >= 0.15 || conf < 0.75 || risk !== 'LOW') {
    return {
      autonomy: 'approve',
      reason: `Moderate drift or elevated risk (status=${status}, PSI=${psi.toFixed(2)}, conf=${conf.toFixed(2)}) — human approval required.`,
    };
  }
  return {
    autonomy: 'auto',
    reason: `Earned autonomy active: healthy model (PSI=${psi.toFixed(2)} < 0.15, conf=${conf.toFixed(2)}) with low blast radius.`,
  };
}

export function decidePolicy(rawAction: unknown, ctx: PolicyContext): PolicyDecision {
  const parsed = PolicyActionSchema.safeParse(rawAction);
  if (!parsed.success) {
    return {
      allowed: false,
      outcome: 'deny',
      requiredApprovals: 0,
      tier: 2,
      autonomy: ctx.autonomy,
      reasons: [`Malformed action schema: ${parsed.error.issues[0]?.message || 'invalid input'}`],
    };
  }

  const action = parsed.data;
  const tier = action.tier ?? inferActionTier(action.kind, action.collateralRisk);
  const isContainment = action.kind === 'BLOCK_IP' || action.kind === 'RATE_LIMIT' || action.kind === 'ISOLATE_HOST';

  if (isContainment) {
    const prot = checkProtectedAsset(action.target, ctx.protectedTargets);
    if (prot.protected) {
      return {
        allowed: false,
        outcome: 'deny',
        requiredApprovals: 0,
        tier,
        autonomy: ctx.autonomy,
        reasons: [prot.reason || `Target '${action.target}' is on the never-block protected list.`],
      };
    }
  }

  if (tier >= 2 && isContainment && (!action.ttlMinutes || action.ttlMinutes <= 0)) {
    return {
      allowed: false,
      outcome: 'deny',
      requiredApprovals: 0,
      tier,
      autonomy: ctx.autonomy,
      reasons: ['Containment actions (Tier T2+) require a positive TTL (ttlMinutes).'],
    };
  }

  if (ctx.autonomy === 'observe' && isContainment) {
    return {
      allowed: false,
      outcome: 'deny',
      requiredApprovals: 0,
      tier,
      autonomy: ctx.autonomy,
      reasons: ['Model health is degraded (observe-only autonomy); containment actions are blocked.'],
    };
  }

  if (isContainment && ctx.actionsLastHour >= ctx.rateCap) {
    return {
      allowed: false,
      outcome: 'deny',
      requiredApprovals: 0,
      tier,
      autonomy: ctx.autonomy,
      reasons: [`Hourly containment rate cap reached (${ctx.actionsLastHour}/${ctx.rateCap}).`],
    };
  }

  if (tier === 3) {
    return {
      allowed: true,
      outcome: 'need_approvals',
      requiredApprovals: 2,
      tier,
      autonomy: ctx.autonomy,
      reasons: ['Tier T3 disruptive action requires two distinct SOC_LEAD/ADMIN approvers.'],
    };
  }

  if (tier === 2 && ctx.autonomy !== 'auto') {
    return {
      allowed: true,
      outcome: 'need_approvals',
      requiredApprovals: 1,
      tier,
      autonomy: ctx.autonomy,
      reasons: [`Tier T2 reversible containment requires 1 analyst approval under '${ctx.autonomy}' autonomy.`],
    };
  }

  return {
    allowed: true,
    outcome: 'allow',
    requiredApprovals: 0,
    tier,
    autonomy: ctx.autonomy,
    reasons: [`Allowed under '${ctx.autonomy}' autonomy (Tier T${tier}).`],
  };
}

function canonicalizeValue(val: unknown): unknown {
  if (val === undefined || val === null) return null;
  if (Array.isArray(val)) return val.map(canonicalizeValue);
  if (typeof val === 'object') {
    const sorted: Record<string, unknown> = {};
    for (const k of Object.keys(val as Record<string, unknown>).sort()) {
      const v = (val as Record<string, unknown>)[k];
      if (v !== undefined) sorted[k] = canonicalizeValue(v);
    }
    return sorted;
  }
  return val;
}

function canonicalTimestamp(raw: unknown): string {
  const s = String(raw || '').trim();
  if (!s) return '';
  const ms = Date.parse(s);
  return Number.isFinite(ms) ? new Date(ms).toISOString() : s;
}

export function computeAuditRowHash(entry: Record<string, any>, prevHash: string | null): string {
  const canonical = JSON.stringify({
    id: entry.id || '',
    user: entry.user || '',
    action: entry.action || '',
    entity: entry.entity || '',
    old_value: canonicalizeValue(entry.old_value ?? null),
    new_value: canonicalizeValue(entry.new_value ?? null),
    timestamp: canonicalTimestamp(entry.timestamp),
    prev_hash: prevHash || 'GENESIS',
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export function verifyAuditHashChain(rowsChronological: Array<Record<string, any>>): {
  intact: boolean;
  checked: number;
  broken_index: number | null;
  broken_id: string | null;
  reason?: string;
} {
  let expectedPrev: string | null = null;
  let checked = 0;

  for (let i = 0; i < rowsChronological.length; i++) {
    const row = rowsChronological[i];
    checked += 1;
    if (!row.row_hash) {
      return {
        intact: false,
        checked,
        broken_index: i,
        broken_id: String(row.id || ''),
        reason: `missing row_hash at row ${row.id}`,
      };
    }
    if ((row.prev_hash || null) !== expectedPrev) {
      return {
        intact: false,
        checked,
        broken_index: i,
        broken_id: String(row.id || ''),
        reason: `prev_hash mismatch at row ${row.id}`,
      };
    }
    const recomputed = computeAuditRowHash(row, expectedPrev);
    if (recomputed !== row.row_hash) {
      return {
        intact: false,
        checked,
        broken_index: i,
        broken_id: String(row.id || ''),
        reason: `row_hash tamper detected at row ${row.id}`,
      };
    }
    expectedPrev = String(row.row_hash);
  }

  return { intact: true, checked, broken_index: null, broken_id: null };
}

/**
 * Verifies each tenant chain (team, or owner for users without a team) on its own.
 * Rows must be in chronological order.
 */
export function verifyAuditHashChains(rows: Array<Record<string, any>>): ReturnType<typeof verifyAuditHashChain> {
  const chains = new Map<string, Array<Record<string, any>>>();
  for (const row of rows) {
    const key = String(row.org_id || row.owner_id || '');
    const chain = chains.get(key);
    if (chain) chain.push(row);
    else chains.set(key, [row]);
  }
  let checked = 0;
  for (const chain of chains.values()) {
    const result = verifyAuditHashChain(chain);
    checked += result.checked;
    if (!result.intact) return { ...result, checked, broken_index: rows.indexOf(chain[result.broken_index ?? 0]) };
  }
  return { intact: true, checked, broken_index: null, broken_id: null };
}
