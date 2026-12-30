import { ipMatchesCidr } from './cidr';

export interface AssetRecord {
  id?: string;
  org_id?: string | null;
  ip: string;
  hostname?: string | null;
  owner?: string | null;
  importance?: 'critical' | 'high' | 'normal' | 'low' | string;
}

const SEVERITY_ORDER = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;
const IMPORTANCE_RANK: Record<string, number> = {
  low: 0,
  normal: 1,
  high: 2,
  critical: 3,
};

function stepUpSeverity(severity: string | undefined | null): string {
  const upper = String(severity || 'LOW').trim().toUpperCase();
  const idx = SEVERITY_ORDER.indexOf(upper as (typeof SEVERITY_ORDER)[number]);
  if (idx === -1) return 'MEDIUM';
  return SEVERITY_ORDER[Math.min(idx + 1, SEVERITY_ORDER.length - 1)];
}

/**
 * Raises alert severity by one level (capped at CRITICAL) and attaches
 * asset_importance metadata when the alert's source or destination IP
 * matches a critical/high-importance asset (exact IP or CIDR) in the
 * team's asset inventory.
 */
export function raiseForAsset<T extends Record<string, any>>(
  alert: T,
  assets: AssetRecord[],
): T & { asset?: string; asset_importance?: string } {
  if (!alert || !Array.isArray(assets) || assets.length === 0) return alert;

  const candidateIps = Array.from(
    new Set(
      [alert.ip, alert.dest_ip, alert.destination_ip, alert.source_ip]
        .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
        .map((v) => v.trim()),
    ),
  );

  if (candidateIps.length === 0) return alert;

  let matched: AssetRecord | null = null;
  let bestRank = -1;
  for (const asset of assets) {
    if (typeof asset.ip !== 'string') continue;
    const rule = asset.ip.trim();
    if (!rule) continue;
    const isMatch = candidateIps.some((ip) => ip === rule || ipMatchesCidr(ip, rule));
    if (!isMatch) continue;
    const rank = IMPORTANCE_RANK[String(asset.importance || 'normal').toLowerCase()] ?? 1;
    if (rank > bestRank) {
      bestRank = rank;
      matched = asset;
    }
  }

  if (!matched) return alert;

  const importance = String(matched.importance || 'normal').toLowerCase();
  const shouldBoost = importance === 'critical' || importance === 'high';
  const nextSeverity = shouldBoost ? stepUpSeverity(alert.severity) : alert.severity;

  return {
    ...alert,
    severity: nextSeverity,
    asset: alert.asset || matched.hostname || matched.ip,
    asset_importance: importance,
  };
}
