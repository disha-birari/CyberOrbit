export interface SuppressionRule {
  id: string;
  owner_id?: string | null;
  org_id?: string | null;
  rule_id?: string | null;
  source_ip?: string | null;
  asset?: string | null;
  reason: string;
  expires_at: string;
  created_by: string;
  is_active: boolean;
  created_at: string;
}

export function isSuppressionRuleActive(rule: SuppressionRule, nowMs: number = Date.now()): boolean {
  if (!rule || rule.is_active === false) return false;
  const expMs = new Date(rule.expires_at).getTime();
  if (!Number.isFinite(expMs) || expMs <= nowMs) return false;
  return Boolean(
    (rule.rule_id && rule.rule_id.trim()) ||
      (rule.source_ip && rule.source_ip.trim()) ||
      (rule.asset && rule.asset.trim())
  );
}

export function findMatchingSuppressionRule(
  alert: Record<string, any>,
  rules: SuppressionRule[],
  nowMs: number = Date.now()
): SuppressionRule | null {
  if (!alert || !Array.isArray(rules) || rules.length === 0) return null;

  const alertRuleId = String(alert.rule_id || alert.attack_vector || '').trim().toLowerCase();
  const alertIp = String(alert.ip || alert.source_ip || '').trim();
  const alertAsset = String(alert.asset || alert.dest_ip || '').trim().toLowerCase();

  for (const rule of rules) {
    if (!isSuppressionRuleActive(rule, nowMs)) continue;

    const rRuleId = String(rule.rule_id || '').trim().toLowerCase();
    const rIp = String(rule.source_ip || '').trim();
    const rAsset = String(rule.asset || '').trim().toLowerCase();

    if (rRuleId && alertRuleId !== rRuleId) continue;
    if (rIp && alertIp !== rIp) continue;
    if (rAsset && alertAsset !== rAsset) continue;

    return rule;
  }
  return null;
}

export function applySuppressionRules<T extends Record<string, any>>(
  alerts: T[],
  rules: SuppressionRule[],
  nowMs: number = Date.now()
): {
  processed: T[];
  liveAlerts: T[];
  suppressedCount: number;
} {
  const processed: T[] = [];
  const liveAlerts: T[] = [];
  let suppressedCount = 0;

  for (const alert of alerts) {
    const matched = findMatchingSuppressionRule(alert, rules, nowMs);
    if (matched) {
      suppressedCount += 1;
      const rawEv =
        alert.raw_event && typeof alert.raw_event === 'object' ? { ...alert.raw_event } : {};
      rawEv.suppressed = true;
      rawEv.suppression_rule_id = matched.id;
      rawEv.suppression_reason = matched.reason;
      rawEv.suppression_expires_at = matched.expires_at;

      processed.push({
        ...alert,
        status: 'DISMISSED',
        raw_event: rawEv,
      });
    } else {
      processed.push(alert);
      liveAlerts.push(alert);
    }
  }

  return { processed, liveAlerts, suppressedCount };
}
