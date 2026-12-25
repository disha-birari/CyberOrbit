export type CaseTimelineKind = 'ALERT' | 'DECISION' | 'ACTION';

export interface CaseTimelineEntry {
  id: string;
  kind: CaseTimelineKind;
  timestamp: string;
  title: string;
  detail: string;
  actor?: string | null;
  status_or_severity: string;
}

function toMs(ts: unknown): number {
  const parsed = new Date(String(ts || '')).getTime();
  return Number.isFinite(parsed) ? parsed : 0;
}

export function buildIncidentCaseTimeline(params: {
  incident: Record<string, any>;
  alerts?: Array<Record<string, any>>;
  auditLogs?: Array<Record<string, any>>;
  responseActions?: Array<Record<string, any>>;
}): CaseTimelineEntry[] {
  const { incident, alerts = [], auditLogs = [], responseActions = [] } = params;
  const entries: CaseTimelineEntry[] = [];
  const seen = new Set<string>();

  const pushUnique = (entry: CaseTimelineEntry) => {
    const key = `${entry.kind}:${entry.id}`;
    if (seen.has(key)) return;
    seen.add(key);
    entries.push(entry);
  };

  // 1. Alerts (related_alerts JSON + linked alerts table rows)
  const related = Array.isArray(incident?.related_alerts) ? incident.related_alerts : [];
  for (const alt of [...related, ...alerts]) {
    if (!alt || typeof alt !== 'object') continue;
    const id = String(alt.id || `${alt.rule_id || 'alert'}-${alt.timestamp || ''}`);
    const ts = String(alt.timestamp || alt.detected_at || incident?.first_seen_at || incident?.created_at || new Date(0).toISOString());
    pushUnique({
      id,
      kind: 'ALERT',
      timestamp: ts,
      title: String(alt.rule_name || alt.event || alt.rule_id || 'Security Alert'),
      detail: String(alt.evidence || alt.payload_snippet || `Rule ${alt.rule_id || 'CORRELATED'} triggered`),
      actor: alt.source ? String(alt.source) : null,
      status_or_severity: String(alt.severity || 'MEDIUM'),
    });
  }

  // 2. Decisions (audit logs + incident lifecycle milestones)
  for (const log of auditLogs) {
    if (!log || typeof log !== 'object') continue;
    const action = String(log.action || 'DECISION');
    pushUnique({
      id: String(log.id || `audit-${action}-${log.timestamp || ''}`),
      kind: 'DECISION',
      timestamp: String(log.timestamp || new Date(0).toISOString()),
      title: action.replace(/_/g, ' '),
      detail: log.new_value
        ? typeof log.new_value === 'string'
          ? log.new_value
          : JSON.stringify(log.new_value)
        : `Entity ${String(log.entity || incident?.id || '')}`,
      actor: log.user ? String(log.user) : null,
      status_or_severity: action,
    });
  }

  if (incident?.acknowledged_at) {
    pushUnique({
      id: `inc-ack-${incident.id}`,
      kind: 'DECISION',
      timestamp: String(incident.acknowledged_at),
      title: 'INCIDENT ACKNOWLEDGED',
      detail: incident.assigned_to ? `Assigned to ${incident.assigned_to}` : 'Analyst acknowledged incident',
      actor: incident.assigned_to ? String(incident.assigned_to) : null,
      status_or_severity: 'ACKNOWLEDGED',
    });
  }

  if (incident?.resolved_at) {
    pushUnique({
      id: `inc-res-${incident.id}`,
      kind: 'DECISION',
      timestamp: String(incident.resolved_at),
      title: 'INCIDENT RESOLVED',
      detail: `Incident status finalized as ${incident.status || 'RESOLVED'}`,
      actor: incident.assigned_to ? String(incident.assigned_to) : null,
      status_or_severity: String(incident.status || 'RESOLVED'),
    });
  }

  // 3. Actions (response_actions)
  for (const act of responseActions) {
    if (!act || typeof act !== 'object') continue;
    const actionType = String(act.action_type || 'RESPONSE_ACTION');
    const target = String(act.target || incident?.target_asset || incident?.source_ip || 'target');
    const tier = act.policy_tier ? ` [${act.policy_tier}]` : '';
    pushUnique({
      id: String(act.id || `act-${actionType}-${act.timestamp || ''}`),
      kind: 'ACTION',
      timestamp: String(act.timestamp || act.created_at || new Date(0).toISOString()),
      title: `${actionType} → ${target}${tier}`,
      detail: String(act.reason || act.command_executed || `Status: ${act.status || 'PENDING'}`),
      actor: act.approved_by ? String(act.approved_by) : act.requested_by ? String(act.requested_by) : null,
      status_or_severity: String(act.status || 'PENDING'),
    });
  }

  return entries.sort((a, b) => toMs(a.timestamp) - toMs(b.timestamp));
}
