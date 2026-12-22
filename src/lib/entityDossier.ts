import { AnomalyEvent, SeverityLevel } from '../types';
import { NetworkEvent } from '../types/network';
import { authorizedFetch } from './apiClient';
import { normalizeAlertRow } from './alertWorkflow';
import { classifySupabaseError, SupabaseClientLike } from './realtimeStream';

export interface EntityRuleSummary {
  ruleKey: string;
  count: number;
  maxSeverity: SeverityLevel;
}

export interface EntityThreatIndicatorSummary {
  id: string;
  origin: string;
  target: string;
  risk_score: number;
  risk_label: string;
  attack_type: string;
  is_isolated: boolean;
}

export interface EntityResponseActionSummary {
  id: string;
  action: string;
  target: string;
  status: string;
  timestamp: string;
  reason?: string;
}

export interface EntityTimelineItem {
  id: string;
  timestamp: string;
  kind: 'EVENT' | 'ALERT' | 'ACTION' | 'INTEL';
  title: string;
  detail: string;
  severity?: SeverityLevel;
}

export interface EntityDossierData {
  target: string;
  flowCount: number;
  bytesIn: number;
  bytesOut: number;
  packetsIn: number;
  packetsOut: number;
  protocols: string[];
  destinationPorts: number[];
  triggeredRules: EntityRuleSummary[];
  alerts: AnomalyEvent[];
  recentEvents: NetworkEvent[];
  threatIndicators: EntityThreatIndicatorSummary[];
  responseActions: EntityResponseActionSummary[];
  timeline: EntityTimelineItem[];
  highestThreatScore: number | null;
  errors: string[];
}

const SEVERITY_RANK: Record<SeverityLevel, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

export function aggregateEntityDossier(params: {
  target: string;
  events: NetworkEvent[];
  alerts: AnomalyEvent[];
  threatIndicators: EntityThreatIndicatorSummary[];
  responseActions: EntityResponseActionSummary[];
  errors?: string[];
}): EntityDossierData {
  const {
    target,
    events,
    alerts,
    threatIndicators,
    responseActions,
    errors = [],
  } = params;

  let bytesIn = 0;
  let bytesOut = 0;
  let packetsIn = 0;
  let packetsOut = 0;
  const protoSet = new Set<string>();
  const portSet = new Set<number>();

  for (const ev of events) {
    bytesIn += Math.max(0, Number(ev.bytes_in || 0));
    bytesOut += Math.max(0, Number(ev.bytes_out || 0));
    packetsIn += Math.max(0, Number(ev.packets_in || 0));
    packetsOut += Math.max(0, Number(ev.packets_out || 0));
    if (ev.protocol) protoSet.add(String(ev.protocol).toUpperCase());
    if (typeof ev.destination_port === 'number' && ev.destination_port > 0) {
      portSet.add(ev.destination_port);
    }
  }

  const ruleMap = new Map<string, EntityRuleSummary>();
  for (const al of alerts) {
    const key = al.ruleId ? `${al.ruleId} · ${al.ruleName || al.event}` : al.event;
    const existing = ruleMap.get(key);
    if (!existing) {
      ruleMap.set(key, { ruleKey: key, count: 1, maxSeverity: al.severity });
    } else {
      existing.count += 1;
      if (SEVERITY_RANK[al.severity] > SEVERITY_RANK[existing.maxSeverity]) {
        existing.maxSeverity = al.severity;
      }
    }
  }

  const triggeredRules = Array.from(ruleMap.values()).sort((a, b) => b.count - a.count);

  const highestThreatScore =
    threatIndicators.length > 0
      ? Math.max(...threatIndicators.map((t) => Number(t.risk_score || 0)))
      : null;

  const timeline: EntityTimelineItem[] = [
    ...alerts.map((al) => ({
      id: `alert-${al.id}`,
      timestamp: al.detectedAt || al.timestamp || new Date(0).toISOString(),
      kind: 'ALERT' as const,
      title: `${al.ruleName || al.event} (${al.status})`,
      detail: `${al.ip}${al.destIp ? ` → ${al.destIp}` : ''} · ${al.asset}`,
      severity: al.severity,
    })),
    ...responseActions.map((act) => ({
      id: `action-${act.id}`,
      timestamp: act.timestamp || new Date(0).toISOString(),
      kind: 'ACTION' as const,
      title: `${act.action} · ${act.status}`,
      detail: act.reason || `Target: ${act.target}`,
    })),
    ...events.slice(0, 20).map((ev) => ({
      id: `event-${ev.id}`,
      timestamp: ev.timestamp || new Date(0).toISOString(),
      kind: 'EVENT' as const,
      title: `${ev.protocol || 'FLOW'} ${ev.event_type || ev.application || 'connection'}`,
      detail: `${ev.source_ip || 'N/A'} → ${ev.destination_ip || 'N/A'}${ev.destination_port ? `:${ev.destination_port}` : ''}`,
    })),
  ].sort((a, b) => String(b.timestamp).localeCompare(String(a.timestamp)));

  return {
    target,
    flowCount: events.length,
    bytesIn,
    bytesOut,
    packetsIn,
    packetsOut,
    protocols: Array.from(protoSet).sort(),
    destinationPorts: Array.from(portSet).sort((a, b) => a - b),
    triggeredRules,
    alerts,
    recentEvents: events,
    threatIndicators,
    responseActions,
    timeline,
    highestThreatScore,
    errors,
  };
}

export async function fetchEntityDossier(params: {
  client: SupabaseClientLike | null | undefined;
  target: string;
}): Promise<EntityDossierData> {
  const { client, target } = params;
  const cleanTarget = target.trim().replace(/[,%()]/g, '');

  if (!cleanTarget) {
    return aggregateEntityDossier({
      target,
      events: [],
      alerts: [],
      threatIndicators: [],
      responseActions: [],
      errors: ['Invalid target entity.'],
    });
  }

  // Prefer unified backend endpoint /api/entities/:ipOrHost
  try {
    const apiRes = await authorizedFetch(`/api/entities/${encodeURIComponent(cleanTarget)}`);
    if (apiRes.ok) {
      const payload = await apiRes.json();
      const events = Array.isArray(payload.events) ? (payload.events as NetworkEvent[]) : [];
      const alerts = Array.isArray(payload.alerts) ? payload.alerts.map(normalizeAlertRow) : [];
      const threatIndicators = Array.isArray(payload.threatIndicators)
        ? (payload.threatIndicators as EntityThreatIndicatorSummary[])
        : [];
      const responseActions = Array.isArray(payload.responseActions)
        ? (payload.responseActions as EntityResponseActionSummary[])
        : [];
      return aggregateEntityDossier({
        target: cleanTarget,
        events,
        alerts,
        threatIndicators,
        responseActions,
        errors: [],
      });
    }
  } catch {
    // Fall back to direct Supabase queries below when backend is unavailable
  }

  if (!client) {
    return aggregateEntityDossier({
      target,
      events: [],
      alerts: [],
      threatIndicators: [],
      responseActions: [],
      errors: ['Supabase client is offline.'],
    });
  }

  const errors: string[] = [];

  const eventsPromise = client
    .from('network_events')
    .select('*')
    .or(`source_ip.eq.${cleanTarget},destination_ip.eq.${cleanTarget}`)
    .order('timestamp', { ascending: false })
    .limit(50);

  const alertsPromise = client
    .from('alerts')
    .select('*')
    .or(`ip.eq.${cleanTarget},dest_ip.eq.${cleanTarget},asset.eq.${cleanTarget}`)
    .order('detected_at', { ascending: false })
    .limit(30);

  const intelPromise = client
    .from('threat_indicators')
    .select('*')
    .or(`origin.ilike.%${cleanTarget}%,target.ilike.%${cleanTarget}%`)
    .order('risk_score', { ascending: false })
    .limit(10);

  const actionsPromise = client
    .from('response_actions')
    .select('*')
    .eq('target', cleanTarget)
    .order('timestamp', { ascending: false })
    .limit(10);

  const [evRes, alRes, intelRes, actRes] = await Promise.allSettled([
    eventsPromise,
    alertsPromise,
    intelPromise,
    actionsPromise,
  ]);

  let events: NetworkEvent[] = [];
  let alerts: AnomalyEvent[] = [];
  let threatIndicators: EntityThreatIndicatorSummary[] = [];
  let responseActions: EntityResponseActionSummary[] = [];

  if (evRes.status === 'fulfilled') {
    if (evRes.value.error) errors.push(classifySupabaseError(evRes.value.error).message);
    else if (Array.isArray(evRes.value.data)) events = evRes.value.data as NetworkEvent[];
  } else {
    errors.push(classifySupabaseError(evRes.reason).message);
  }

  if (alRes.status === 'fulfilled') {
    if (alRes.value.error) errors.push(classifySupabaseError(alRes.value.error).message);
    else if (Array.isArray(alRes.value.data)) {
      alerts = alRes.value.data.map(normalizeAlertRow);
    }
  } else {
    errors.push(classifySupabaseError(alRes.reason).message);
  }

  if (intelRes.status === 'fulfilled') {
    if (intelRes.value.error) errors.push(classifySupabaseError(intelRes.value.error).message);
    else if (Array.isArray(intelRes.value.data)) threatIndicators = intelRes.value.data;
  } else {
    errors.push(classifySupabaseError(intelRes.reason).message);
  }

  if (actRes.status === 'fulfilled') {
    if (actRes.value.error) errors.push(classifySupabaseError(actRes.value.error).message);
    else if (Array.isArray(actRes.value.data)) responseActions = actRes.value.data;
  } else {
    errors.push(classifySupabaseError(actRes.reason).message);
  }

  return aggregateEntityDossier({
    target: cleanTarget,
    events,
    alerts,
    threatIndicators,
    responseActions,
    errors,
  });
}

export async function recommendBlockIp(params: {
  target: string;
  reason?: string;
  requestedBy?: string;
}): Promise<{ ok: boolean; record?: EntityResponseActionSummary; error?: string }> {
  const { target, reason, requestedBy } = params;
  try {
    const res = await authorizedFetch('/api/response-actions/recommend', {
      method: 'POST',
      body: JSON.stringify({
        action: 'BLOCK_IP',
        target,
        reason:
          reason?.trim() ||
          `Analyst recommended BLOCK_IP from Entity Dossier for ${target}.`,
        requested_by: requestedBy || 'SOC Analyst',
      }),
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      return { ok: false, error: data.error || `HTTP ${res.status} recommending BLOCK_IP` };
    }
    return { ok: true, record: data as EntityResponseActionSummary };
  } catch (err: any) {
    return { ok: false, error: err?.message || 'Failed to queue BLOCK_IP recommendation.' };
  }
}
