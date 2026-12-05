import { AnomalyEvent, CyberIncident, SeverityLevel } from '../types';
import { NetworkEvent } from '../types/network';
import { classifySupabaseError, SupabaseClientLike } from './realtimeStream';

export type MitreKillChainStage =
  | 'RECONNAISSANCE'
  | 'INITIAL_ACCESS'
  | 'EXECUTION'
  | 'C2_EXFILTRATION'
  | 'DETECTION_TRIAGE'
  | 'CONTAINMENT';

export const MITRE_STAGE_ORDER: MitreKillChainStage[] = [
  'RECONNAISSANCE',
  'INITIAL_ACCESS',
  'EXECUTION',
  'C2_EXFILTRATION',
  'DETECTION_TRIAGE',
  'CONTAINMENT',
];

export const MITRE_STAGE_META: Record<
  MitreKillChainStage,
  { label: string; tacticId: string; colorClass: string }
> = {
  RECONNAISSANCE: {
    label: 'Reconnaissance',
    tacticId: 'TA0043',
    colorClass: 'bg-[#e3f2fd] text-[#1976d2] border-[#90caf9]',
  },
  INITIAL_ACCESS: {
    label: 'Initial Access',
    tacticId: 'TA0001',
    colorClass: 'bg-[#fdf3e1] text-[#b8821a] border-[#f6d79b]',
  },
  EXECUTION: {
    label: 'Execution',
    tacticId: 'TA0002',
    colorClass: 'bg-[#fde8e8] text-[#d94b4b] border-[#f8b4b4]',
  },
  C2_EXFILTRATION: {
    label: 'C2 / Exfil',
    tacticId: 'TA0011',
    colorClass: 'bg-[#f3e5f5] text-[#7b1fa2] border-[#ce93d8]',
  },
  DETECTION_TRIAGE: {
    label: 'SOC Triage',
    tacticId: 'SOC-TRIAGE',
    colorClass: 'bg-[#edf2f0] text-[#334d4a] border-[#c2d1cc]',
  },
  CONTAINMENT: {
    label: 'Containment',
    tacticId: 'SOC-RESPOND',
    colorClass: 'bg-[#e8f5e9] text-[#2d9d78] border-[#a5d6a7]',
  },
};

export type ReplaySourceTable =
  | 'network_events'
  | 'alerts'
  | 'alert_status_history'
  | 'response_actions';

export interface ReplayTimelineEvent {
  id: string;
  timestamp: string;
  timestampMs: number;
  offsetSeconds: number;
  sourceTable: ReplaySourceTable;
  stage: MitreKillChainStage;
  title: string;
  subtitle: string;
  sourceIp: string | null;
  target: string | null;
  bytesTotal: number;
  packetsTotal: number;
  severity?: SeverityLevel;
  status?: string;
}

export interface AttackReplayDataset {
  targetLabel: string;
  sourceIp: string;
  targetAsset: string;
  windowStartIso: string;
  windowEndIso: string;
  durationSeconds: number;
  events: ReplayTimelineEvent[];
  stagesObserved: MitreKillChainStage[];
  errors: string[];
}

export function classifyMitreStage(
  sourceTable: ReplaySourceTable,
  row: Record<string, any>
): MitreKillChainStage {
  if (sourceTable === 'response_actions') {
    return 'CONTAINMENT';
  }
  if (sourceTable === 'alert_status_history') {
    return 'DETECTION_TRIAGE';
  }

  const text = [
    row.event,
    row.attack_vector,
    row.rule_name,
    row.event_type,
    row.application,
    row.payload_snippet,
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();

  if (
    text.includes('exfil') ||
    text.includes('c2') ||
    text.includes('beacon') ||
    text.includes('outbound') ||
    Number(row.destination_port) === 4444
  ) {
    return 'C2_EXFILTRATION';
  }

  if (
    text.includes('sql') ||
    text.includes('rce') ||
    text.includes('exec') ||
    text.includes('exploit') ||
    text.includes('xss') ||
    text.includes('process_exec')
  ) {
    return 'EXECUTION';
  }

  if (
    text.includes('scan') ||
    text.includes('probe') ||
    text.includes('recon') ||
    text.includes('dns') ||
    String(row.event_type || '').toLowerCase() === 'dns'
  ) {
    return 'RECONNAISSANCE';
  }

  if (
    sourceTable === 'alerts' ||
    text.includes('brute') ||
    text.includes('flood') ||
    text.includes('syn') ||
    text.includes('ssh') ||
    Number(row.destination_port) === 22 ||
    Number(row.destination_port) === 443
  ) {
    return 'INITIAL_ACCESS';
  }

  return 'RECONNAISSANCE';
}

function parseMs(ts?: string | null): number | null {
  if (!ts || typeof ts !== 'string') return null;
  const ms = Date.parse(ts);
  return Number.isFinite(ms) ? ms : null;
}

export function buildReplayTimeline(params: {
  networkEvents: NetworkEvent[];
  alerts: Record<string, any>[];
  statusHistory: Record<string, any>[];
  responseActions: Record<string, any>[];
  targetLabel: string;
  sourceIp: string;
  targetAsset: string;
  windowStartIso: string;
  windowEndIso: string;
  errors?: string[];
}): AttackReplayDataset {
  const {
    networkEvents,
    alerts,
    statusHistory,
    responseActions,
    targetLabel,
    sourceIp,
    targetAsset,
    windowStartIso,
    windowEndIso,
    errors = [],
  } = params;

  const rawItems: Array<Omit<ReplayTimelineEvent, 'offsetSeconds'>> = [];

  for (const ev of networkEvents) {
    const ts = ev.timestamp || ev.created_at;
    const ms = parseMs(ts);
    if (ms === null) continue;
    const bytesTotal = Math.max(0, Number(ev.bytes_in || 0)) + Math.max(0, Number(ev.bytes_out || 0));
    const packetsTotal =
      Math.max(0, Number(ev.packets_in || 0)) + Math.max(0, Number(ev.packets_out || 0));

    rawItems.push({
      id: `ne-${ev.id}`,
      timestamp: ts,
      timestampMs: ms,
      sourceTable: 'network_events',
      stage: classifyMitreStage('network_events', ev as Record<string, any>),
      title: `${(ev.event_type || ev.protocol || 'FLOW').toUpperCase()} · ${ev.application || 'Network Telemetry'}`,
      subtitle: `${ev.source_ip || 'N/A'}${ev.source_port ? `:${ev.source_port}` : ''} → ${
        ev.destination_ip || 'N/A'
      }${ev.destination_port ? `:${ev.destination_port}` : ''}`,
      sourceIp: ev.source_ip,
      target: ev.destination_ip,
      bytesTotal,
      packetsTotal,
    });
  }

  for (const al of alerts) {
    const ts = al.detected_at || al.timestamp || al.created_at;
    const ms = parseMs(ts);
    if (ms === null) continue;
    rawItems.push({
      id: `al-${al.id}`,
      timestamp: ts,
      timestampMs: ms,
      sourceTable: 'alerts',
      stage: classifyMitreStage('alerts', al),
      title: String(al.event || 'Security Alert'),
      subtitle: `${al.rule_id ? `${al.rule_id} · ` : ''}${al.payload_snippet || al.attack_vector || 'Alert triggered'}`,
      sourceIp: al.ip || null,
      target: al.asset || al.dest_ip || null,
      bytesTotal: 0,
      packetsTotal: 0,
      severity: (al.severity || 'MEDIUM') as SeverityLevel,
      status: String(al.status || 'UNREVIEWED'),
    });
  }

  for (const h of statusHistory) {
    const ts = h.created_at;
    const ms = parseMs(ts);
    if (ms === null) continue;
    rawItems.push({
      id: `hist-${h.id}`,
      timestamp: ts,
      timestampMs: ms,
      sourceTable: 'alert_status_history',
      stage: 'DETECTION_TRIAGE',
      title: `Alert Triage: ${h.previous_status} → ${h.new_status}`,
      subtitle: `${h.changed_by_name || h.changed_by || 'Analyst'}${h.reason ? ` — ${h.reason}` : ''}`,
      sourceIp: null,
      target: h.alert_id || null,
      bytesTotal: 0,
      packetsTotal: 0,
      status: String(h.new_status || ''),
    });
  }

  for (const act of responseActions) {
    const ts = act.timestamp || act.created_at;
    const ms = parseMs(ts);
    if (ms === null) continue;
    rawItems.push({
      id: `act-${act.id}`,
      timestamp: ts,
      timestampMs: ms,
      sourceTable: 'response_actions',
      stage: 'CONTAINMENT',
      title: `Response ${String(act.action || 'ACTION').toUpperCase()} (${act.status})`,
      subtitle: `Target: ${act.target} · Approved by: ${act.approved_by || 'Pending'}`,
      sourceIp: null,
      target: act.target || null,
      bytesTotal: 0,
      packetsTotal: 0,
      status: String(act.status || 'PENDING'),
    });
  }

  rawItems.sort((a, b) => a.timestampMs - b.timestampMs);

  const startMs =
    rawItems.length > 0
      ? rawItems[0].timestampMs
      : parseMs(windowStartIso) ?? Date.now();
  const endMs =
    rawItems.length > 0
      ? rawItems[rawItems.length - 1].timestampMs
      : parseMs(windowEndIso) ?? startMs;
  const durationSeconds = Math.max(1, Math.ceil((endMs - startMs) / 1000));

  const events: ReplayTimelineEvent[] = rawItems.map((item) => ({
    ...item,
    offsetSeconds: Math.max(0, Math.round((item.timestampMs - startMs) / 1000)),
  }));

  const observedSet = new Set<MitreKillChainStage>(events.map((e) => e.stage));
  const stagesObserved = MITRE_STAGE_ORDER.filter((s) => observedSet.has(s));

  return {
    targetLabel,
    sourceIp,
    targetAsset,
    windowStartIso: new Date(startMs).toISOString(),
    windowEndIso: new Date(endMs).toISOString(),
    durationSeconds,
    events,
    stagesObserved,
    errors,
  };
}

export async function fetchAttackReplayDataset(params: {
  client: SupabaseClientLike | null | undefined;
  incident?: CyberIncident | null;
  fallbackAlert?: AnomalyEvent | null;
}): Promise<AttackReplayDataset> {
  const { client, incident, fallbackAlert } = params;

  const sourceIp = incident?.source_ip || fallbackAlert?.ip || '0.0.0.0';
  const targetAsset = incident?.target_asset || fallbackAlert?.asset || 'unknown-asset';
  const targetLabel = incident
    ? `${incident.id} · ${incident.title}`
    : fallbackAlert
    ? `${fallbackAlert.id} · ${fallbackAlert.event}`
    : 'Telemetry Sequence';

  const anchorStartMs =
    parseMs(incident?.first_seen_at) ??
    parseMs(fallbackAlert?.detectedAt || fallbackAlert?.timestamp) ??
    Date.now() - 300_000;
  const anchorEndMs =
    parseMs(incident?.last_seen_at) ??
    parseMs(fallbackAlert?.detectedAt || fallbackAlert?.timestamp) ??
    anchorStartMs;

  // Pad single-point windows by +/- 2 minutes so correlated flows & actions appear
  const windowStartIso = new Date(anchorStartMs - 120_000).toISOString();
  const windowEndIso = new Date(anchorEndMs + 120_000).toISOString();

  if (!client) {
    return buildReplayTimeline({
      networkEvents: [],
      alerts: [],
      statusHistory: [],
      responseActions: [],
      targetLabel,
      sourceIp,
      targetAsset,
      windowStartIso,
      windowEndIso,
      errors: ['Supabase client is offline.'],
    });
  }

  const cleanIp = sourceIp && sourceIp !== '0.0.0.0' ? sourceIp.replace(/[,%()]/g, '') : '';
  const errors: string[] = [];

  const eventsPromise = cleanIp
    ? client
        .from('network_events')
        .select('*')
        .or(`source_ip.eq.${cleanIp},destination_ip.eq.${cleanIp}`)
        .gte('timestamp', windowStartIso)
        .order('timestamp', { ascending: true })
        .limit(100)
    : Promise.resolve({ data: [], error: null });

  const alertsPromise = cleanIp
    ? client
        .from('alerts')
        .select('*')
        .or(`ip.eq.${cleanIp},dest_ip.eq.${cleanIp}`)
        .gte('detected_at', windowStartIso)
        .order('detected_at', { ascending: true })
        .limit(50)
    : Promise.resolve({ data: [], error: null });

  const actionsPromise = incident
    ? client
        .from('response_actions')
        .select('*')
        .or(
          cleanIp
            ? `incident_id.eq.${incident.id},target.eq.${cleanIp}`
            : `incident_id.eq.${incident.id}`
        )
        .order('timestamp', { ascending: true })
        .limit(30)
    : cleanIp
    ? client
        .from('response_actions')
        .select('*')
        .eq('target', cleanIp)
        .order('timestamp', { ascending: true })
        .limit(30)
    : Promise.resolve({ data: [], error: null });

  const [evRes, alRes, actRes] = await Promise.allSettled([
    eventsPromise,
    alertsPromise,
    actionsPromise,
  ]);

  let networkEvents: NetworkEvent[] = [];
  let alerts: Record<string, any>[] = [];
  let responseActions: Record<string, any>[] = [];
  let statusHistory: Record<string, any>[] = [];

  if (evRes.status === 'fulfilled') {
    if (evRes.value.error) errors.push(classifySupabaseError(evRes.value.error).message);
    else if (Array.isArray(evRes.value.data)) networkEvents = evRes.value.data as NetworkEvent[];
  } else {
    errors.push(classifySupabaseError(evRes.reason).message);
  }

  if (alRes.status === 'fulfilled') {
    if (alRes.value.error) errors.push(classifySupabaseError(alRes.value.error).message);
    else if (Array.isArray(alRes.value.data)) alerts = alRes.value.data;
  } else {
    errors.push(classifySupabaseError(alRes.reason).message);
  }

  if (actRes.status === 'fulfilled') {
    if (actRes.value.error) errors.push(classifySupabaseError(actRes.value.error).message);
    else if (Array.isArray(actRes.value.data)) responseActions = actRes.value.data;
  } else {
    errors.push(classifySupabaseError(actRes.reason).message);
  }

  const alertIds = alerts.map((a) => a.id).filter(Boolean);
  if (alertIds.length > 0) {
    try {
      const histRes = await client
        .from('alert_status_history')
        .select('*')
        .eq('alert_id', alertIds[0])
        .order('created_at', { ascending: true })
        .limit(50);
      if (!histRes.error && Array.isArray(histRes.data)) {
        statusHistory = histRes.data;
      }
    } catch {
      // Optional if migration 002 not yet applied
    }
  }

  return buildReplayTimeline({
    networkEvents,
    alerts,
    statusHistory,
    responseActions,
    targetLabel,
    sourceIp,
    targetAsset,
    windowStartIso,
    windowEndIso,
    errors,
  });
}
