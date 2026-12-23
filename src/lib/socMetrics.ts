import { AnomalyEvent, CyberIncident, SeverityLevel, TrafficPoint } from '../types';
import { NetworkEvent, TrafficMetric } from '../types/network';
import { RealtimeConnectionState } from './realtimeStream';

export type DatabaseHealthStatus = 'CONNECTED' | 'QUERY_ERROR' | 'OFFLINE' | 'CHECKING';
export type RealtimeHealthStatus = 'SUBSCRIBED' | 'RECONNECTING' | 'DISCONNECTED' | 'OFFLINE';
export type CollectorHealthStatus = 'ACTIVE' | 'IDLE' | 'STALE' | 'NO_TELEMETRY';
export type EventFreshnessStatus = 'LIVE' | 'AGING' | 'STALE' | 'NONE';

export interface SocServiceHealth {
  database: DatabaseHealthStatus;
  realtime: RealtimeHealthStatus;
  collector: CollectorHealthStatus;
  freshness: EventFreshnessStatus;
  latestEventTimestamp: string | null;
  latestEventAgeSeconds: number | null;
  latestCollectorSource: string | null;
}

export interface SocDashboardMetrics {
  rollingEventsPerSecond: number;
  eventsInRollingWindow: number;
  rollingWindowSeconds: number;
  eventsInWindow: number;
  totalPersistedEvents: number | null;
  eventWindowMinutes: number;
  openAlertsCount: number;
  openAlertsInWindow: number;
  criticalOpenAlerts: number;
  highOpenAlerts: number;
  mitigatedAlertsCount: number;
  alertWindowMinutes: number;
  latestThroughputGbps: number | null;
  throughputDeltaPct: number | null;
  activeFlows: number | null;
  flowsDeltaPct: number | null;
  latestEventTimestamp: string | null;
  incidentCount: number;
  alertsPerIncident: number | null;
  mttdSeconds: number | null;
  mttrSeconds: number | null;
  resolvedIncidentsCount: number;
}

export interface TrafficSeriesResult {
  points: TrafficPoint[];
  source: 'traffic_metrics' | 'network_events_aggregated' | 'none';
  bucketLabel: string;
}

function parseEpochMs(ts?: string | null): number | null {
  if (!ts) return null;
  const parsed = Date.parse(ts);
  return Number.isNaN(parsed) ? null : parsed;
}

function formatTimeHHMM(ms: number): string {
  const d = new Date(ms);
  const hh = d.getUTCHours().toString().padStart(2, '0');
  const mm = d.getUTCMinutes().toString().padStart(2, '0');
  return `${hh}:${mm}`;
}

export function formatDurationSeconds(seconds: number | null): string {
  if (seconds === null || !Number.isFinite(seconds) || seconds < 0) return '—';
  if (seconds < 60) return `${Math.round(seconds)}s`;
  const mins = Math.floor(seconds / 60);
  const remSec = Math.round(seconds % 60);
  if (mins < 60) return remSec > 0 ? `${mins}m ${remSec}s` : `${mins}m`;
  const hrs = Math.floor(mins / 60);
  const remMin = mins % 60;
  return remMin > 0 ? `${hrs}h ${remMin}m` : `${hrs}h`;
}

export function formatRelativeAge(ageSeconds: number | null): string {
  if (ageSeconds === null || ageSeconds < 0) return 'No events';
  if (ageSeconds < 5) return 'Just now';
  if (ageSeconds < 60) return `${Math.floor(ageSeconds)}s ago`;
  const mins = Math.floor(ageSeconds / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

/**
 * Evaluates Database connectivity, Realtime connectivity, Collector health,
 * and Event freshness strictly independently.
 * Never infers an active collector solely from Supabase connectivity.
 */
export function evaluateServiceHealth(params: {
  connectionState: RealtimeConnectionState;
  error: string | null;
  networkEvents: NetworkEvent[];
  trafficMetrics: TrafficMetric[];
  alerts: AnomalyEvent[];
  nowMs?: number;
}): SocServiceHealth {
  const {
    connectionState,
    error,
    networkEvents,
    trafficMetrics,
    alerts,
    nowMs = Date.now(),
  } = params;

  let database: DatabaseHealthStatus = 'CONNECTED';
  if (connectionState === 'loading') {
    database = 'CHECKING';
  } else if (connectionState === 'offline') {
    database = 'OFFLINE';
  } else if (connectionState === 'error' || error) {
    database = 'QUERY_ERROR';
  }

  let realtime: RealtimeHealthStatus = 'SUBSCRIBED';
  if (connectionState === 'offline') {
    realtime = 'OFFLINE';
  } else if (connectionState === 'reconnecting' || connectionState === 'loading') {
    realtime = 'RECONNECTING';
  } else if (connectionState === 'error' || connectionState === 'stale') {
    realtime = 'DISCONNECTED';
  }

  // Collector health is strictly derived from persisted collector records (network_events / traffic_metrics),
  // NEVER from Supabase connectivity alone.
  let latestCollectorMs: number | null = null;
  let latestCollectorSource: string | null = null;

  for (const ev of networkEvents) {
    const ms = parseEpochMs(ev.timestamp || ev.created_at);
    if (ms !== null && (latestCollectorMs === null || ms > latestCollectorMs)) {
      latestCollectorMs = ms;
      latestCollectorSource = ev.source || 'network_collector';
    }
  }

  for (const m of trafficMetrics) {
    const ms = parseEpochMs(m.timestamp || m.created_at);
    if (ms !== null && (latestCollectorMs === null || ms > latestCollectorMs)) {
      latestCollectorMs = ms;
      latestCollectorSource = m.source || 'metrics_collector';
    }
  }

  let collector: CollectorHealthStatus = 'NO_TELEMETRY';
  if (latestCollectorMs !== null) {
    const collectorAgeSec = Math.max(0, (nowMs - latestCollectorMs) / 1000);
    if (collectorAgeSec <= 60) {
      collector = 'ACTIVE';
    } else if (collectorAgeSec <= 300) {
      collector = 'IDLE';
    } else {
      collector = 'STALE';
    }
  }

  // Latest event across all telemetry tables
  let latestEventMs = latestCollectorMs;
  for (const alt of alerts) {
    const ms = parseEpochMs(alt.timestamp);
    if (ms !== null && (latestEventMs === null || ms > latestEventMs)) {
      latestEventMs = ms;
    }
  }

  const latestEventTimestamp =
    latestEventMs !== null ? new Date(latestEventMs).toISOString() : null;
  const latestEventAgeSeconds =
    latestEventMs !== null ? Math.max(0, Math.round((nowMs - latestEventMs) / 1000)) : null;

  let freshness: EventFreshnessStatus = 'NONE';
  if (latestEventAgeSeconds !== null) {
    if (latestEventAgeSeconds <= 60) {
      freshness = 'LIVE';
    } else if (latestEventAgeSeconds <= 300) {
      freshness = 'AGING';
    } else {
      freshness = 'STALE';
    }
  }

  return {
    database,
    realtime,
    collector,
    freshness,
    latestEventTimestamp,
    latestEventAgeSeconds,
    latestCollectorSource,
  };
}

/**
 * Builds bounded, chronological traffic velocity points from persisted `traffic_metrics`
 * or aggregates valid 1-minute buckets from `network_events` when `traffic_metrics` is empty.
 */
export function buildTrafficSeries(params: {
  trafficMetrics: TrafficMetric[];
  networkEvents: NetworkEvent[];
  alerts: AnomalyEvent[];
  maxPoints?: number;
}): TrafficSeriesResult {
  const { trafficMetrics, networkEvents, alerts, maxPoints = 12 } = params;
  const boundedLimit = Math.max(1, Math.min(30, maxPoints));

  if (trafficMetrics.length > 0) {
    const chronological = [...trafficMetrics]
      .sort((a, b) => (parseEpochMs(a.timestamp) ?? 0) - (parseEpochMs(b.timestamp) ?? 0))
      .slice(-boundedLimit);

    const points: TrafficPoint[] = chronological.map((m) => {
      const ms = parseEpochMs(m.timestamp);
      const timeStr = ms !== null ? formatTimeHHMM(ms) : '00:00';
      return {
        time: timeStr,
        throughputGbps: parseFloat((Number(m.throughput_mbps || 0) / 1000).toFixed(3)),
        activeFlows: Number(m.active_connections || 0),
        threatRequests: Number(m.threat_count || 0),
        synPackets: Number(m.inbound_packets || 0),
      };
    });

    return {
      points,
      source: 'traffic_metrics',
      bucketLabel: `Persisted traffic_metrics (last ${points.length} samples)`,
    };
  }

  if (networkEvents.length > 0) {
    const buckets = new Map<
      number,
      {
        totalBytes: number;
        flows: number;
        packets: number;
        threats: number;
      }
    >();

    for (const ev of networkEvents) {
      const ms = parseEpochMs(ev.timestamp || ev.created_at);
      if (ms === null) continue;
      const minuteBucket = Math.floor(ms / 60000) * 60000;
      const cur = buckets.get(minuteBucket) || {
        totalBytes: 0,
        flows: 0,
        packets: 0,
        threats: 0,
      };
      cur.totalBytes += Number(ev.bytes_in || 0) + Number(ev.bytes_out || 0);
      cur.flows += 1;
      cur.packets += Number(ev.packets_in || 0) + Number(ev.packets_out || 0);
      if (String(ev.event_type || '').toLowerCase() === 'alert') {
        cur.threats += 1;
      }
      buckets.set(minuteBucket, cur);
    }

    for (const alt of alerts) {
      const ms = parseEpochMs(alt.timestamp);
      if (ms === null) continue;
      const minuteBucket = Math.floor(ms / 60000) * 60000;
      const cur = buckets.get(minuteBucket);
      if (cur) {
        cur.threats += 1;
      }
    }

    const sortedKeys = Array.from(buckets.keys()).sort((a, b) => a - b).slice(-boundedLimit);
    const points: TrafficPoint[] = sortedKeys.map((bucketMs) => {
      const agg = buckets.get(bucketMs)!;
      // Convert bytes over 60s bucket into Gbps (bytes * 8 / 60 / 1e9)
      const gbps = (agg.totalBytes * 8) / (60 * 1_000_000_000);
      return {
        time: formatTimeHHMM(bucketMs),
        throughputGbps: parseFloat(gbps.toFixed(4)),
        activeFlows: agg.flows,
        threatRequests: agg.threats,
        synPackets: agg.packets,
      };
    });

    if (points.length > 0) {
      return {
        points,
        source: 'network_events_aggregated',
        bucketLabel: `Aggregated from network_events (1m buckets, last ${points.length})`,
      };
    }
  }

  return {
    points: [],
    source: 'none',
    bucketLabel: 'No persisted traffic intervals',
  };
}

/**
 * Calculates deterministic, real-time SOC KPIs from actual persisted events & alerts
 * over explicit, documented time windows.
 */
export function computeSocMetrics(params: {
  networkEvents: NetworkEvent[];
  totalPersistedEvents?: number | null;
  trafficMetrics: TrafficMetric[];
  alerts: AnomalyEvent[];
  incidents?: CyberIncident[];
  trafficSeries: TrafficPoint[];
  rollingWindowSeconds?: number;
  eventWindowMinutes?: number;
  alertWindowMinutes?: number;
  nowMs?: number;
}): SocDashboardMetrics {
  const {
    networkEvents,
    totalPersistedEvents = null,
    alerts,
    incidents = [],
    trafficSeries,
    rollingWindowSeconds = 60,
    eventWindowMinutes = 15,
    alertWindowMinutes = 60,
    nowMs = Date.now(),
  } = params;

  const rollingCutoff = nowMs - rollingWindowSeconds * 1000;
  const eventWindowCutoff = nowMs - eventWindowMinutes * 60 * 1000;
  const alertWindowCutoff = nowMs - alertWindowMinutes * 60 * 1000;

  let eventsInRollingWindow = 0;
  let eventsInWindow = 0;
  let latestEventMs: number | null = null;

  for (const ev of networkEvents) {
    const ms = parseEpochMs(ev.timestamp || ev.created_at);
    if (ms === null) continue;
    if (latestEventMs === null || ms > latestEventMs) latestEventMs = ms;
    if (ms >= rollingCutoff && ms <= nowMs + 5000) {
      eventsInRollingWindow += 1;
    }
    if (ms >= eventWindowCutoff) {
      eventsInWindow += 1;
    }
  }

  let openAlertsCount = 0;
  let openAlertsInWindow = 0;
  let criticalOpenAlerts = 0;
  let highOpenAlerts = 0;
  let mitigatedAlertsCount = 0;

  for (const alt of alerts) {
    const ms = parseEpochMs(alt.timestamp);
    if (ms !== null && (latestEventMs === null || ms > latestEventMs)) {
      latestEventMs = ms;
    }

    const isOpen = alt.status === 'UNREVIEWED' || alt.status === 'CONFIRMED';
    if (isOpen) {
      openAlertsCount += 1;
      if (ms !== null && ms >= alertWindowCutoff) {
        openAlertsInWindow += 1;
      }
      if (alt.severity === 'CRITICAL') criticalOpenAlerts += 1;
      else if (alt.severity === 'HIGH') highOpenAlerts += 1;
    } else if (alt.status === 'MITIGATED' || alt.status === 'DISMISSED') {
      mitigatedAlertsCount += 1;
    }
  }

  const rollingEventsPerSecond = parseFloat(
    (eventsInRollingWindow / Math.max(1, rollingWindowSeconds)).toFixed(2)
  );

  const latestPoint = trafficSeries.length > 0 ? trafficSeries[trafficSeries.length - 1] : null;
  const prevPoint = trafficSeries.length > 1 ? trafficSeries[trafficSeries.length - 2] : null;

  const latestThroughputGbps = latestPoint ? latestPoint.throughputGbps : null;
  const throughputDeltaPct =
    latestPoint && prevPoint && prevPoint.throughputGbps > 0
      ? parseFloat(
          (
            ((latestPoint.throughputGbps - prevPoint.throughputGbps) /
              prevPoint.throughputGbps) *
            100
          ).toFixed(1)
        )
      : null;

  const activeFlows = latestPoint ? latestPoint.activeFlows : null;
  const flowsDeltaPct =
    latestPoint && prevPoint && prevPoint.activeFlows > 0
      ? parseFloat(
          (
            ((latestPoint.activeFlows - prevPoint.activeFlows) / prevPoint.activeFlows) *
            100
          ).toFixed(1)
        )
      : null;

  // --- Database-backed SOC Efficiency KPIs (Alerts/Incident, MTTD, MTTR) ---
  const alertsByIncident = new Map<string, number>();
  for (const alt of alerts) {
    if (alt.incidentId) {
      alertsByIncident.set(alt.incidentId, (alertsByIncident.get(alt.incidentId) || 0) + 1);
    }
  }

  let alertsPerIncident: number | null = null;
  if (incidents.length > 0) {
    let groupedAlerts = 0;
    for (const inc of incidents) {
      const linked = Math.max(
        Array.isArray(inc.related_alerts) ? inc.related_alerts.length : 0,
        typeof inc.alert_count === 'number' ? inc.alert_count : 0,
        alertsByIncident.get(inc.id) || 0,
        inc.alert_id ? 1 : 0
      );
      groupedAlerts += linked;
    }
    if (groupedAlerts > 0) {
      alertsPerIncident = Number((groupedAlerts / incidents.length).toFixed(2));
    } else if (alerts.length > 0) {
      alertsPerIncident = Number((alerts.length / incidents.length).toFixed(2));
    } else {
      alertsPerIncident = 0;
    }
  }

  const mttdSamples: number[] = [];
  for (const inc of incidents) {
    const firstMs = parseEpochMs(inc.first_seen_at);
    const createdMs = parseEpochMs(inc.created_at);
    if (firstMs !== null && createdMs !== null && createdMs >= firstMs) {
      mttdSamples.push((createdMs - firstMs) / 1000);
    }
  }
  if (mttdSamples.length === 0) {
    for (const alt of alerts) {
      const evMs = parseEpochMs(alt.timestamp);
      const detMs = parseEpochMs(alt.detectedAt || alt.createdAt);
      if (evMs !== null && detMs !== null && detMs >= evMs) {
        mttdSamples.push((detMs - evMs) / 1000);
      }
    }
  }
  const mttdSeconds =
    mttdSamples.length > 0
      ? Number((mttdSamples.reduce((a, b) => a + b, 0) / mttdSamples.length).toFixed(1))
      : null;

  const resolvedStatuses = new Set(['RESOLVED', 'CONTAINED', 'MITIGATED']);
  const mttrSamples: number[] = [];
  let resolvedIncidentsCount = 0;
  for (const inc of incidents) {
    if (!resolvedStatuses.has(String(inc.status || '').toUpperCase())) continue;
    resolvedIncidentsCount += 1;
    const startMs = parseEpochMs(inc.first_seen_at || inc.created_at);
    const endMs = parseEpochMs(inc.updated_at);
    if (startMs !== null && endMs !== null && endMs >= startMs) {
      mttrSamples.push((endMs - startMs) / 1000);
    }
  }
  if (mttrSamples.length === 0) {
    for (const alt of alerts) {
      if (alt.status !== 'MITIGATED' && alt.status !== 'DISMISSED') continue;
      const startMs = parseEpochMs(alt.detectedAt || alt.createdAt || alt.timestamp);
      const endMs = parseEpochMs(alt.reviewedAt || alt.updatedAt);
      if (startMs !== null && endMs !== null && endMs >= startMs) {
        mttrSamples.push((endMs - startMs) / 1000);
      }
    }
  }
  const mttrSeconds =
    mttrSamples.length > 0
      ? Number((mttrSamples.reduce((a, b) => a + b, 0) / mttrSamples.length).toFixed(1))
      : null;

  return {
    rollingEventsPerSecond,
    eventsInRollingWindow,
    rollingWindowSeconds,
    eventsInWindow,
    totalPersistedEvents,
    eventWindowMinutes,
    openAlertsCount,
    openAlertsInWindow,
    criticalOpenAlerts,
    highOpenAlerts,
    mitigatedAlertsCount,
    alertWindowMinutes,
    latestThroughputGbps,
    throughputDeltaPct,
    activeFlows,
    flowsDeltaPct,
    latestEventTimestamp: latestEventMs !== null ? new Date(latestEventMs).toISOString() : null,
    incidentCount: incidents.length,
    alertsPerIncident,
    mttdSeconds,
    mttrSeconds,
    resolvedIncidentsCount,
  };
}

export function getAccessibleSeverityMeta(severity: SeverityLevel): {
  label: string;
  badgeClass: string;
  ariaLabel: string;
} {
  switch (severity) {
    case 'CRITICAL':
      return {
        label: 'CRITICAL',
        badgeClass: 'bg-[#fde8e8] text-[#a61b1b] border border-[#f5b4b4]',
        ariaLabel: 'Critical severity alert',
      };
    case 'HIGH':
      return {
        label: 'HIGH',
        badgeClass: 'bg-[#fdf3e1] text-[#8a5d0b] border border-[#f0cf8e]',
        ariaLabel: 'High severity alert',
      };
    case 'MEDIUM':
      return {
        label: 'MEDIUM',
        badgeClass: 'bg-[#e3f2fd] text-[#0d47a1] border border-[#90caf9]',
        ariaLabel: 'Medium severity alert',
      };
    case 'LOW':
    default:
      return {
        label: 'LOW',
        badgeClass: 'bg-[#e8f5e9] text-[#1b5e20] border border-[#a5d6a7]',
        ariaLabel: 'Low severity alert',
      };
  }
}
