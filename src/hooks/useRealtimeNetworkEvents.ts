import { useCallback, useMemo } from 'react';
import { supabase } from '../lib/supabase';
import { NetworkEvent, TrafficMetric } from '../types/network';
import { RealtimeConnectionState, SupabaseClientLike } from '../lib/realtimeStream';
import { useRealtimeController } from './useRealtimeController';

export interface NetworkEventsFilter {
  protocol?: string;
  eventType?: string;
  search?: string;
  sinceIso?: string;
}

export interface TrafficMetricsFilter {
  sinceIso?: string;
}

export interface UseRealtimeNetworkEventsOptions {
  includeEvents?: boolean;
  includeMetrics?: boolean;
  eventsPage?: number;
  eventsPageSize?: number;
  metricsPage?: number;
  metricsPageSize?: number;
  filters?: NetworkEventsFilter;
  metricsFilters?: TrafficMetricsFilter;
  client?: SupabaseClientLike | null;
}

export function normalizeNetworkEvent(row: Record<string, any>): NetworkEvent {
  return {
    id: String(row.id || ''),
    timestamp: row.timestamp || row.created_at || new Date(0).toISOString(),
    source_ip: row.source_ip ?? null,
    source_port: row.source_port ?? null,
    destination_ip: row.destination_ip ?? null,
    destination_port: row.destination_port ?? null,
    protocol: row.protocol ?? null,
    event_type: row.event_type ?? null,
    bytes_in: Number(row.bytes_in || 0),
    bytes_out: Number(row.bytes_out || 0),
    packets_in: Number(row.packets_in || 0),
    packets_out: Number(row.packets_out || 0),
    duration: row.duration !== undefined && row.duration !== null ? Number(row.duration) : null,
    application: row.application ?? null,
    source: row.source ?? null,
    raw_event: (row.raw_event as Record<string, unknown> | null) ?? null,
    created_at: row.created_at || row.timestamp || new Date(0).toISOString(),
  };
}

export function normalizeTrafficMetric(row: Record<string, any>): TrafficMetric {
  return {
    id: String(row.id || ''),
    timestamp: row.timestamp || row.created_at || new Date(0).toISOString(),
    throughput_mbps: Number(row.throughput_mbps || 0),
    packets_per_second: Number(row.packets_per_second || 0),
    active_connections: Number(row.active_connections || 0),
    inbound_bytes: Number(row.inbound_bytes || 0),
    outbound_bytes: Number(row.outbound_bytes || 0),
    inbound_packets: Number(row.inbound_packets || 0),
    outbound_packets: Number(row.outbound_packets || 0),
    threat_count: Number(row.threat_count || 0),
    source: row.source ?? null,
    created_at: row.created_at || row.timestamp || new Date(0).toISOString(),
  };
}

function matchesNetworkEventFilter(item: NetworkEvent, filters?: NetworkEventsFilter): boolean {
  if (!filters) return true;
  if (
    filters.protocol &&
    filters.protocol !== 'ALL' &&
    String(item.protocol || '').toUpperCase() !== filters.protocol.toUpperCase()
  ) {
    return false;
  }
  if (
    filters.eventType &&
    filters.eventType !== 'ALL' &&
    String(item.event_type || '').toLowerCase() !== filters.eventType.toLowerCase()
  ) {
    return false;
  }
  if (filters.search && filters.search.trim()) {
    const q = filters.search.trim().toLowerCase();
    const hit =
      (item.source_ip || '').toLowerCase().includes(q) ||
      (item.destination_ip || '').toLowerCase().includes(q) ||
      (item.application || '').toLowerCase().includes(q) ||
      (item.protocol || '').toLowerCase().includes(q);
    if (!hit) return false;
  }
  if (filters.sinceIso) {
    const itemMs = Date.parse(item.timestamp);
    const sinceMs = Date.parse(filters.sinceIso);
    if (Number.isFinite(itemMs) && Number.isFinite(sinceMs) && itemMs < sinceMs) {
      return false;
    }
  }
  return true;
}

function matchesMetricFilter(item: TrafficMetric, filters?: TrafficMetricsFilter): boolean {
  if (!filters?.sinceIso) return true;
  const itemMs = Date.parse(item.timestamp);
  const sinceMs = Date.parse(filters.sinceIso);
  if (Number.isFinite(itemMs) && Number.isFinite(sinceMs) && itemMs < sinceMs) {
    return false;
  }
  return true;
}

function applyNetworkQueryFilters(query: any, filters?: NetworkEventsFilter): any {
  if (!filters) return query;
  let q = query;
  if (filters.protocol && filters.protocol !== 'ALL') {
    q = q.ilike('protocol', filters.protocol);
  }
  if (filters.eventType && filters.eventType !== 'ALL') {
    q = q.ilike('event_type', filters.eventType);
  }
  if (filters.sinceIso) {
    q = q.gte('timestamp', filters.sinceIso);
  }
  if (filters.search && filters.search.trim()) {
    const term = filters.search.trim().replace(/[,%()]/g, '');
    if (term) {
      q = q.or(`source_ip.ilike.%${term}%,destination_ip.ilike.%${term}%,application.ilike.%${term}%`);
    }
  }
  return q;
}

function applyMetricsQueryFilters(query: any, filters?: TrafficMetricsFilter): any {
  if (!filters?.sinceIso) return query;
  return query.gte('timestamp', filters.sinceIso);
}

function combineStates(
  activeStates: RealtimeConnectionState[]
): RealtimeConnectionState {
  if (activeStates.length === 0) return 'connected';
  if (activeStates.includes('offline')) return 'offline';
  if (activeStates.includes('error')) return 'error';
  if (activeStates.includes('reconnecting')) return 'reconnecting';
  if (activeStates.includes('loading')) return 'loading';
  if (activeStates.includes('stale')) return 'stale';
  return 'connected';
}

export function useRealtimeNetworkEvents(options: UseRealtimeNetworkEventsOptions = {}) {
  const {
    includeEvents = true,
    includeMetrics = true,
    eventsPage = 1,
    eventsPageSize = 50,
    metricsPage = 1,
    metricsPageSize = 30,
    filters,
    metricsFilters,
    client = supabase,
  } = options;

  const normalizedFilters = useMemo(
    () => ({
      protocol: filters?.protocol ?? 'ALL',
      eventType: filters?.eventType ?? 'ALL',
      search: filters?.search ?? '',
      sinceIso: filters?.sinceIso,
    }),
    [filters?.protocol, filters?.eventType, filters?.search, filters?.sinceIso]
  );

  const normalizedMetricsFilters = useMemo(
    () => ({
      sinceIso: metricsFilters?.sinceIso,
    }),
    [metricsFilters?.sinceIso]
  );

  const eventsStream = useRealtimeController<NetworkEvent, NetworkEventsFilter>({
    enabled: includeEvents,
    client,
    table: 'network_events',
    orderBy: 'timestamp',
    resyncColumn: 'timestamp',
    ascending: false,
    page: eventsPage,
    pageSize: eventsPageSize,
    events: ['INSERT', 'UPDATE'],
    filters: normalizedFilters,
    normalize: normalizeNetworkEvent,
    getId: (item) => item.id,
    getTimestamp: (item) => item.timestamp,
    matchesFilter: matchesNetworkEventFilter,
    applyQueryFilters: applyNetworkQueryFilters,
    channelPrefix: 'realtime:network_events',
  });

  const metricsStream = useRealtimeController<TrafficMetric, TrafficMetricsFilter>({
    enabled: includeMetrics,
    client,
    table: 'traffic_metrics',
    orderBy: 'timestamp',
    resyncColumn: 'timestamp',
    ascending: false,
    page: metricsPage,
    pageSize: metricsPageSize,
    events: ['INSERT', 'UPDATE'],
    filters: normalizedMetricsFilters,
    normalize: normalizeTrafficMetric,
    getId: (item) => item.id,
    getTimestamp: (item) => item.timestamp,
    matchesFilter: matchesMetricFilter,
    applyQueryFilters: applyMetricsQueryFilters,
    channelPrefix: 'realtime:traffic_metrics',
  });

  const activeStreams = [
    ...(includeEvents ? [eventsStream] : []),
    ...(includeMetrics ? [metricsStream] : []),
  ];

  const connectionState = combineStates(activeStreams.map((s) => s.connectionState));
  const loading = activeStreams.some((s) => s.loading);
  const connected = activeStreams.length > 0 && activeStreams.every((s) => s.connected);
  const reconnecting = activeStreams.some((s) => s.reconnecting);
  const offline = activeStreams.some((s) => s.offline);
  const stale = activeStreams.some((s) => s.stale);
  const error = activeStreams.map((s) => s.error).find(Boolean) || null;

  const reload = useCallback(async () => {
    await Promise.all([
      ...(includeEvents ? [eventsStream.reload()] : []),
      ...(includeMetrics ? [metricsStream.reload()] : []),
    ]);
  }, [includeEvents, includeMetrics, eventsStream.reload, metricsStream.reload]);

  return {
    networkEvents: eventsStream.items,
    trafficMetrics: metricsStream.items,
    loading,
    connected,
    reconnecting,
    offline,
    stale,
    error,
    connectionState,
    isLive: connected,
    lastSyncedAt: eventsStream.lastSyncedAt || metricsStream.lastSyncedAt,
    pendingNewEventsCount: eventsStream.pendingNewCount,
    eventsTotalCount: eventsStream.totalCount,
    eventsHasMore: eventsStream.hasMore,
    reload,
  };
}
