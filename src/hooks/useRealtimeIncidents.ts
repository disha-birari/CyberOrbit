import { useCallback, useMemo, useState } from 'react';
import { supabase } from '../lib/supabase';
import { CyberIncident, IncidentStatusType, SeverityLevel } from '../types';
import {
  classifySupabaseError,
  RealtimeConnectionState,
  SupabaseClientLike,
} from '../lib/realtimeStream';
import { useRealtimeController } from './useRealtimeController';
import { authorizedFetch } from '../lib/apiClient';

export interface NotificationRecord {
  id: string;
  title: string;
  message: string;
  severity: SeverityLevel | 'INFO';
  is_read: boolean;
  link?: string;
  created_at: string;
}

export interface IncidentsFilter {
  status?: string;
  severity?: string;
  search?: string;
}

export interface UseRealtimeIncidentsOptions {
  enabled?: boolean;
  includeNotifications?: boolean;
  page?: number;
  pageSize?: number;
  notificationsPageSize?: number;
  filters?: IncidentsFilter;
  client?: SupabaseClientLike | null;
}

export function normalizeIncidentRecord(row: Record<string, any>): CyberIncident {
  return {
    id: String(row.id || row.incident_id || ''),
    alert_id: row.alert_id,
    title: row.title || row.summary || 'Security Incident',
    severity: (row.severity || 'MEDIUM') as SeverityLevel,
    status: (row.status || 'OPEN') as IncidentStatusType,
    source_ip: row.source_ip || row.ip || '0.0.0.0',
    target_asset: row.target_asset || row.asset || 'internal-asset',
    attack_vector: row.attack_vector || row.attackVector || 'Network Spike',
    confidence: typeof row.confidence === 'number' ? row.confidence : 80,
    risk_score:
      typeof row.risk_score === 'number'
        ? row.risk_score
        : row.severity === 'CRITICAL'
          ? 88
          : row.severity === 'HIGH'
            ? 68
            : 45,
    summary: row.summary || row.payload_snippet || '',
    assigned_to: row.assigned_to || 'Unassigned',
    rule_ids: Array.isArray(row.rule_ids) ? row.rule_ids : ['RL-2001'],
    alert_count: typeof row.alert_count === 'number' ? row.alert_count : 1,
    evidence_summary: row.evidence_summary || row.summary || '',
    related_alerts: Array.isArray(row.related_alerts) ? row.related_alerts : [],
    first_seen_at: row.first_seen_at || row.created_at || new Date(0).toISOString(),
    last_seen_at: row.last_seen_at || row.updated_at || new Date(0).toISOString(),
    created_at: row.created_at || new Date(0).toISOString(),
    updated_at: row.updated_at || row.created_at || new Date(0).toISOString(),
  };
}

export function normalizeNotificationRecord(row: Record<string, any>): NotificationRecord {
  return {
    id: String(row.id || ''),
    title: String(row.title || 'Security Notification'),
    message: String(row.message || ''),
    severity: (row.severity || 'INFO') as NotificationRecord['severity'],
    is_read: Boolean(row.is_read),
    link: row.link,
    created_at: row.created_at || new Date(0).toISOString(),
  };
}

function matchesIncidentFilter(item: CyberIncident, filters?: IncidentsFilter): boolean {
  if (!filters) return true;
  if (
    filters.status &&
    filters.status !== 'ALL' &&
    item.status.toUpperCase() !== filters.status.toUpperCase()
  ) {
    return false;
  }
  if (
    filters.severity &&
    filters.severity !== 'ALL' &&
    item.severity.toUpperCase() !== filters.severity.toUpperCase()
  ) {
    return false;
  }
  if (filters.search && filters.search.trim()) {
    const q = filters.search.trim().toLowerCase();
    const hit =
      item.title.toLowerCase().includes(q) ||
      item.id.toLowerCase().includes(q) ||
      item.source_ip.toLowerCase().includes(q) ||
      item.target_asset.toLowerCase().includes(q);
    if (!hit) return false;
  }
  return true;
}

function applyIncidentQueryFilters(query: any, filters?: IncidentsFilter): any {
  if (!filters) return query;
  let q = query;
  if (filters.status && filters.status !== 'ALL') {
    q = q.eq('status', filters.status);
  }
  if (filters.severity && filters.severity !== 'ALL') {
    q = q.eq('severity', filters.severity);
  }
  if (filters.search && filters.search.trim()) {
    const term = filters.search.trim().replace(/[,%()]/g, '');
    if (term) {
      q = q.or(`title.ilike.%${term}%,source_ip.ilike.%${term}%,target_asset.ilike.%${term}%`);
    }
  }
  return q;
}

function combineStates(states: RealtimeConnectionState[]): RealtimeConnectionState {
  if (states.length === 0) return 'connected';
  if (states.includes('offline')) return 'offline';
  if (states.includes('error')) return 'error';
  if (states.includes('reconnecting')) return 'reconnecting';
  if (states.includes('loading')) return 'loading';
  if (states.includes('stale')) return 'stale';
  return 'connected';
}

export function useRealtimeIncidents(options: UseRealtimeIncidentsOptions = {}) {
  const {
    enabled = true,
    includeNotifications = false,
    page = 1,
    pageSize = 30,
    notificationsPageSize = 20,
    filters,
    client = supabase,
  } = options;

  const [mutationError, setMutationError] = useState<string | null>(null);

  const normalizedFilters = useMemo(
    () => ({
      status: filters?.status ?? 'ALL',
      severity: filters?.severity ?? 'ALL',
      search: filters?.search ?? '',
    }),
    [filters?.status, filters?.severity, filters?.search]
  );

  const incidentsStream = useRealtimeController<CyberIncident, IncidentsFilter>({
    enabled,
    client,
    table: 'incidents',
    orderBy: 'created_at',
    resyncColumn: 'updated_at',
    ascending: false,
    page,
    pageSize,
    events: ['INSERT', 'UPDATE'],
    filters: normalizedFilters,
    normalize: normalizeIncidentRecord,
    getId: (item) => item.id,
    getTimestamp: (item) => item.updated_at || item.created_at,
    matchesFilter: matchesIncidentFilter,
    applyQueryFilters: applyIncidentQueryFilters,
    channelPrefix: 'realtime:incidents',
  });

  const notificationsStream = useRealtimeController<NotificationRecord>({
    enabled: enabled && includeNotifications,
    client,
    table: 'notifications',
    orderBy: 'created_at',
    resyncColumn: 'created_at',
    ascending: false,
    page: 1,
    pageSize: notificationsPageSize,
    events: ['INSERT', 'UPDATE'],
    normalize: normalizeNotificationRecord,
    getId: (item) => item.id,
    getTimestamp: (item) => item.created_at,
    channelPrefix: 'realtime:notifications',
  });

  const activeStreams = [
    ...(enabled ? [incidentsStream] : []),
    ...(enabled && includeNotifications ? [notificationsStream] : []),
  ];

  const connectionState = combineStates(activeStreams.map((s) => s.connectionState));
  const loading = activeStreams.some((s) => s.loading);
  const connected = activeStreams.length > 0 && activeStreams.every((s) => s.connected);
  const reconnecting = activeStreams.some((s) => s.reconnecting);
  const offline = activeStreams.some((s) => s.offline);
  const stale = activeStreams.some((s) => s.stale);
  const error =
    mutationError || activeStreams.map((s) => s.error).find(Boolean) || null;

  const updateIncidentStatus = useCallback(
    async (
      incidentId: string,
      newStatus: IncidentStatusType
    ): Promise<{ ok: boolean; error?: string }> => {
      const previous = incidentsStream.items;
      setMutationError(null);
      const updatedAt = new Date().toISOString();

      incidentsStream.applyLocalMutation((prev) =>
        prev.map((inc) =>
          inc.id === incidentId ? { ...inc, status: newStatus, updated_at: updatedAt } : inc
        )
      );

      if (!client) {
        const msg = 'Cannot update incident status while Supabase client is offline.';
        incidentsStream.applyLocalMutation(() => previous);
        setMutationError(msg);
        return { ok: false, error: msg };
      }

      try {
        const { data, error: updateErr } = await client
          .from('incidents')
          .update({
            status: newStatus,
            updated_at: updatedAt,
          })
          .eq('id', incidentId)
          .select();

        if (updateErr) throw updateErr;
        if (!data || data.length === 0) {
          throw new Error('Incident status update blocked by Row Level Security or record not found.');
        }

        const normalized = normalizeIncidentRecord(data[0]);
        incidentsStream.applyLocalMutation((prev) =>
          prev
            .map((inc) => (inc.id === normalized.id ? normalized : inc))
            .filter((inc) => matchesIncidentFilter(inc, normalizedFilters))
        );
        if (newStatus === 'RESOLVED') {
          void authorizedFetch('/api/incidents/embed', {
            method: 'POST',
            body: JSON.stringify({ incident: normalized }),
          }).catch(() => { });
        }
        return { ok: true };
      } catch (err) {
        const classified = classifySupabaseError(err);
        incidentsStream.applyLocalMutation(() => previous);
        setMutationError(classified.message);
        return { ok: false, error: classified.message };
      }
    },
    [client, normalizedFilters, incidentsStream.items, incidentsStream.applyLocalMutation]
  );

  const assignAnalyst = useCallback(
    async (
      incidentId: string,
      analystName: string
    ): Promise<{ ok: boolean; error?: string }> => {
      const previous = incidentsStream.items;
      setMutationError(null);
      const updatedAt = new Date().toISOString();

      incidentsStream.applyLocalMutation((prev) =>
        prev.map((inc) =>
          inc.id === incidentId
            ? { ...inc, assigned_to: analystName, updated_at: updatedAt }
            : inc
        )
      );

      if (!client) {
        const msg = 'Cannot assign analyst while Supabase client is offline.';
        incidentsStream.applyLocalMutation(() => previous);
        setMutationError(msg);
        return { ok: false, error: msg };
      }

      try {
        const { data, error: updateErr } = await client
          .from('incidents')
          .update({
            assigned_to: analystName,
            updated_at: updatedAt,
          })
          .eq('id', incidentId)
          .select();

        if (updateErr) throw updateErr;
        if (!data || data.length === 0) {
          throw new Error('Analyst assignment blocked by Row Level Security or record not found.');
        }

        const normalized = normalizeIncidentRecord(data[0]);
        incidentsStream.applyLocalMutation((prev) =>
          prev.map((inc) => (inc.id === normalized.id ? normalized : inc))
        );
        return { ok: true };
      } catch (err) {
        const classified = classifySupabaseError(err);
        incidentsStream.applyLocalMutation(() => previous);
        setMutationError(classified.message);
        return { ok: false, error: classified.message };
      }
    },
    [client, incidentsStream.items, incidentsStream.applyLocalMutation]
  );

  const markNotificationRead = useCallback(
    async (notificationId: string): Promise<{ ok: boolean; error?: string }> => {
      const previous = notificationsStream.items;
      setMutationError(null);

      notificationsStream.applyLocalMutation((prev) =>
        prev.map((n) => (n.id === notificationId ? { ...n, is_read: true } : n))
      );

      if (!client) {
        const msg = 'Cannot mark notification read while Supabase client is offline.';
        notificationsStream.applyLocalMutation(() => previous);
        setMutationError(msg);
        return { ok: false, error: msg };
      }

      try {
        const { data, error: updateErr } = await client
          .from('notifications')
          .update({ is_read: true })
          .eq('id', notificationId)
          .select();

        if (updateErr) throw updateErr;
        if (!data || data.length === 0) {
          throw new Error('Notification update blocked by Row Level Security or record not found.');
        }
        return { ok: true };
      } catch (err) {
        const classified = classifySupabaseError(err);
        notificationsStream.applyLocalMutation(() => previous);
        setMutationError(classified.message);
        return { ok: false, error: classified.message };
      }
    },
    [client, notificationsStream.items, notificationsStream.applyLocalMutation]
  );

  const setIncidents = useCallback(
    (updater: CyberIncident[] | ((prev: CyberIncident[]) => CyberIncident[])) => {
      if (typeof updater === 'function') {
        incidentsStream.applyLocalMutation(updater);
      } else {
        incidentsStream.applyLocalMutation(() => updater);
      }
    },
    [incidentsStream.applyLocalMutation]
  );

  const reload = useCallback(async () => {
    setMutationError(null);
    await Promise.all([
      incidentsStream.reload(),
      ...(includeNotifications ? [notificationsStream.reload()] : []),
    ]);
  }, [includeNotifications, incidentsStream.reload, notificationsStream.reload]);

  return {
    incidents: incidentsStream.items,
    setIncidents,
    notifications: notificationsStream.items,
    loading,
    connected,
    reconnecting,
    offline,
    stale,
    error,
    connectionState,
    isLive: connected,
    lastSyncedAt: incidentsStream.lastSyncedAt || notificationsStream.lastSyncedAt,
    pendingNewCount: incidentsStream.pendingNewCount,
    totalCount: incidentsStream.totalCount,
    hasMore: incidentsStream.hasMore,
    reload,
    updateIncidentStatus,
    assignAnalyst,
    markNotificationRead,
  };
}
