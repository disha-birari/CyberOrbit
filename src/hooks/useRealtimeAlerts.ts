import { useCallback, useEffect, useMemo, useState } from 'react';
import { supabase } from '../lib/supabase';
import {
  AlertStatusType,
  AnomalyEvent,
  SeverityLevel,
} from '../types';
import { SupabaseClientLike } from '../lib/realtimeStream';
import { useRealtimeController } from './useRealtimeController';
import {
  AlertActorContext,
  AlertTransitionResult,
  createAlertNote,
  executeAlertStatusTransition,
  normalizeAlertRow,
} from '../lib/alertWorkflow';

export interface AlertsFilter {
  severity?: SeverityLevel | 'ALL';
  status?: AnomalyEvent['status'] | 'ALL';
  search?: string;
}

export interface UseRealtimeAlertsOptions {
  enabled?: boolean;
  page?: number;
  pageSize?: number;
  filters?: AlertsFilter;
  client?: SupabaseClientLike | null;
}

/**
 * Normalizes raw Supabase database row to AnomalyEvent TypeScript model.
 */
export function normalizeAlertRecord(row: Record<string, any>): AnomalyEvent {
  return normalizeAlertRow(row);
}

function matchesAlertFilter(item: AnomalyEvent, filters?: AlertsFilter): boolean {
  if (!filters) return true;
  if (filters.severity && filters.severity !== 'ALL' && item.severity !== filters.severity) {
    return false;
  }
  if (filters.status && filters.status !== 'ALL' && item.status !== filters.status) {
    return false;
  }
  if (filters.search && filters.search.trim()) {
    const q = filters.search.trim().toLowerCase();
    const matchesText =
      item.event.toLowerCase().includes(q) ||
      item.ip.toLowerCase().includes(q) ||
      (item.destIp || '').toLowerCase().includes(q) ||
      item.asset.toLowerCase().includes(q) ||
      (item.ruleId || '').toLowerCase().includes(q) ||
      (item.ruleName || '').toLowerCase().includes(q) ||
      (item.attackVector || '').toLowerCase().includes(q);
    if (!matchesText) return false;
  }
  return true;
}

function applyAlertQueryFilters(query: any, filters?: AlertsFilter): any {
  if (!filters) return query;
  let q = query;
  if (filters.severity && filters.severity !== 'ALL') {
    q = q.eq('severity', filters.severity);
  }
  if (filters.status && filters.status !== 'ALL') {
    q = q.eq('status', filters.status);
  }
  if (filters.search && filters.search.trim()) {
    const term = filters.search.trim().replace(/[,%()]/g, '');
    if (term) {
      q = q.or(
        `event.ilike.%${term}%,ip.ilike.%${term}%,dest_ip.ilike.%${term}%,asset.ilike.%${term}%,attack_vector.ilike.%${term}%`
      );
    }
  }
  return q;
}

export function useRealtimeAlerts(options: UseRealtimeAlertsOptions = {}) {
  const {
    enabled = true,
    page = 1,
    pageSize = 50,
    filters,
    client = supabase,
  } = options;

  const [mutationError, setMutationError] = useState<string | null>(null);
  const [updatingAlertId, setUpdatingAlertId] = useState<string | null>(null);
  const [sseConnected, setSseConnected] = useState(false);

  const normalizedFilters = useMemo(
    () => ({
      severity: filters?.severity ?? 'ALL',
      status: filters?.status ?? 'ALL',
      search: filters?.search ?? '',
    }),
    [filters?.severity, filters?.status, filters?.search]
  );

  const stream = useRealtimeController<AnomalyEvent, AlertsFilter>({
    enabled,
    client,
    table: 'alerts',
    orderBy: 'detected_at',
    resyncColumn: 'detected_at',
    ascending: false,
    page,
    pageSize,
    events: ['INSERT', 'UPDATE'],
    filters: normalizedFilters,
    normalize: normalizeAlertRecord,
    getId: (item) => item.id,
    getTimestamp: (item) => item.timestamp,
    matchesFilter: matchesAlertFilter,
    applyQueryFilters: applyAlertQueryFilters,
    channelPrefix: 'realtime:alerts',
  });

  useEffect(() => {
    if (!enabled || typeof EventSource === 'undefined') {
      setSseConnected(false);
      return;
    }

    const source = new EventSource('/api/alerts/stream');
    source.addEventListener('connected', () => setSseConnected(true));
    source.addEventListener('alert', (evt) => {
      try {
        const raw = JSON.parse((evt as MessageEvent).data);
        const normalized = normalizeAlertRecord(raw);
        if (!matchesAlertFilter(normalized, normalizedFilters)) return;
        stream.applyLocalMutation((prev) =>
          [normalized, ...prev.filter((item) => item.id !== normalized.id)].slice(0, pageSize)
        );
      } catch {
        // Ignore malformed SSE frames
      }
    });
    source.onerror = () => setSseConnected(false);

    return () => {
      setSseConnected(false);
      source.close();
    };
  }, [enabled, normalizedFilters, pageSize, stream.applyLocalMutation]);

  const transitionAlertStatus = useCallback(
    async (params: {
      alertId: string;
      newStatus: AlertStatusType;
      expectedVersion?: number;
      reason?: string;
      assignedTo?: string;
      actor?: AlertActorContext;
    }): Promise<AlertTransitionResult> => {
      const target = stream.items.find((a) => a.id === params.alertId);
      const currentStatus: AlertStatusType = target?.status || 'UNREVIEWED';
      const expectedVersion = params.expectedVersion ?? target?.version ?? 1;

      setMutationError(null);
      setUpdatingAlertId(params.alertId);

      try {
        // Wait strictly for database persistence before reflecting new status in UI
        const result = await executeAlertStatusTransition({
          client,
          alertId: params.alertId,
          currentStatus,
          newStatus: params.newStatus,
          expectedVersion,
          reason: params.reason,
          assignedTo: params.assignedTo,
          actor: params.actor ?? { role: 'ANALYST' },
        });

        if (!result.ok || !result.alert) {
          setMutationError(result.error || 'Failed to persist alert status change.');
          return result;
        }

        const persisted = result.alert;
        stream.applyLocalMutation((prev) =>
          prev
            .map((a) => (a.id === persisted.id ? persisted : a))
            .filter((a) => matchesAlertFilter(a, normalizedFilters))
        );
        return result;
      } finally {
        setUpdatingAlertId((curr) => (curr === params.alertId ? null : curr));
      }
    },
    [client, normalizedFilters, stream.items, stream.applyLocalMutation]
  );

  const updateAlertStatus = useCallback(
    async (
      alertId: string,
      newStatus: AnomalyEvent['status'],
      actor?: AlertActorContext
    ): Promise<AlertTransitionResult> => {
      return transitionAlertStatus({ alertId, newStatus, actor });
    },
    [transitionAlertStatus]
  );

  const addAlertNote = useCallback(
    async (
      alertId: string,
      note: string,
      actor?: AlertActorContext
    ) => {
      setMutationError(null);
      const res = await createAlertNote({
        client,
        alertId,
        note,
        actor: actor ?? { role: 'ANALYST' },
      });
      if (!res.ok) {
        setMutationError(res.error || 'Failed to save investigation note.');
      }
      return res;
    },
    [client]
  );

  const clearMutationError = useCallback(() => setMutationError(null), []);

  const setAlerts = useCallback(
    (updater: AnomalyEvent[] | ((prev: AnomalyEvent[]) => AnomalyEvent[])) => {
      if (typeof updater === 'function') {
        stream.applyLocalMutation(updater);
      } else {
        stream.applyLocalMutation(() => updater);
      }
    },
    [stream.applyLocalMutation]
  );

  return {
    alerts: stream.items,
    setAlerts,
    sseConnected,
    loading: stream.loading,
    connected: stream.connected,
    reconnecting: stream.reconnecting,
    offline: stream.offline,
    stale: stream.stale,
    error: mutationError || stream.error,
    mutationError,
    clearMutationError,
    updatingAlertId,
    connectionState: stream.connectionState,
    lastSyncedAt: stream.lastSyncedAt,
    pendingNewCount: stream.pendingNewCount,
    totalCount: stream.totalCount,
    page: stream.page,
    pageSize: stream.pageSize,
    hasMore: stream.hasMore,
    isLive: stream.isLive,
    reload: stream.reload,
    transitionAlertStatus,
    updateAlertStatus,
    addAlertNote,
  };
}
