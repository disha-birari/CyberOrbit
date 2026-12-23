import { useCallback, useMemo, useState } from 'react';
import { supabase } from '../lib/supabase';
import { ThreatVector } from '../types';
import { classifySupabaseError, SupabaseClientLike } from '../lib/realtimeStream';
import { logAuditAction } from '../lib/auditLogger';
import { useRealtimeController } from './useRealtimeController';

export interface ThreatIndicatorRecord {
  id: string;
  origin: string;
  target: string;
  originCode: string;
  targetCode: string;
  riskScore: number;
  riskLabel: string;
  attackType: string;
  isIsolated: boolean;
  lastUpdated: string;
}

export interface UseRealtimeThreatIntelOptions {
  enabled?: boolean;
  page?: number;
  pageSize?: number;
  client?: SupabaseClientLike | null;
}

export function normalizeThreatIndicator(item: Record<string, any>): ThreatIndicatorRecord {
  const hasScore = typeof item.risk_score === 'number' && !Number.isNaN(item.risk_score);
  const score = hasScore ? item.risk_score : 0;
  return {
    id: String(item.id || ''),
    origin: item.origin || 'Unknown Origin',
    target: item.target || 'Unknown Target',
    originCode: item.origin_code || 'XX',
    targetCode: item.target_code || 'XX',
    riskScore: score,
    riskLabel: item.risk_label
      ? `${item.risk_label}${hasScore ? ` ${score}/100` : ''}`
      : hasScore
      ? `Risk ${score}/100`
      : 'Unscored',
    attackType: item.attack_type || 'Network Intrusion',
    isIsolated: Boolean(item.is_isolated),
    lastUpdated: item.last_updated || item.created_at || new Date(0).toISOString(),
  };
}

export function useRealtimeThreatIntel(options: UseRealtimeThreatIntelOptions = {}) {
  const {
    enabled = true,
    page = 1,
    pageSize = 50,
    client = supabase,
  } = options;

  const [mutationError, setMutationError] = useState<string | null>(null);

  const stream = useRealtimeController<ThreatIndicatorRecord>({
    enabled,
    client,
    table: 'threat_indicators',
    orderBy: 'risk_score',
    resyncColumn: 'last_updated',
    ascending: false,
    page,
    pageSize,
    events: ['INSERT', 'UPDATE'],
    normalize: normalizeThreatIndicator,
    getId: (item) => item.id,
    channelPrefix: 'realtime:threat_indicators',
  });

  const topIndicator =
    stream.items.find((item) => !item.isIsolated) || stream.items[0] || null;

  const primaryVector: ThreatVector | null = useMemo(() => {
    if (!topIndicator) return null;
    return {
      origin: topIndicator.origin,
      target: topIndicator.target,
      originCode: topIndicator.originCode,
      targetCode: topIndicator.targetCode,
      riskScore: topIndicator.riskScore,
      riskLabel: topIndicator.riskLabel,
      attackType: topIndicator.attackType,
      isIsolated: topIndicator.isIsolated,
    };
  }, [topIndicator]);

  const isolateThreatVector = useCallback(
    async (id?: string): Promise<{ ok: boolean; error?: string }> => {
      const targetId = id || topIndicator?.id;
      if (!targetId) {
        const msg = 'No active threat indicator ID available to isolate.';
        setMutationError(msg);
        return { ok: false, error: msg };
      }

      const previous = stream.items;
      const nowIso = new Date().toISOString();
      setMutationError(null);

      stream.applyLocalMutation((prev) =>
        prev.map((item) =>
          item.id === targetId ? { ...item, isIsolated: true, lastUpdated: nowIso } : item
        )
      );

      if (!client) {
        const msg = 'Cannot isolate threat vector while Supabase client is offline.';
        stream.applyLocalMutation(() => previous);
        setMutationError(msg);
        return { ok: false, error: msg };
      }

      try {
        const { data, error } = await client
          .from('threat_indicators')
          .update({ is_isolated: true, last_updated: nowIso })
          .eq('id', targetId)
          .select();

        if (error) throw error;
        if (!data || data.length === 0) {
          throw new Error('Threat isolation blocked by Row Level Security or record not found.');
        }

        const updated = normalizeThreatIndicator(data[0]);
        stream.applyLocalMutation((prev) =>
          prev.map((item) => (item.id === updated.id ? updated : item))
        );
        void logAuditAction({
          user: 'SOC_OPERATOR',
          action: 'RESPONSE_APPROVED',
          entity: updated.id,
          old_value: { is_isolated: false },
          new_value: { is_isolated: true, origin: updated.origin, target: updated.target },
        });
        return { ok: true };
      } catch (err) {
        const classified = classifySupabaseError(err);
        stream.applyLocalMutation(() => previous);
        setMutationError(classified.message);
        return { ok: false, error: classified.message };
      }
    },
    [client, topIndicator?.id, stream.items, stream.applyLocalMutation]
  );

  return {
    indicators: stream.items,
    primaryVector,
    primaryVectorId: topIndicator?.id ?? null,
    loading: stream.loading,
    connected: stream.connected,
    reconnecting: stream.reconnecting,
    offline: stream.offline,
    stale: stream.stale,
    error: mutationError || stream.error,
    connectionState: stream.connectionState,
    isLive: stream.isLive,
    lastSyncedAt: stream.lastSyncedAt,
    isolateThreatVector,
    reload: stream.reload,
  };
}
