import { useCallback, useState } from 'react';
import { supabase } from '../lib/supabase';
import { SecurityRule } from '../types';
import { classifySupabaseError, SupabaseClientLike } from '../lib/realtimeStream';
import { useRealtimeController } from './useRealtimeController';

export interface UseRealtimeRulesOptions {
  enabled?: boolean;
  page?: number;
  pageSize?: number;
  client?: SupabaseClientLike | null;
}

export function normalizeSecurityRule(row: Record<string, any>): SecurityRule {
  return {
    id: String(row.id || ''),
    name: row.name || 'Security Rule',
    pattern: row.pattern || '*',
    action: (row.action as SecurityRule['action']) || 'BLOCK',
    status: row.status === 'PAUSED' ? 'PAUSED' : 'ACTIVE',
    matchesCount: typeof row.matches_count === 'number' ? row.matches_count : 0,
    priority: typeof row.priority === 'number' ? row.priority : 1,
    category: row.category || 'Web Application Firewall',
    lastTriggered: row.last_triggered
      ? new Date(row.last_triggered).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
      : 'Never',
  };
}

export function useRealtimeRules(options: UseRealtimeRulesOptions = {}) {
  const {
    enabled = true,
    page = 1,
    pageSize = 100,
    client = supabase,
  } = options;

  const [mutationError, setMutationError] = useState<string | null>(null);

  const stream = useRealtimeController<SecurityRule>({
    enabled,
    client,
    table: 'security_rules',
    orderBy: 'priority',
    resyncColumn: 'updated_at',
    ascending: true,
    page,
    pageSize,
    events: ['INSERT', 'UPDATE'],
    normalize: normalizeSecurityRule,
    getId: (item) => item.id,
    channelPrefix: 'realtime:security_rules',
  });

  const toggleRuleStatus = useCallback(
    async (id: string): Promise<{ ok: boolean; error?: string }> => {
      const targetRule = stream.items.find((r) => r.id === id);
      if (!targetRule) return { ok: false, error: 'Rule not found.' };

      const previous = stream.items;
      const newStatus: SecurityRule['status'] =
        targetRule.status === 'ACTIVE' ? 'PAUSED' : 'ACTIVE';
      setMutationError(null);

      stream.applyLocalMutation((prev) =>
        prev.map((r) => (r.id === id ? { ...r, status: newStatus } : r))
      );

      if (!client) {
        const msg = 'Cannot update security rule while Supabase client is offline.';
        stream.applyLocalMutation(() => previous);
        setMutationError(msg);
        return { ok: false, error: msg };
      }

      try {
        const { data, error } = await client
          .from('security_rules')
          .update({ status: newStatus, updated_at: new Date().toISOString() })
          .eq('id', id)
          .select();

        if (error) throw error;
        if (!data || data.length === 0) {
          throw new Error('Rule update blocked by Row Level Security or record not found.');
        }

        const updated = normalizeSecurityRule(data[0]);
        stream.applyLocalMutation((prev) =>
          prev.map((r) => (r.id === updated.id ? updated : r))
        );
        return { ok: true };
      } catch (err) {
        const classified = classifySupabaseError(err);
        stream.applyLocalMutation(() => previous);
        setMutationError(classified.message);
        return { ok: false, error: classified.message };
      }
    },
    [client, stream.items, stream.applyLocalMutation]
  );

  const addRule = useCallback(
    async (newRule: SecurityRule): Promise<{ ok: boolean; error?: string; rule?: SecurityRule }> => {
      const previous = stream.items;
      setMutationError(null);
      stream.applyLocalMutation((prev) => [newRule, ...prev]);

      if (!client) {
        const msg = 'Cannot deploy rule while Supabase client is offline.';
        stream.applyLocalMutation(() => previous);
        setMutationError(msg);
        return { ok: false, error: msg };
      }

      try {
        const { data, error } = await client
          .from('security_rules')
          .insert([
            {
              id: newRule.id,
              name: newRule.name,
              pattern: newRule.pattern,
              action: newRule.action,
              status: newRule.status,
              priority: newRule.priority,
              category: newRule.category,
            },
          ])
          .select();

        if (error) throw error;
        if (!data || data.length === 0) {
          throw new Error('Rule creation blocked by Row Level Security.');
        }

        const inserted = normalizeSecurityRule(data[0]);
        stream.applyLocalMutation((prev) => [
          inserted,
          ...prev.filter((r) => r.id !== newRule.id && r.id !== inserted.id),
        ]);
        return { ok: true, rule: inserted };
      } catch (err) {
        const classified = classifySupabaseError(err);
        stream.applyLocalMutation(() => previous);
        setMutationError(classified.message);
        return { ok: false, error: classified.message };
      }
    },
    [client, stream.items, stream.applyLocalMutation]
  );

  const updateRule = useCallback(
    async (
      ruleId: string,
      patch: Partial<Pick<SecurityRule, 'name' | 'pattern' | 'action' | 'category' | 'priority' | 'status'>>
    ): Promise<{ ok: boolean; error?: string }> => {
      const previous = stream.items;
      setMutationError(null);
      stream.applyLocalMutation((prev) =>
        prev.map((r) => (r.id === ruleId ? { ...r, ...patch } : r))
      );

      if (!client) {
        const msg = 'Cannot update rule while Supabase client is offline.';
        stream.applyLocalMutation(() => previous);
        setMutationError(msg);
        return { ok: false, error: msg };
      }

      try {
        const { data, error } = await client
          .from('security_rules')
          .update(patch)
          .eq('id', ruleId)
          .select();
        if (error) throw error;
        if (!data || data.length === 0) {
          throw new Error('Rule update blocked by Row Level Security or record not found.');
        }
        const updated = normalizeSecurityRule(data[0]);
        stream.applyLocalMutation((prev) =>
          prev.map((r) => (r.id === updated.id ? updated : r))
        );
        return { ok: true };
      } catch (err) {
        const classified = classifySupabaseError(err);
        stream.applyLocalMutation(() => previous);
        setMutationError(classified.message);
        return { ok: false, error: classified.message };
      }
    },
    [client, stream.items, stream.applyLocalMutation]
  );

  const deleteRule = useCallback(
    async (ruleId: string): Promise<{ ok: boolean; error?: string }> => {
      const previous = stream.items;
      setMutationError(null);
      stream.applyLocalMutation((prev) => prev.filter((r) => r.id !== ruleId));

      if (!client) {
        const msg = 'Cannot delete rule while Supabase client is offline.';
        stream.applyLocalMutation(() => previous);
        setMutationError(msg);
        return { ok: false, error: msg };
      }

      try {
        const { error } = await client.from('security_rules').delete().eq('id', ruleId);
        if (error) throw error;
        return { ok: true };
      } catch (err) {
        const classified = classifySupabaseError(err);
        stream.applyLocalMutation(() => previous);
        setMutationError(classified.message);
        return { ok: false, error: classified.message };
      }
    },
    [client, stream.items, stream.applyLocalMutation]
  );

  const reorderRule = useCallback(
    async (ruleId: string, direction: 'up' | 'down'): Promise<{ ok: boolean; error?: string }> => {
      const sorted = [...stream.items].sort((a, b) => a.priority - b.priority);
      const idx = sorted.findIndex((r) => r.id === ruleId);
      const swapIdx = direction === 'up' ? idx - 1 : idx + 1;
      if (idx < 0 || swapIdx < 0 || swapIdx >= sorted.length) {
        return { ok: true };
      }
      const current = sorted[idx];
      const neighbor = sorted[swapIdx];
      const nextPriorityCurrent = neighbor.priority === current.priority ? (direction === 'up' ? current.priority - 1 : current.priority + 1) : neighbor.priority;
      const nextPriorityNeighbor = current.priority;

      const resA = await updateRule(current.id, { priority: nextPriorityCurrent });
      if (!resA.ok) return resA;
      return updateRule(neighbor.id, { priority: nextPriorityNeighbor });
    },
    [stream.items, updateRule]
  );

  const setRules = useCallback(
    (updater: SecurityRule[] | ((prev: SecurityRule[]) => SecurityRule[])) => {
      if (typeof updater === 'function') {
        stream.applyLocalMutation(updater);
      } else {
        stream.applyLocalMutation(() => updater);
      }
    },
    [stream.applyLocalMutation]
  );

  return {
    rules: stream.items,
    setRules,
    loading: stream.loading,
    connected: stream.connected,
    reconnecting: stream.reconnecting,
    offline: stream.offline,
    stale: stream.stale,
    error: mutationError || stream.error,
    connectionState: stream.connectionState,
    isLive: stream.isLive,
    lastSyncedAt: stream.lastSyncedAt,
    toggleRuleStatus,
    addRule,
    updateRule,
    deleteRule,
    reorderRule,
    reload: stream.reload,
  };
}
