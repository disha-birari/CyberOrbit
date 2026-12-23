import crypto from 'node:crypto';
import { Router } from 'express';
import type { SupabaseClient } from '@supabase/supabase-js';
import { AuthenticatedRequest, requireRole } from '../../src/lib/serverSecurity';
import { safeErrorResponse } from '../lib/errors';

export function createSensorsRouter(options: {
  supabaseServer: SupabaseClient | null;
  requireApiAuth: boolean;
}) {
  const { supabaseServer, requireApiAuth } = options;
  const router = Router();

  router.get('/sensors/heartbeat', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.json({ sensors: [], total_events_last_60s: 0, global_eps: 0 });
    }
    const sinceIso = new Date(Date.now() - 60_000).toISOString();
    const [{ data: tokens }, { data: recentEvents }] = await Promise.all([
      supabaseServer
        .from('collector_tokens')
        .select('id, label, token_prefix, is_active, last_used_at, created_at')
        .eq('owner_id', req.actor.userId)
        .order('created_at', { ascending: false }),
      supabaseServer
        .from('network_events')
        .select('source')
        .eq('owner_id', req.actor.userId)
        .gte('timestamp', sinceIso)
        .limit(1000),
    ]);

    const totalEvents60s = Array.isArray(recentEvents) ? recentEvents.length : 0;
    const globalEps = Number((totalEvents60s / 60).toFixed(2));
    const sourceCounts: Record<string, number> = {};
    for (const ev of recentEvents || []) {
      const src = String(ev?.source || 'unknown').toLowerCase();
      sourceCounts[src] = (sourceCounts[src] || 0) + 1;
    }

    const nowMs = Date.now();
    const sensors = (tokens || []).map((t: any) => {
      const lastUsedMs = t.last_used_at ? new Date(t.last_used_at).getTime() : 0;
      const ageSec = lastUsedMs ? (nowMs - lastUsedMs) / 1000 : Infinity;
      let status: 'ONLINE' | 'IDLE' | 'OFFLINE' | 'REVOKED' = 'OFFLINE';
      if (!t.is_active) status = 'REVOKED';
      else if (ageSec <= 120) status = 'ONLINE';
      else if (ageSec <= 900) status = 'IDLE';

      const labelLower = String(t.label || '').toLowerCase();
      let matchedCount = 0;
      for (const [src, cnt] of Object.entries(sourceCounts)) {
        if (labelLower.includes(src) || src.includes(labelLower)) matchedCount += cnt;
      }
      const sensorEps = matchedCount > 0 ? Number((matchedCount / 60).toFixed(2)) : status === 'ONLINE' ? globalEps : 0;
      return {
        ...t,
        status,
        events_per_sec: sensorEps,
      };
    });

    return res.json({
      sensors,
      total_events_last_60s: totalEvents60s,
      global_eps: globalEps,
      source_counts: sourceCounts,
    });
  });

  router.post('/sensors/tokens', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.status(503).json({ error: 'Authenticated Supabase session required.' });
    }
    const label = String(req.body?.label || 'Production Sensor').trim().slice(0, 80);
    const rawToken = `cb_col_${crypto.randomBytes(24).toString('hex')}`;
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const tokenPrefix = rawToken.slice(0, 14);
    const { data, error } = await supabaseServer
      .from('collector_tokens')
      .insert([{
        owner_id: req.actor.userId,
        label,
        token_hash: tokenHash,
        token_prefix: tokenPrefix,
        is_active: true,
      }])
      .select('id, label, token_prefix, is_active, last_used_at, created_at')
      .single();
    if (error) {
      return safeErrorResponse(res, 500, 'Sensor token database operation failed.', error);
    }
    return res.json({ ok: true, token: rawToken, record: data });
  });

  router.delete('/sensors/tokens/:id', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.status(503).json({ error: 'Authenticated Supabase session required.' });
    }
    const { error } = await supabaseServer
      .from('collector_tokens')
      .update({ is_active: false })
      .eq('id', req.params.id)
      .eq('owner_id', req.actor.userId);
    if (error) {
      return safeErrorResponse(res, 500, 'Sensor token database operation failed.', error);
    }
    return res.json({ ok: true, id: req.params.id });
  });

  return router;
}
