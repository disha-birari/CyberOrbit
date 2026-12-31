import crypto from 'node:crypto';
import { Router } from 'express';
import type { SupabaseClient } from '@supabase/supabase-js';
import { probeRedisHealth, type RedisHealthSnapshot } from '../lib/redisProbe';

function safeBearerMatch(authHeader: string | undefined, expectedToken: string): boolean {
  if (!authHeader) return false;
  const expected = `Bearer ${expectedToken}`;
  const providedBuf = Buffer.from(authHeader, 'utf8');
  const expectedBuf = Buffer.from(expected, 'utf8');
  if (providedBuf.length !== expectedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(providedBuf, expectedBuf);
}

export function createHealthRouter(options: {
  supabaseServer: SupabaseClient | null;
  getMetrics: () => { totalHttpRequests: number; totalApiErrors: number };
  probeRedis?: () => Promise<RedisHealthSnapshot>;
}) {
  const { supabaseServer, getMetrics, probeRedis = () => probeRedisHealth() } = options;
  const router = Router();

  router.get('/healthz', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'cyberorbit-web',
      uptime_seconds: Math.round(process.uptime()),
      timestamp: new Date().toISOString(),
    });
  });

  router.get('/readyz', async (_req, res) => {
    const redis = await probeRedis();
    if (!supabaseServer) {
      return res.status(503).json({
        status: 'degraded',
        supabase: 'not_configured',
        redis,
      });
    }
    try {
      const { error } = await supabaseServer.from('alerts').select('id').limit(1);
      if (error) {
        return res.status(503).json({ status: 'degraded', supabase: 'query_failed', redis });
      }
      if (redis.configured && !redis.connected) {
        return res.status(503).json({
          status: 'degraded',
          supabase: 'connected',
          redis,
        });
      }
      if (redis.configured && redis.worker_heartbeat_age_sec !== null && redis.worker_heartbeat_age_sec > 90) {
        return res.status(503).json({
          status: 'degraded',
          supabase: 'connected',
          redis,
          worker: 'heartbeat_stale',
        });
      }
      return res.json({ status: 'ready', supabase: 'connected', redis });
    } catch {
      return res.status(503).json({
        status: 'degraded',
        supabase: 'unreachable',
        redis,
      });
    }
  });

  router.get('/metrics', async (req, res) => {
    const token = process.env.METRICS_TOKEN;
    const mustHaveToken =
      process.env.NODE_ENV === 'production' && process.env.METRICS_ALLOW_ANONYMOUS !== 'true';
    if (token ? !safeBearerMatch(req.headers.authorization, token) : mustHaveToken) {
      return res.status(401).json({ error: 'Metrics token required.' });
    }
    const { totalHttpRequests, totalApiErrors } = getMetrics();
    const redis = await probeRedis();
    const lines = [
      '# HELP cyberorbit_uptime_seconds Express server uptime in seconds.',
      '# TYPE cyberorbit_uptime_seconds gauge',
      `cyberorbit_uptime_seconds ${Math.round(process.uptime())}`,
      '# HELP cyberorbit_http_requests_total Total HTTP requests handled.',
      '# TYPE cyberorbit_http_requests_total counter',
      `cyberorbit_http_requests_total ${totalHttpRequests}`,
      '# HELP cyberorbit_api_errors_total Total HTTP 5xx responses on /api/*.',
      '# TYPE cyberorbit_api_errors_total counter',
      `cyberorbit_api_errors_total ${totalApiErrors}`,
      '# HELP cyberorbit_memory_rss_bytes Resident set size in bytes.',
      '# TYPE cyberorbit_memory_rss_bytes gauge',
      `cyberorbit_memory_rss_bytes ${process.memoryUsage().rss}`,
      '# HELP cyberorbit_redis_up Whether Redis Streams is reachable (1=up, 0=down).',
      '# TYPE cyberorbit_redis_up gauge',
      `cyberorbit_redis_up ${redis.connected ? 1 : 0}`,
    ];
    if (redis.stream_lag !== null) {
      lines.push(
        '# HELP cyberorbit_stream_lag Current telemetry.normalized stream length.',
        '# TYPE cyberorbit_stream_lag gauge',
        `cyberorbit_stream_lag ${redis.stream_lag}`
      );
    }
    if (redis.quarantine_count !== null) {
      lines.push(
        '# HELP cyberorbit_quarantine_total Current quarantined telemetry count.',
        '# TYPE cyberorbit_quarantine_total gauge',
        `cyberorbit_quarantine_total ${redis.quarantine_count}`
      );
    }
    if (redis.worker_heartbeat_age_sec !== null) {
      lines.push(
        '# HELP cyberorbit_worker_heartbeat_age_seconds Age in seconds of latest worker heartbeat.',
        '# TYPE cyberorbit_worker_heartbeat_age_seconds gauge',
        `cyberorbit_worker_heartbeat_age_seconds ${redis.worker_heartbeat_age_sec}`
      );
    }
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.send(`${lines.join('\n')}\n`);
  });

  return router;
}
