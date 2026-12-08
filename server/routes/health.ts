import { Router } from 'express';
import type { SupabaseClient } from '@supabase/supabase-js';

export function createHealthRouter(options: {
  supabaseServer: SupabaseClient | null;
  getMetrics: () => { totalHttpRequests: number; totalApiErrors: number };
}) {
  const { supabaseServer, getMetrics } = options;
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
    if (!supabaseServer) {
      return res.status(503).json({ status: 'degraded', supabase: 'not_configured' });
    }
    try {
      const { error } = await supabaseServer.from('alerts').select('id').limit(1);
      if (error) {
        return res.status(503).json({ status: 'degraded', supabase: error.message });
      }
      return res.json({ status: 'ready', supabase: 'connected' });
    } catch (err: any) {
      return res.status(503).json({ status: 'degraded', supabase: err?.message || 'unreachable' });
    }
  });

  router.get('/metrics', (_req, res) => {
    const { totalHttpRequests, totalApiErrors } = getMetrics();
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
    ];
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.send(`${lines.join('\n')}\n`);
  });

  return router;
}
