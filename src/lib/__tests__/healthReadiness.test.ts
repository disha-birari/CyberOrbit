import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { createHealthRouter } from '../../../server/routes/health';

async function withServer(app: express.Express, fn: (baseUrl: string) => Promise<void>) {
  const server = await new Promise<import('node:http').Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  try {
    const addr = server.address() as import('node:net').AddressInfo;
    await fn(`http://127.0.0.1:${addr.port}`);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

const okSupabase = {
  from() {
    return {
      select() {
        return {
          limit: async () => ({ data: [{ id: '1' }], error: null }),
        };
      },
    };
  },
} as any;

test('1. /readyz reports ready when Supabase and Redis + worker heartbeat are healthy', async () => {
  const app = express();
  app.use(
    createHealthRouter({
      supabaseServer: okSupabase,
      getMetrics: () => ({ totalHttpRequests: 10, totalApiErrors: 0 }),
      probeRedis: async () => ({
        configured: true,
        connected: true,
        stream_lag: 3,
        quarantine_count: 1,
        worker_heartbeat_age_sec: 4.2,
      }),
    })
  );

  await withServer(app, async (baseUrl) => {
    const resp = await fetch(`${baseUrl}/readyz`);
    assert.equal(resp.status, 200);
    const body = await resp.json();
    assert.equal(body.status, 'ready');
    assert.equal(body.redis.stream_lag, 3);

    const metricsText = await (await fetch(`${baseUrl}/metrics`)).text();
    assert.match(metricsText, /cyberorbit_redis_up 1/);
    assert.match(metricsText, /cyberorbit_stream_lag 3/);
    assert.match(metricsText, /cyberorbit_quarantine_total 1/);
    assert.match(metricsText, /cyberorbit_worker_heartbeat_age_seconds 4\.2/);
  });
});

test('2. /readyz degrades to 503 when Redis is configured but unreachable or heartbeat is stale', async () => {
  const appDown = express();
  appDown.use(
    createHealthRouter({
      supabaseServer: okSupabase,
      getMetrics: () => ({ totalHttpRequests: 1, totalApiErrors: 0 }),
      probeRedis: async () => ({
        configured: true,
        connected: false,
        stream_lag: null,
        quarantine_count: null,
        worker_heartbeat_age_sec: null,
        error: 'ECONNREFUSED',
      }),
    })
  );

  await withServer(appDown, async (baseUrl) => {
    const resp = await fetch(`${baseUrl}/readyz`);
    assert.equal(resp.status, 503);
    const body = await resp.json();
    assert.equal(body.status, 'degraded');
  });

  const appStale = express();
  appStale.use(
    createHealthRouter({
      supabaseServer: okSupabase,
      getMetrics: () => ({ totalHttpRequests: 1, totalApiErrors: 0 }),
      probeRedis: async () => ({
        configured: true,
        connected: true,
        stream_lag: 50,
        quarantine_count: 0,
        worker_heartbeat_age_sec: 120,
      }),
    })
  );

  await withServer(appStale, async (baseUrl) => {
    const resp = await fetch(`${baseUrl}/readyz`);
    assert.equal(resp.status, 503);
    const body = await resp.json();
    assert.equal(body.worker, 'heartbeat_stale');
  });
});

test('3. /metrics enforces constant-time Bearer token auth when METRICS_TOKEN is set', async () => {
  const prevToken = process.env.METRICS_TOKEN;
  process.env.METRICS_TOKEN = 'secret-metrics-token-123';

  const app = express();
  app.use(
    createHealthRouter({
      supabaseServer: okSupabase,
      getMetrics: () => ({ totalHttpRequests: 5, totalApiErrors: 0 }),
      probeRedis: async () => ({
        configured: false,
        connected: false,
        stream_lag: null,
        quarantine_count: null,
        worker_heartbeat_age_sec: null,
      }),
    })
  );

  try {
    await withServer(app, async (baseUrl) => {
      const missingRes = await fetch(`${baseUrl}/metrics`);
      assert.equal(missingRes.status, 401);

      const shortRes = await fetch(`${baseUrl}/metrics`, {
        headers: { Authorization: 'Bearer bad' },
      });
      assert.equal(shortRes.status, 401);

      const wrongSameLen = await fetch(`${baseUrl}/metrics`, {
        headers: { Authorization: 'Bearer secret-metrics-token-999' },
      });
      assert.equal(wrongSameLen.status, 401);

      const okRes = await fetch(`${baseUrl}/metrics`, {
        headers: { Authorization: 'Bearer secret-metrics-token-123' },
      });
      assert.equal(okRes.status, 200);
      const text = await okRes.text();
      assert.match(text, /cyberorbit_http_requests_total 5/);
    });
  } finally {
    if (prevToken === undefined) delete process.env.METRICS_TOKEN;
    else process.env.METRICS_TOKEN = prevToken;
  }
});
