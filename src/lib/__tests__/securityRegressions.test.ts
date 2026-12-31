import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import test from 'node:test';
import express from 'express';
import { createInvestigationsRouter } from '../../../server/routes/investigations';
import { createHealthRouter } from '../../../server/routes/health';
import { createResponseRouter } from '../../../server/routes/response';
import { registryPathFor } from '../../../server/lib/mlLocal';
import { createSupabaseTokenVerifier } from '../../../services/api/src/verifySupabaseToken';
import { createFastifyApp } from '../../../services/api/src/app';

function startTestServer(router: express.Router) {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.actor = { userId: 'user-a', email: 'alice@team.sec', role: 'ADMIN' };
    next();
  });
  app.use('/api', router);
  return new Promise<{ baseUrl: string; close: () => Promise<void> }>((resolve) => {
    const server = http.createServer(app);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({
        baseUrl: `http://127.0.0.1:${port}`,
        close: () => new Promise<void>((done) => server.close(() => done())),
      });
    });
  });
}

test('1. pin escape: DELETE /api/investigations/pins/:entity escapes %, _, and \\ in ilike', async () => {
  const seenIlike: string[] = [];
  const fakeSupabase: any = {
    from: (table: string) => {
      if (table === 'user_profiles' || table === 'organization_members') {
        const q: any = {
          select: () => q,
          eq: () => q,
          order: () => q,
          limit: () => q,
          maybeSingle: async () => ({ data: null, error: null }),
        };
        return q;
      }
      const q: any = {
        delete: () => q,
        ilike: (_col: string, pattern: string) => {
          seenIlike.push(pattern);
          return q;
        },
        eq: () => q,
        is: () => q,
        or: () => q,
        select: async () => ({ data: [], error: null }),
      };
      return q;
    },
  };

  const srv = await startTestServer(
    createInvestigationsRouter({ supabaseServer: fakeSupabase, requireApiAuth: false })
  );
  try {
    const raw = '%_\\';
    const res = await fetch(`${srv.baseUrl}/api/investigations/pins/${encodeURIComponent(raw)}`, {
      method: 'DELETE',
    });
    assert.equal(res.status, 404);
    assert.deepEqual(seenIlike, ['\\%\\_\\\\']);
  } finally {
    await srv.close();
  }
});

test('2. /metrics token: enforces METRICS_TOKEN in production and checks bearer match', async () => {
  const savedNodeEnv = process.env.NODE_ENV;
  const savedToken = process.env.METRICS_TOKEN;
  const savedAllow = process.env.METRICS_ALLOW_ANONYMOUS;

  const srv = await startTestServer(
    createHealthRouter({
      supabaseServer: null,
      probeRedis: async () => ({
        configured: false,
        connected: false,
        stream_lag: null,
        quarantine_count: 0,
        worker_heartbeat_age_sec: null,
      }),
      getMetrics: () => ({ totalHttpRequests: 7, totalApiErrors: 0 }),
    })
  );

  try {
    process.env.NODE_ENV = 'production';
    delete process.env.METRICS_TOKEN;
    process.env.METRICS_ALLOW_ANONYMOUS = 'false';
    const noToken = await fetch(`${srv.baseUrl}/api/metrics`);
    assert.equal(noToken.status, 401);

    process.env.METRICS_TOKEN = 'secret-metrics-token-123';
    const wrongToken = await fetch(`${srv.baseUrl}/api/metrics`, {
      headers: { Authorization: 'Bearer wrong-token' },
    });
    assert.equal(wrongToken.status, 401);

    const okToken = await fetch(`${srv.baseUrl}/api/metrics`, {
      headers: { Authorization: 'Bearer secret-metrics-token-123' },
    });
    assert.equal(okToken.status, 200);
    const body = await okToken.text();
    assert.match(body, /cyberorbit_http_requests_total 7/);

    delete process.env.METRICS_TOKEN;
    process.env.METRICS_ALLOW_ANONYMOUS = 'true';
    const anonAllowed = await fetch(`${srv.baseUrl}/api/metrics`);
    assert.equal(anonAllowed.status, 200);
  } finally {
    if (savedNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = savedNodeEnv;
    if (savedToken === undefined) delete process.env.METRICS_TOKEN;
    else process.env.METRICS_TOKEN = savedToken;
    if (savedAllow === undefined) delete process.env.METRICS_ALLOW_ANONYMOUS;
    else process.env.METRICS_ALLOW_ANONYMOUS = savedAllow;
    await srv.close();
  }
});

test('3. unblock failure: failed firewall unblock keeps block active for retry', async () => {
  const savedPy = process.env.PYTHON_EXECUTABLE;
  process.env.PYTHON_EXECUTABLE = 'nonexistent-cyberorbit-python-binary';

  const memoryResponseActions: any[] = [
    {
      id: 'act-expired-1',
      owner_id: 'user-a',
      action: 'BLOCK_IP',
      target: '198.51.100.77',
      status: 'EXECUTED',
      ttl_minutes: 1,
      expires_at: new Date(Date.now() - 60_000).toISOString(),
    },
  ];
  const auditEntries: any[] = [];

  const srv = await startTestServer(
    createResponseRouter({
      supabaseServer: null,
      requireApiAuth: false,
      memoryResponseActions,
      memoryAuditLogs: auditEntries,
      enableActiveContainment: true,
      persistAuditEntry: async (e: any) => { auditEntries.push(e); },
      loadProtectedAssets: async () => [],
      computeBlastRadius: async () => ({ collateral_risk: 'LOW', estimated_flows: 0 }),
      dispatchSoarWebhook: async () => {},
      geminiEnabled: false,
    } as any)
  );

  try {
    const res = await fetch(`${srv.baseUrl}/api/response-actions/sweep-expired`, {
      method: 'POST',
    });
    assert.equal(res.status, 200);
    const json = (await res.json()) as any;
    assert.equal(json.rolled_back_count, 0);
    assert.equal(memoryResponseActions.length, 1);
    assert.equal(memoryResponseActions[0].status, 'EXECUTED');
    assert.equal(auditEntries.length, 0);
  } finally {
    if (savedPy === undefined) delete process.env.PYTHON_EXECUTABLE;
    else process.env.PYTHON_EXECUTABLE = savedPy;
    await srv.close();
  }
});

test('4. per-tenant registry: registryPathFor isolates tenant paths from each other and default', () => {
  const defaultPath = registryPathFor(null);
  const pathA = registryPathFor('tenant-a');
  const pathB = registryPathFor('tenant-b');

  assert.notEqual(pathA, pathB);
  assert.notEqual(pathA, defaultPath);
  assert.notEqual(pathB, defaultPath);
  assert.ok(pathA.includes(`${path.sep}tenants${path.sep}`));
  assert.ok(pathB.includes(`${path.sep}tenants${path.sep}`));
  assert.equal(path.basename(pathA), 'registry.json');
  assert.equal(registryPathFor('tenant-a'), pathA);
});

test('5. Fastify login: unconfigured Supabase verifier fails closed and rejects requests with 401', async () => {
  const savedUrl = process.env.SUPABASE_URL;
  const savedKey = process.env.SUPABASE_SERVICE_ROLE_KEY;
  delete process.env.SUPABASE_URL;
  delete process.env.SUPABASE_SERVICE_ROLE_KEY;

  try {
    const verifier = createSupabaseTokenVerifier();
    assert.equal(verifier, undefined);

    const app = await createFastifyApp({ requireAuth: true, verifyToken: verifier });
    try {
      const res = await app.inject({
        method: 'GET',
        url: '/api/alerts',
        headers: { authorization: 'Bearer forged-token' },
      });
      assert.equal(res.statusCode, 401);
    } finally {
      await app.close();
    }
  } finally {
    if (savedUrl === undefined) delete process.env.SUPABASE_URL;
    else process.env.SUPABASE_URL = savedUrl;
    if (savedKey === undefined) delete process.env.SUPABASE_SERVICE_ROLE_KEY;
    else process.env.SUPABASE_SERVICE_ROLE_KEY = savedKey;
  }
});
