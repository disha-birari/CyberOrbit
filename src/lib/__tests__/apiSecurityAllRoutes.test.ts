import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';

process.env.CYBERORBIT_NO_AUTOSTART = 'true';
process.env.SUPABASE_URL = '';
process.env.SUPABASE_SERVICE_ROLE_KEY = '';
process.env.VITE_SUPABASE_URL = '';
process.env.VITE_SUPABASE_ANON_KEY = '';

test('1. /api routes enforce authentication when REQUIRE_API_AUTH=true (including /api/alerts/stream)', async () => {
  const { createApiApp } = await import('../../../server');
  const prevAuth = process.env.REQUIRE_API_AUTH;
  process.env.REQUIRE_API_AUTH = 'true';

  const app = createApiApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    for (const [method, endpoint] of [
      ['GET', '/api/policy/autonomy'],
      ['GET', '/api/alerts/stream'],
      ['GET', '/api/entities/1.2.3.4'],
      ['POST', '/api/copilot'],
      ['POST', '/api/rules/generate'],
    ] as const) {
      const res = await fetch(`${baseUrl}${endpoint}`, {
        method,
        headers: method === 'POST' ? { 'Content-Type': 'application/json' } : undefined,
        body: method === 'POST' ? JSON.stringify({ message: 'hi', description: 'test' }) : undefined,
      });
      assert.equal(res.status, 401, `Expected 401 for unauthenticated ${method} ${endpoint}`);
    }
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.REQUIRE_API_AUTH;
    else process.env.REQUIRE_API_AUTH = prevAuth;
  }
});

test('2. /api routes emit per-IP rate-limit headers and enforce Zod + baseline validation', async () => {
  const { createApiApp } = await import('../../../server');
  const prevAuth = process.env.REQUIRE_API_AUTH;
  const prevDev = process.env.ALLOW_UNAUTH_LOCAL_DEV;
  process.env.REQUIRE_API_AUTH = 'false';
  process.env.ALLOW_UNAUTH_LOCAL_DEV = 'true';

  const app = createApiApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // Rate-limit headers present on /api responses
    const okRes = await fetch(`${baseUrl}/api/policy/autonomy`);
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get('x-ratelimit-limit'), '120');
    assert.ok(Number(okRes.headers.get('x-ratelimit-remaining')) < 120);

    // Prototype pollution blocked globally on /api/*
    const protoRes = await fetch(`${baseUrl}/api/copilot`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"message":"hello","__proto__":{"admin":true}}',
    });
    assert.equal(protoRes.status, 400);

    // Zod body validation rejects missing/empty fields with 400
    const badCopilot = await fetch(`${baseUrl}/api/copilot`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: '' }),
    });
    assert.equal(badCopilot.status, 400);

    const badRule = await fetch(`${baseUrl}/api/rules/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(badRule.status, 400);

    // Encoded path traversal and control bytes rejected globally on /api/*
    const rawGetStatus = (path: string) =>
      new Promise<number>((resolve, reject) => {
        const req = http.get({ hostname: '127.0.0.1', port, path }, (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        });
        req.on('error', reject);
      });

    assert.equal(await rawGetStatus('/api/entities/%2e%2e/secret'), 400);
    assert.equal(await rawGetStatus('/api/entities/1.2.3.4%00'), 400);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.REQUIRE_API_AUTH;
    else process.env.REQUIRE_API_AUTH = prevAuth;
    if (prevDev === undefined) delete process.env.ALLOW_UNAUTH_LOCAL_DEV;
    else process.env.ALLOW_UNAUTH_LOCAL_DEV = prevDev;
  }
});

test('3. Rotating fake X-Forwarded-For headers cannot bypass the 120 req/min rate limit by default', async () => {
  const prevTrust = process.env.TRUST_PROXY;
  delete process.env.TRUST_PROXY;
  const { createApiApp } = await import('../../../server');
  const prevAuth = process.env.REQUIRE_API_AUTH;
  process.env.REQUIRE_API_AUTH = 'false';

  const app = createApiApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    let saw429 = false;
    for (let i = 1; i <= 125; i++) {
      const res = await fetch(`${baseUrl}/api/policy/autonomy`, {
        headers: { 'X-Forwarded-For': `203.0.113.${(i % 250) + 1}` },
      });
      if (res.status === 429) {
        saw429 = true;
        break;
      }
    }
    assert.equal(saw429, true, 'Expected HTTP 429 despite rotating X-Forwarded-For headers');
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.REQUIRE_API_AUTH;
    else process.env.REQUIRE_API_AUTH = prevAuth;
    if (prevTrust === undefined) delete process.env.TRUST_PROXY;
    else process.env.TRUST_PROXY = prevTrust;
  }
});
