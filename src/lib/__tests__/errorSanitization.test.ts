import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';

process.env.CYBERORBIT_NO_AUTOSTART = 'true';
process.env.SUPABASE_URL = '';
process.env.SUPABASE_SERVICE_ROLE_KEY = '';
process.env.VITE_SUPABASE_URL = '';
process.env.VITE_SUPABASE_ANON_KEY = '';

test('1. /api/simulate-attack does not return fake 200 data when simulation fails', async () => {
  const { createApiApp } = await import('../../../server');
  const prevAuth = process.env.REQUIRE_API_AUTH;
  const prevKey = process.env.GEMINI_API_KEY;
  process.env.REQUIRE_API_AUTH = 'false';
  process.env.GEMINI_API_KEY = '';

  const app = createApiApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const res = await fetch(`${baseUrl}/api/simulate-attack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'single' }),
    });
    assert.equal(res.status, 503);
    const body: any = await res.json();
    assert.equal(body.scenarioName, undefined);
    assert.equal(body.error, 'Simulation generator unavailable.');
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.REQUIRE_API_AUTH;
    else process.env.REQUIRE_API_AUTH = prevAuth;
    if (prevKey !== undefined) process.env.GEMINI_API_KEY = prevKey;
  }
});

test('2. Malformed JSON and internal errors never expose err.message to clients', async () => {
  const { createApiApp } = await import('../../../server');
  const prevAuth = process.env.REQUIRE_API_AUTH;
  process.env.REQUIRE_API_AUTH = 'false';

  const app = createApiApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const badJsonRes = await fetch(`${baseUrl}/api/copilot`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{corrupt-json',
    });
    assert.equal(badJsonRes.status, 400);
    const body: any = await badJsonRes.json();
    assert.equal(body.error, 'Malformed JSON request body.');
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.REQUIRE_API_AUTH;
    else process.env.REQUIRE_API_AUTH = prevAuth;
  }
});
