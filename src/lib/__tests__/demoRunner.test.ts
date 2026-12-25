import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
// @ts-ignore - ESM helper script
import { runDemoSequence } from '../../../scripts/run-demo.mjs';

process.env.CYBERORBIT_NO_AUTOSTART = 'true';
process.env.SUPABASE_URL = '';
process.env.SUPABASE_SERVICE_ROLE_KEY = '';
process.env.VITE_SUPABASE_URL = '';
process.env.VITE_SUPABASE_ANON_KEY = '';

test('runDemoSequence loads baseline telemetry, replays 4-stage attack, and returns accuracy report', async () => {
  const { createApiApp } = await import('../../../server');
  const prevAuth = process.env.REQUIRE_API_AUTH;
  const prevLocal = process.env.ALLOW_UNAUTH_LOCAL_DEV;
  process.env.REQUIRE_API_AUTH = 'false';
  process.env.ALLOW_UNAUTH_LOCAL_DEV = 'true';

  const app = createApiApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const summary = await runDemoSequence(baseUrl);
    assert.ok(String(summary.campaignId).startsWith('camp-'));
    assert.equal(summary.baselineIngested.network_events, 2);
    assert.equal(summary.stagesReplayed, 4);
    assert.equal(summary.alertsIngested.alerts, 4);
    assert.ok(summary.accuracyReport);
    assert.equal(summary.accuracyReport.total_events, 6);
    assert.equal(typeof summary.accuracyReport.attacks_caught, 'number');
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.REQUIRE_API_AUTH;
    else process.env.REQUIRE_API_AUTH = prevAuth;
    if (prevLocal === undefined) delete process.env.ALLOW_UNAUTH_LOCAL_DEV;
    else process.env.ALLOW_UNAUTH_LOCAL_DEV = prevLocal;
  }
});
