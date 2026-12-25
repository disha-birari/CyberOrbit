import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import { applySuppressionRules, type SuppressionRule } from '../../../server/lib/suppression';

process.env.CYBERORBIT_NO_AUTOSTART = 'true';
process.env.SUPABASE_URL = '';
process.env.SUPABASE_SERVICE_ROLE_KEY = '';
process.env.VITE_SUPABASE_URL = '';
process.env.VITE_SUPABASE_ANON_KEY = '';

test('applySuppressionRules mutes matching non-expired alerts and ignores expired rules', () => {
  const now = Date.parse('2026-12-25T12:00:00Z');
  const rules: SuppressionRule[] = [
    {
      id: 'sup-active',
      rule_id: 'SIGMA-001',
      source_ip: '198.51.100.10',
      asset: null,
      reason: 'Authorized vulnerability scanner',
      expires_at: '2026-12-30T12:00:00Z',
      created_by: 'analyst@cyberorbit.sec',
      is_active: true,
      created_at: '2026-12-25T00:00:00Z',
    },
    {
      id: 'sup-expired',
      rule_id: 'SIGMA-002',
      source_ip: null,
      asset: null,
      reason: 'Expired maintenance window',
      expires_at: '2026-12-24T12:00:00Z',
      created_by: 'analyst@cyberorbit.sec',
      is_active: true,
      created_at: '2026-12-20T00:00:00Z',
    },
  ];

  const { processed, liveAlerts, suppressedCount } = applySuppressionRules(
    [
      { id: 'a1', rule_id: 'SIGMA-001', ip: '198.51.100.10', status: 'UNREVIEWED' },
      { id: 'a2', rule_id: 'SIGMA-002', ip: '203.0.113.5', status: 'UNREVIEWED' },
    ],
    rules,
    now
  );

  assert.equal(suppressedCount, 1);
  assert.equal(processed[0].status, 'DISMISSED');
  assert.equal((processed[0] as any).raw_event.suppressed, true);
  assert.equal((processed[0] as any).raw_event.suppression_reason, 'Authorized vulnerability scanner');
  assert.equal(liveAlerts.length, 1);
  assert.equal(liveAlerts[0].id, 'a2');
});

test('POST/GET/DELETE /api/suppression-rules and ingest suppression work end-to-end', async () => {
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
    // Rejects missing matcher
    const badRes = await fetch(`${baseUrl}/api/suppression-rules`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        reason: 'Missing matcher',
        expires_at: new Date(Date.now() + 86_400_000).toISOString(),
      }),
    });
    assert.equal(badRes.status, 400);

    // Create suppression rule
    const createRes = await fetch(`${baseUrl}/api/suppression-rules`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        source_ip: '198.51.100.55',
        reason: 'Known benign healthcheck scanner',
        expires_at: new Date(Date.now() + 7 * 86_400_000).toISOString(),
      }),
    });
    assert.equal(createRes.status, 201);
    const created: any = await createRes.json();
    assert.equal(created.ok, true);

    // List active suppression rules
    const listRes: any = await (await fetch(`${baseUrl}/api/suppression-rules`)).json();
    assert.equal(listRes.rules.length, 1);
    assert.equal(listRes.rules[0].reason, 'Known benign healthcheck scanner');

    // Ingest matching alert -> suppressed=1
    const ingestRes: any = await (
      await fetch(`${baseUrl}/api/ingest/telemetry`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          alerts: [
            {
              severity: 'LOW',
              event: 'Scanner Probe',
              ip: '198.51.100.55',
              asset: 'edge-01',
              timestamp: '2026-12-25T15:00:00Z',
            },
          ],
        }),
      })
    ).json();
    assert.equal(ingestRes.suppressed, 1);

    // Delete suppression rule
    const delRes = await fetch(`${baseUrl}/api/suppression-rules/${created.rule.id}`, {
      method: 'DELETE',
    });
    assert.equal(delRes.status, 200);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.REQUIRE_API_AUTH;
    else process.env.REQUIRE_API_AUTH = prevAuth;
    if (prevLocal === undefined) delete process.env.ALLOW_UNAUTH_LOCAL_DEV;
    else process.env.ALLOW_UNAUTH_LOCAL_DEV = prevLocal;
  }
});
