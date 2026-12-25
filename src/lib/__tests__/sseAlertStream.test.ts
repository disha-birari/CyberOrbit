import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';

process.env.CYBERORBIT_NO_AUTOSTART = 'true';
process.env.SUPABASE_URL = '';
process.env.SUPABASE_SERVICE_ROLE_KEY = '';
process.env.VITE_SUPABASE_URL = '';
process.env.VITE_SUPABASE_ANON_KEY = '';

test('SSE /api/alerts/stream receives live Wazuh alerts from /api/wazuh/alerts', async () => {
  const { createApiApp } = await import('../../../server');
  const prevAuth = process.env.ALLOW_UNAUTH_LOCAL_DEV;
  const prevReqAuth = process.env.REQUIRE_API_AUTH;
  process.env.ALLOW_UNAUTH_LOCAL_DEV = 'true';
  process.env.REQUIRE_API_AUTH = 'false';

  const app = createApiApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const controller = new AbortController();
    const sseRes = await fetch(`${baseUrl}/api/alerts/stream`, {
      signal: controller.signal,
    });
    assert.equal(sseRes.status, 200);
    assert.match(sseRes.headers.get('content-type') || '', /text\/event-stream/);

    const reader = sseRes.body!.getReader();
    const decoder = new TextDecoder();

    // Read initial connected event
    const firstChunk = await reader.read();
    const firstText = decoder.decode(firstChunk.value || new Uint8Array());
    assert.match(firstText, /event: connected/);

    // Post a Wazuh alert
    const postRes = await fetch(`${baseUrl}/api/wazuh/alerts`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id: 'wazuh-sse-test-1',
        timestamp: '2026-12-23T20:00:00Z',
        rule: {
          id: '5763',
          level: 12,
          description: 'SSHD brute force detected by Wazuh',
          mitre: { id: ['T1110'] },
        },
        agent: { name: 'prod-bastion-01', ip: '10.0.0.5' },
        data: { srcip: '203.0.113.99', dstport: '22', protocol: 'tcp' },
      }),
    });
    assert.equal(postRes.status, 200);

    // Read streamed alert frame
    const secondChunk = await reader.read();
    const secondText = decoder.decode(secondChunk.value || new Uint8Array());
    assert.match(secondText, /event: alert/);
    assert.match(secondText, /SSHD brute force detected by Wazuh/);
    assert.match(secondText, /203\.0\.113\.99/);

    // Replay same Wazuh alert without raw.id twice -> deterministic identical ID & idempotent
    const replayPayload = {
      timestamp: '2026-12-23T20:05:00Z',
      rule: { id: '5710', level: 10, description: 'Attempt to login using a non-existent user' },
      agent: { name: 'bastion-02', ip: '10.0.0.6' },
      data: { srcip: '198.51.100.77', dstport: '22', protocol: 'tcp' },
      full_log: 'Invalid user admin from 198.51.100.77',
    };
    const r1: any = await (await fetch(`${baseUrl}/api/wazuh/alerts`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(replayPayload),
    })).json();
    const r2: any = await (await fetch(`${baseUrl}/api/wazuh/alerts`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(replayPayload),
    })).json();
    assert.deepEqual(r1.ids, r2.ids);
    assert.equal(r1.idempotent, true);
    const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
    assert.match(r1.ids[0], UUID_RE);

    controller.abort();
    await reader.cancel().catch(() => {});
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.ALLOW_UNAUTH_LOCAL_DEV;
    else process.env.ALLOW_UNAUTH_LOCAL_DEV = prevAuth;
    if (prevReqAuth === undefined) delete process.env.REQUIRE_API_AUTH;
    else process.env.REQUIRE_API_AUTH = prevReqAuth;
  }
});

test('ensureUuid produces deterministic valid UUIDs and preserves valid UUID inputs', async () => {
  const { ensureUuid, tenantScopedUuid } = await import('../../../server');
  const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

  const existing = '11111111-1111-4111-8111-111111111111';
  assert.equal(ensureUuid(existing, 'seed-a'), existing);

  const generated1 = ensureUuid('non-uuid-id', 'seed-a');
  const generated2 = ensureUuid('non-uuid-id', 'seed-a');
  assert.equal(generated1, generated2);
  assert.match(generated1, UUID_RE);

  // Two different owners submitting the same candidate UUID get distinct tenant-scoped UUIDs
  const tenantAId = tenantScopedUuid('owner-a', existing, 'seed');
  const tenantBId = tenantScopedUuid('owner-b', existing, 'seed');
  assert.match(tenantAId, UUID_RE);
  assert.match(tenantBId, UUID_RE);
  assert.notEqual(tenantAId, tenantBId);
  assert.equal(tenantScopedUuid('owner-a', existing, 'seed'), tenantAId);
});

test('SSE /api/alerts/stream isolates tenant-owned alerts from other teams', async () => {
  const { canStreamAlertToSubscriber } = await import('../../../server');

  const teamAAlert = { id: 'a1', owner_id: 'user-a1', org_id: 'org-alpha' };
  const teamATeammateAlert = { id: 'a2', owner_id: 'user-a2', org_id: 'org-alpha' };
  const teamBAlert = { id: 'b1', owner_id: 'user-b1', org_id: 'org-beta' };
  const personalAAlert = { id: 'p1', owner_id: 'user-a1', org_id: null };
  const unownedAlert = { id: 'u1', owner_id: null, org_id: null };

  // Team A member sees Team A's alerts (including teammate's) and own personal alerts, never Team B's
  assert.equal(canStreamAlertToSubscriber(teamAAlert, 'user-a1', 'org-alpha'), true);
  assert.equal(canStreamAlertToSubscriber(teamATeammateAlert, 'user-a1', 'org-alpha'), true);
  assert.equal(canStreamAlertToSubscriber(personalAAlert, 'user-a1', 'org-alpha'), true);
  assert.equal(canStreamAlertToSubscriber(teamBAlert, 'user-a1', 'org-alpha'), false);
  assert.equal(canStreamAlertToSubscriber(unownedAlert, 'user-a1', 'org-alpha'), false);

  // Unauthenticated local dev sees only unowned alerts, never any team's alerts
  assert.equal(canStreamAlertToSubscriber(unownedAlert, null, null), true);
  assert.equal(canStreamAlertToSubscriber(teamAAlert, null, null), false);
  assert.equal(canStreamAlertToSubscriber(teamBAlert, null, null), false);
});

test('POST /api/ingest/telemetry ignores spoofed caller org_id and never broadcasts to victim org', async () => {
  const { createApiApp, canStreamAlertToSubscriber } = await import('../../../server');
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
    const controller = new AbortController();
    const sseRes = await fetch(`${baseUrl}/api/alerts/stream`, { signal: controller.signal });
    const reader = sseRes.body!.getReader();
    const decoder = new TextDecoder();
    await reader.read(); // connected

    const res = await fetch(`${baseUrl}/api/ingest/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        alerts: [
          {
            org_id: 'victim-org-999',
            severity: 'CRITICAL',
            event: 'Spoofed Org Alert',
            ip: '198.51.100.123',
            asset: 'victim-db',
            timestamp: '2026-12-26T01:00:00Z',
          },
        ],
      }),
    });
    assert.equal(res.status, 200);

    const chunk = await reader.read();
    const frame = decoder.decode(chunk.value || new Uint8Array());
    assert.match(frame, /Spoofed Org Alert/);
    assert.doesNotMatch(frame, /victim-org-999/);
    assert.equal(canStreamAlertToSubscriber({ id: 'x', owner_id: null, org_id: null }, 'victim-user', 'victim-org-999'), false);

    controller.abort();
    await reader.cancel().catch(() => {});
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.REQUIRE_API_AUTH;
    else process.env.REQUIRE_API_AUTH = prevAuth;
    if (prevLocal === undefined) delete process.env.ALLOW_UNAUTH_LOCAL_DEV;
    else process.env.ALLOW_UNAUTH_LOCAL_DEV = prevLocal;
  }
});
