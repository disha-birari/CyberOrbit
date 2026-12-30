import test from 'node:test';
import assert from 'node:assert/strict';
import { parseSseChunk } from '../alertEventStream';
import { capRoleByTeam } from '../../../server/lib/serverSecurity';

process.env.CYBERORBIT_NO_AUTOSTART = 'true';

test('live stream parser handles split frames and ignores keepalives', () => {
  const first = parseSseChunk(': keepalive\n\nevent: alert\ndata: {"id"');
  assert.equal(first.events.length, 0);
  const second = parseSseChunk(first.rest + ':"1"}\n\n');
  assert.deepEqual(second.events, [{ event: 'alert', data: '{"id":"1"}' }]);
});

test('the team role can lower the account role but never raise it', async () => {
  const client = (teamRole: string) => ({
    from: (table: string) => {
      const q: any = {
        select: () => q, eq: () => q, or: () => q, order: () => q, limit: () => q,
        maybeSingle: async () => ({ data: table === 'user_profiles' ? { org_id: 'o' } : { org_id: 'o', role: teamRole } }),
      };
      return q;
    },
  });
  assert.equal(await capRoleByTeam(client('VIEWER'), 'u', 'ANALYST'), 'VIEWER');
  assert.equal(await capRoleByTeam(client('ADMIN'), 'u', 'VIEWER'), 'VIEWER');
});

test('direct execution refuses protected targets and two-approver actions', async () => {
  process.env.REQUIRE_API_AUTH = 'false';
  const { createApiApp } = await import('../../../server');
  const server = createApiApp().listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  const { port } = server.address() as { port: number };
  const run = (action: string, target: string) =>
    fetch(`http://127.0.0.1:${port}/api/response-actions/execute-simulated`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action, target, reason: 'test' }),
    });
  try {
    assert.equal((await run('BLOCK_IP', '127.0.0.1')).status, 403);
    assert.equal((await run('ISOLATE_HOST', '203.0.113.9')).status, 409);
    assert.equal((await run('BLOCK_IP', '203.0.113.9')).status, 200);
  } finally {
    server.closeAllConnections();
    server.close();
  }
});

test('POST /api/simulate-attack broadcasts created alerts to live SSE stream', async () => {
  process.env.REQUIRE_API_AUTH = 'false';
  const { createApiApp } = await import('../../../server');
  const server = createApiApp().listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  const { port } = server.address() as { port: number };
  const ac = new AbortController();

  try {
    const streamRes = await fetch(`http://127.0.0.1:${port}/api/alerts/stream`, {
      signal: ac.signal,
    });
    assert.equal(streamRes.status, 200);
    const reader = streamRes.body!.getReader();
    const decoder = new TextDecoder();

    const simRes = await fetch(`http://127.0.0.1:${port}/api/simulate-attack`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: 'kill_chain' }),
    });
    assert.equal(simRes.status, 200);

    let buffer = '';
    const received: any[] = [];
    const deadline = Date.now() + 3000;
    while (received.length < 4 && Date.now() < deadline) {
      const { value, done } = await reader.read();
      if (done) break;
      const chunk = parseSseChunk(buffer + decoder.decode(value, { stream: true }));
      buffer = chunk.rest;
      for (const ev of chunk.events) {
        if (ev.event === 'alert') received.push(JSON.parse(ev.data));
      }
    }

    assert.equal(received.length, 4);
    assert.equal(received[0].source, 'simulate-attack');
    assert.equal(received[0].ip, '198.51.100.42');
  } finally {
    ac.abort();
    server.closeAllConnections();
    server.close();
  }
});

test('verifyAuditHashChain survives Postgres TIMESTAMPTZ and JSONB key-order round-trips while catching tampering', async () => {
  const { computeAuditRowHash, verifyAuditHashChain } = await import('../../../server/policy/engine');
  const inserted = {
    id: '821cf846-c68c-4792-9c53-6fbfb59c7502',
    user: 'analyst@cyberorbit.sec',
    action: 'ALERT_STATUS_CHANGED',
    entity: 'alert-1',
    old_value: { status: 'UNREVIEWED', version: 1 },
    new_value: { status: 'CONFIRMED', notes: null, version: 2 },
    timestamp: '2026-12-26T12:00:00.000Z',
  };
  const rowHash = computeAuditRowHash(inserted, null);

  // Simulate Postgres returning +00:00 timestamp and reordered JSONB keys
  const fromPostgres = {
    ...inserted,
    old_value: { version: 1, status: 'UNREVIEWED' },
    new_value: { notes: null, status: 'CONFIRMED', version: 2 },
    timestamp: '2026-12-26T12:00:00+00:00',
    prev_hash: null,
    row_hash: rowHash,
  };
  const okRes = verifyAuditHashChain([fromPostgres]);
  assert.equal(okRes.intact, true);
  assert.equal(okRes.checked, 1);

  const tampered = verifyAuditHashChain([{ ...fromPostgres, action: 'TAMPERED_ACTION' }]);
  assert.equal(tampered.intact, false);
});
