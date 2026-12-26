import test from 'node:test';
import assert from 'node:assert/strict';
import { parseSseChunk } from '../alertEventStream';
import { capRoleByTeam } from '../serverSecurity';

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
