import test from 'node:test';
import assert from 'node:assert/strict';

process.env.CYBERORBIT_NO_AUTOSTART = 'true';

test('a team alert is not streamed to its creator outside that team', async () => {
  const { canStreamAlertToSubscriber } = await import('../../../server');
  const row = { id: 'a', owner_id: 'user-1', org_id: 'org-a' };
  assert.equal(canStreamAlertToSubscriber(row, 'user-1', null), false);
  assert.equal(canStreamAlertToSubscriber(row, 'user-1', 'org-b'), false);
  assert.equal(canStreamAlertToSubscriber(row, 'user-1', 'org-a'), true);
});

test('API requires login by default', async () => {
  delete process.env.REQUIRE_API_AUTH;
  delete process.env.ALLOW_UNAUTH_LOCAL_DEV;
  const { createApiApp } = await import('../../../server');
  const server = createApiApp().listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  const { port } = server.address() as { port: number };
  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/auth/me`);
    assert.equal(res.status, 401);
  } finally {
    server.closeAllConnections();
    server.close();
  }
});
