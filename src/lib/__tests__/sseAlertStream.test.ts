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
  process.env.ALLOW_UNAUTH_LOCAL_DEV = 'true';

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

    controller.abort();
    await reader.cancel().catch(() => {});
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.ALLOW_UNAUTH_LOCAL_DEV;
    else process.env.ALLOW_UNAUTH_LOCAL_DEV = prevAuth;
  }
});
