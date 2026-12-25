import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';

process.env.CYBERORBIT_NO_AUTOSTART = 'true';

test('1. isSafeRegexPattern rejects ReDoS nested quantifiers and invalid regexes', async () => {
  const { isSafeRegexPattern } = await import('../../../server');
  assert.equal(isSafeRegexPattern('(a+)+').safe, false);
  assert.equal(isSafeRegexPattern('([a-z]+)*').safe, false);
  assert.equal(isSafeRegexPattern('.*foo.*bar').safe, false);
  assert.equal(isSafeRegexPattern('[unclosed').safe, false);
  assert.equal(isSafeRegexPattern('(union\\s+select|xp_cmdshell)').safe, true);
});

test('2. /api/ingest/pcap enforces 5 MiB upload limit and rejects malformed PCAP', async () => {
  const { createApiApp, MAX_PCAP_UPLOAD_BYTES } = await import('../../../server');
  const prevAuth = process.env.ALLOW_UNAUTH_LOCAL_DEV;
  process.env.ALLOW_UNAUTH_LOCAL_DEV = 'true';
  process.env.REQUIRE_API_AUTH = 'false';
  const app = createApiApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const oversized = Buffer.alloc(MAX_PCAP_UPLOAD_BYTES + 1024, 0x41).toString('base64');
    const resBig = await fetch(`${baseUrl}/api/ingest/pcap`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filename: 'huge.pcap', contentBase64: oversized }),
    });
    assert.equal(resBig.status, 413);

    const resMalformed = await fetch(`${baseUrl}/api/ingest/pcap`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        filename: 'bad.pcap',
        contentBase64: Buffer.from('not-a-pcap').toString('base64'),
      }),
    });
    assert.equal(resMalformed.status, 400);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.ALLOW_UNAUTH_LOCAL_DEV;
    else process.env.ALLOW_UNAUTH_LOCAL_DEV = prevAuth;
  }
});
