import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import http from 'node:http';
import { createRateLimiter, createSupabaseAuthMiddleware, requireRole } from '../serverSecurity';
import { parsePcapBuffer } from '../pcapParser';

function createTestApp() {
  const app = express();
  let requests = 0;
  app.use(express.json({ limit: '1mb' }));
  app.use((_req, _res, next) => {
    requests += 1;
    next();
  });

  app.get('/healthz', (_req, res) => res.json({ status: 'ok' }));
  app.get('/readyz', (_req, res) => res.json({ status: 'ready' }));
  app.get('/metrics', (_req, res) => {
    res.setHeader('Content-Type', 'text/plain; version=0.0.4');
    res.send(`cyberorbit_http_requests_total ${requests}\n`);
  });

  const limiter = createRateLimiter({ windowMs: 60_000, maxRequests: 50 });
  const auth = createSupabaseAuthMiddleware({ supabaseClient: null, requireAuth: true });
  app.use('/api', limiter, auth);
  app.post('/api/protected', requireRole(['ADMIN'], true), (_req, res) => res.json({ ok: true }));
  app.use('/api', (_req, res) => res.status(404).json({ error: 'API endpoint not found.' }));
  app.use('/api', (err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    res.status(err?.status || 500).json({ error: err?.message || 'Internal server error.' });
  });
  return app;
}

test('1. Express /healthz, /readyz, /metrics, /api 404 JSON, and RBAC auth integration', async () => {
  const app = createTestApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const h = await fetch(`${baseUrl}/healthz`);
    assert.equal(h.status, 200);
    assert.deepEqual(await h.json(), { status: 'ok' });

    const r = await fetch(`${baseUrl}/readyz`);
    assert.equal(r.status, 200);

    const m = await fetch(`${baseUrl}/metrics`);
    assert.equal(m.status, 200);
    assert.match(await m.text(), /cyberorbit_http_requests_total \d+/);

    const unauth = await fetch(`${baseUrl}/api/protected`, { method: 'POST' });
    assert.equal(unauth.status, 401);

    const badJson = await fetch(`${baseUrl}/api/unknown`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{invalid',
    });
    assert.equal(badJson.status, 400);
    const badBody: any = await badJson.json();
    assert.ok(badBody.error);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('2. parsePcapBuffer parses libpcap Ethernet+IPv4+TCP packet into normalized flow', () => {
  // Build minimal 24-byte global header (LE) + 16-byte packet header + 14-byte Ethernet + 20-byte IPv4 + 20-byte TCP
  const buf = Buffer.alloc(24 + 16 + 54);
  buf.writeUInt32LE(0xa1b2c3d4, 0);
  buf.writeUInt16LE(2, 4);
  buf.writeUInt16LE(4, 6);
  buf.writeUInt32LE(65535, 16);
  buf.writeUInt32LE(1, 20); // Ethernet

  buf.writeUInt32LE(1730289600, 24);
  buf.writeUInt32LE(0, 28);
  buf.writeUInt32LE(54, 32);
  buf.writeUInt32LE(54, 36);

  // Ethernet header -> IPv4 (0x0800)
  buf.writeUInt16BE(0x0800, 40 + 12);
  // IPv4 header
  const ip = 40 + 14;
  buf[ip] = 0x45; // v4, IHL=5
  buf.writeUInt16BE(40, ip + 2);
  buf[ip + 9] = 6; // TCP
  buf[ip + 12] = 198; buf[ip + 13] = 51; buf[ip + 14] = 100; buf[ip + 15] = 99;
  buf[ip + 16] = 10; buf[ip + 17] = 0; buf[ip + 18] = 1; buf[ip + 19] = 25;
  // TCP ports & SYN flag
  const tcp = ip + 20;
  buf.writeUInt16BE(54321, tcp);
  buf.writeUInt16BE(443, tcp + 2);
  buf[tcp + 13] = 0x02;

  const events = parsePcapBuffer(buf, 'test.pcap');
  assert.equal(events.length, 1);
  assert.equal(events[0].source_ip, '198.51.100.99');
  assert.equal(events[0].destination_ip, '10.0.1.25');
  assert.equal(events[0].destination_port, 443);
  assert.equal(events[0].protocol, 'TCP');
});
