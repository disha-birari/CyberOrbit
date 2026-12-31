import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import express from 'express';
import { createStructuredRequestLogger, resolveRequestId } from '../../../server/middleware/requestLogger';

test('1. resolveRequestId preserves safe inbound IDs and replaces invalid ones', () => {
  assert.equal(resolveRequestId('req-abc_123.xyz'), 'req-abc_123.xyz');
  const generated = resolveRequestId('bad id with spaces\r\n<script>');
  assert.match(generated, /^[0-9a-f-]{36}$/i);
});

test('2. structured request logger sets X-Request-Id and emits valid JSON log lines', async () => {
  const lines: string[] = [];
  const app = express();
  app.use(createStructuredRequestLogger((line) => lines.push(line)));
  app.get('/api/ping', (_req, res) => res.json({ ok: true }));

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;

  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/ping`, {
      headers: { 'x-request-id': 'trace-test-001' },
    });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-request-id'), 'trace-test-001');
    assert.equal(lines.length, 1);

    const parsed = JSON.parse(lines[0]);
    assert.equal(parsed.msg, 'http_request');
    assert.equal(parsed.request_id, 'trace-test-001');
    assert.equal(parsed.method, 'GET');
    assert.equal(parsed.path, '/api/ping');
    assert.equal(parsed.status, 200);
    assert.equal(parsed.level, 'info');
    assert.equal(typeof parsed.duration_ms, 'number');
  } finally {
    await new Promise<void>((done) => server.close(() => done()));
  }
});
