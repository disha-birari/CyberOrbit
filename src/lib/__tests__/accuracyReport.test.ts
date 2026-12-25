import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import { buildAccuracyReport } from '../../../server/lib/accuracyReport';
import { createDetectionRouter } from '../../../server/routes/detection';
import { LlmGateway } from '../../../server/llm/gateway';

test('buildAccuracyReport computes attacks caught, attacks missed, and false alarms', () => {
  const events = [
    { id: 'atk-1', label: 1, source_ip: '198.51.100.1', event_type: 'ssh_failed' },
    { id: 'atk-2', label: 1, source_ip: '198.51.100.2', event_type: 'c2_beacon' },
    { id: 'ben-1', label: 0, source_ip: '10.0.0.5', event_type: 'tls_handshake' },
    { id: 'ben-2', label: 0, source_ip: '10.0.0.6', event_type: 'dns_query' },
  ];
  const matched = new Set(['atk-1', 'ben-1']);

  const report = buildAccuracyReport(events, matched);
  assert.equal(report.attacks_caught, 1);
  assert.equal(report.attacks_missed, 1);
  assert.equal(report.false_alarms, 1);
  assert.equal(report.benign_cleared, 1);
  assert.equal(report.accuracy, 0.5);
  assert.equal(report.missed_attacks[0].id, 'atk-2');
  assert.equal(report.false_alarm_events[0].id, 'ben-1');
});

test('POST /api/eval/run returns accuracy_report with caught, missed, and false alarms', async () => {
  const app = express();
  app.use(express.json());
  app.use(
    '/api',
    createDetectionRouter({
      supabaseServer: null,
      requireApiAuth: false,
      memoryResponseActions: [],
      llmGateway: new LlmGateway({ aiClient: null, model: 'gemini-3.5-flash-lite' }),
    })
  );

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const res: any = await (
      await fetch(`${baseUrl}/api/eval/run`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      })
    ).json();

    assert.ok(res.accuracy_report);
    assert.equal(typeof res.accuracy_report.attacks_caught, 'number');
    assert.equal(typeof res.accuracy_report.attacks_missed, 'number');
    assert.equal(typeof res.accuracy_report.false_alarms, 'number');
    assert.equal(typeof res.accuracy_report.accuracy, 'number');

    // SSRF protection blocks private/localhost/HTTP TAXII URLs
    const ssrfRes = await fetch(`${baseUrl}/api/threat-intel/sync-taxii`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ collection_url: 'http://169.254.169.254/latest/meta-data/' }),
    });
    assert.equal(ssrfRes.status, 400);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
