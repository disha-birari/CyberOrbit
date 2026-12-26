import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { RealtimeNetworkAnomalyDetector } from '../../../server/lib/networkAnomalyDetector';
import { createAlertStream } from '../../../server/lib/alertStream';
import { createIngestRouter } from '../../../server/routes/ingest';
import { canStreamAlertToSubscriber } from '../../../server/lib/helpers';
import { parseSseChunk } from '../alertEventStream';

process.env.CYBERORBIT_NO_AUTOSTART = 'true';

test('RealtimeNetworkAnomalyDetector ignores normal baseline traffic and flags Z-score volume spikes', () => {
  const detector = new RealtimeNetworkAnomalyDetector();
  const baseTs = Date.now();

  // Seed 12 normal flows (~1.5 KB outbound)
  for (let i = 0; i < 12; i++) {
    const res = detector.evaluateEvent(
      {
        timestamp: new Date(baseTs + i * 1000).toISOString(),
        source_ip: '10.0.1.25',
        destination_ip: '10.0.2.10',
        destination_port: 443,
        bytes_in: 800 + (i % 3) * 50,
        bytes_out: 1400 + (i % 4) * 100,
      },
      'tenant-a'
    );
    assert.equal(res.isAnomaly, false);
  }

  // Sudden 2.5 MB outbound spike
  const spike = detector.evaluateEvent(
    {
      timestamp: new Date(baseTs + 15_000).toISOString(),
      source_ip: '10.0.1.25',
      destination_ip: '198.51.100.77',
      destination_port: 443,
      bytes_in: 900,
      bytes_out: 2_500_000,
    },
    'tenant-a'
  );
  assert.equal(spike.isAnomaly, true);
  assert.equal(spike.kind, 'VOLUME_SPIKE');
  assert.ok(spike.anomalyScore >= 0.72);
  assert.ok(spike.drivers.some((d) => d.feature === 'bytes_out' && d.z_score >= 3));
});

test('RealtimeNetworkAnomalyDetector flags 60s port scans and suspicious C2 ports', () => {
  const detector = new RealtimeNetworkAnomalyDetector();
  const baseTs = Date.now();

  const c2 = detector.evaluateEvent(
    {
      timestamp: new Date(baseTs).toISOString(),
      source_ip: '10.0.5.12',
      destination_ip: '203.0.113.8',
      destination_port: 4444,
      bytes_out: 512,
    },
    'tenant-b'
  );
  assert.equal(c2.isAnomaly, true);
  assert.equal(c2.kind, 'SUSPICIOUS_PORT');

  let scanDetected = false;
  for (let p = 1000; p < 1016; p++) {
    const res = detector.evaluateEvent(
      {
        timestamp: new Date(baseTs + (p - 1000) * 500).toISOString(),
        source_ip: '198.51.100.99',
        destination_ip: '10.0.1.10',
        destination_port: p,
        conn_state: 'S0',
        bytes_out: 64,
      },
      'tenant-b'
    );
    if (res.isAnomaly && res.kind === 'PORT_SCAN') {
      scanDetected = true;
    }
  }
  assert.equal(scanDetected, true);
});

test('POST /api/ingest/telemetry detects real-time network anomaly and broadcasts it over SSE', async () => {
  const prevAuth = process.env.REQUIRE_API_AUTH;
  const prevLocal = process.env.ALLOW_UNAUTH_LOCAL_DEV;
  process.env.REQUIRE_API_AUTH = 'false';
  process.env.ALLOW_UNAUTH_LOCAL_DEV = 'true';

  const app = express();
  app.use(express.json());
  const { alertStreamEmitter, recentStreamAlerts, publishStreamAlerts } = createAlertStream();
  app.use(
    '/api',
    createIngestRouter({
      supabaseServer: null,
      requireApiAuth: false,
      ai: null,
      geminiModel: 'gemini-3.5-flash-lite',
      parseGeminiJson: (s) => JSON.parse(s || '{}'),
      publishStreamAlerts,
      recentStreamAlerts,
      alertStreamEmitter,
      canStreamAlertToSubscriber,
      loadActiveSuppressionRules: async () => [],
    })
  );

  const server = app.listen(0, '127.0.0.1');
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

    const ingestRes = await fetch(`http://127.0.0.1:${port}/api/ingest/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        network_events: [
          {
            timestamp: new Date().toISOString(),
            source_ip: '198.51.100.55',
            destination_ip: '10.0.1.15',
            destination_port: 4444,
            protocol: 'TCP',
            bytes_in: 120,
            bytes_out: 15000,
          },
        ],
      }),
    });
    assert.equal(ingestRes.status, 200);
    const body = await ingestRes.json();
    assert.ok(body.ingested.alerts >= 1);

    let buffer = '';
    const received: any[] = [];
    const deadline = Date.now() + 3000;
    while (received.length < 1 && Date.now() < deadline) {
      const { value, done } = await reader.read();
      if (done) break;
      const chunk = parseSseChunk(buffer + decoder.decode(value, { stream: true }));
      buffer = chunk.rest;
      for (const ev of chunk.events) {
        if (ev.event === 'alert') received.push(JSON.parse(ev.data));
      }
    }

    assert.equal(received.length, 1);
    assert.equal(received[0].source, 'realtime-network-anomaly');
    assert.equal(received[0].ip, '198.51.100.55');
  } finally {
    ac.abort();
    server.closeAllConnections();
    server.close();
    if (prevAuth === undefined) delete process.env.REQUIRE_API_AUTH;
    else process.env.REQUIRE_API_AUTH = prevAuth;
    if (prevLocal === undefined) delete process.env.ALLOW_UNAUTH_LOCAL_DEV;
    else process.env.ALLOW_UNAUTH_LOCAL_DEV = prevLocal;
  }
});
