import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import http from 'node:http';
import { createRateLimiter, createSupabaseAuthMiddleware, requireRole } from '../../../server/lib/serverSecurity';
import { parsePcapBuffer } from '../../../server/lib/pcapParser';
import { securityHeadersAndCorsMiddleware } from '../../../server/middleware/security';
import { createPlaybooksRouter } from '../../../server/routes/playbooks';
import { createOrgsRouter } from '../../../server/routes/orgs';
import { createSensorsRouter } from '../../../server/routes/sensors';
import { createMlRouter } from '../../../server/routes/ml';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { AttackTopologyGraph } from '../../components/AttackTopologyGraph';
import { MitreAttackMatrix } from '../../components/MitreAttackMatrix';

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

test('3. Modular routers (/api/playbooks, /api/orgs, /api/sensors, /api/ml) & CSP/CORS headers', async () => {
  const app = express();
  app.use(express.json());
  app.use(securityHeadersAndCorsMiddleware);
  const memoryResponseActions: any[] = [];
  let webhookCalls = 0;

  app.use((req: any, _res, next) => {
    req.actor = { userId: 'user-1', email: 'lead@cyberorbit.local', role: 'SOC_LEAD' };
    next();
  });

  app.use(
    '/api',
    createPlaybooksRouter({
      supabaseServer: null,
      requireApiAuth: false,
      memoryResponseActions,
      dispatchSoarWebhook: async () => {
        webhookCalls += 1;
        return true;
      },
    })
  );
  app.use('/api', createOrgsRouter({ supabaseServer: null, requireApiAuth: false }));
  app.use('/api', createSensorsRouter({ supabaseServer: null, requireApiAuth: false }));
  app.use('/api', createMlRouter({ supabaseServer: null, requireApiAuth: false }));

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // 1. Playbook create + evaluate -> queues BLOCK_IP & fires webhook
    const createPb = await fetch(`${baseUrl}/api/playbooks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'http://localhost:3000' },
      body: JSON.stringify({
        name: 'Critical TI Block',
        trigger_severity: 'CRITICAL',
        require_threat_intel: true,
        action_block_ttl_minutes: 60,
      }),
    });
    assert.equal(createPb.status, 200);
    assert.ok(createPb.headers.get('content-security-policy')?.includes("frame-ancestors 'none'"));
    assert.equal(createPb.headers.get('access-control-allow-origin'), 'http://localhost:3000');

    const evalResp = await fetch(`${baseUrl}/api/playbooks/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        severity: 'CRITICAL',
        ip: '185.220.101.47',
        asset: 'auth-gateway-01',
        threat_intel_match: true,
      }),
    });
    assert.equal(evalResp.status, 200);
    const evalJson: any = await evalResp.json();
    assert.equal(evalJson.triggered_count, 1);
    assert.equal(webhookCalls, 1);
    assert.equal(memoryResponseActions.length, 1);
    assert.equal(memoryResponseActions[0].action, 'BLOCK_IP');
    assert.equal(memoryResponseActions[0].status, 'PENDING');

    // 2. Orgs & Sensors endpoints
    const orgsResp = await fetch(`${baseUrl}/api/orgs`);
    assert.equal(orgsResp.status, 200);
    const orgsJson: any = await orgsResp.json();
    assert.deepEqual(orgsJson.organizations, []);

    const sensorsResp = await fetch(`${baseUrl}/api/sensors/heartbeat`);
    assert.equal(sensorsResp.status, 200);
    const sensorsJson: any = await sensorsResp.json();
    assert.deepEqual(sensorsJson.sensors, []);

    // 3. ML Status reads model_comparison.csv benchmarks
    const mlResp = await fetch(`${baseUrl}/api/ml/status`);
    assert.equal(mlResp.status, 200);
    const mlJson: any = await mlResp.json();
    assert.ok(Array.isArray(mlJson.benchmark_models));
    assert.ok(mlJson.benchmark_models.some((m: any) => m.model_name === 'Isolation Forest'));
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('4. AttackTopologyGraph and MitreAttackMatrix render attacker paths and ATT&CK techniques', () => {
  const sampleAlerts: any[] = [
    {
      id: 'a-1',
      severity: 'CRITICAL',
      event: 'SQL Injection Probe & Data Exfiltration',
      ip: '185.220.101.47',
      asset: 'db-cluster-primary',
      timestamp: new Date().toISOString(),
      status: 'UNREVIEWED',
      confidence: 96,
      payloadSnippet: 'UNION SELECT * FROM users',
      geoOrigin: 'FRA / DE',
      attackVector: 'SQLi -> Exfil',
    },
  ];
  const sampleIncidents: any[] = [
    {
      id: 'inc-1',
      title: 'Kill-Chain Campaign',
      severity: 'CRITICAL',
      status: 'CONTAINED',
      source_ip: '185.220.101.47',
      target_asset: 'db-cluster-primary',
      attack_vector: 'Port Scan -> Brute Force -> SQLi -> Exfiltration',
      confidence: 98,
      risk_score: 96,
      first_seen_at: new Date().toISOString(),
      last_seen_at: new Date().toISOString(),
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
    },
  ];

  const topoHtml = renderToStaticMarkup(
    React.createElement(AttackTopologyGraph, {
      alerts: sampleAlerts,
      incidents: sampleIncidents,
    })
  );
  assert.match(topoHtml, /185\.220\.101\.47/);
  assert.match(topoHtml, /db-cluster-primary/);
  assert.match(topoHtml, /Interactive Attack Topology/);

  const matrixHtml = renderToStaticMarkup(
    React.createElement(MitreAttackMatrix, {
      alerts: sampleAlerts,
      incidents: sampleIncidents,
    })
  );
  assert.match(matrixHtml, /T1046/);
  assert.match(matrixHtml, /T1110/);
  assert.match(matrixHtml, /T1190/);
  assert.match(matrixHtml, /T1041/);
});
