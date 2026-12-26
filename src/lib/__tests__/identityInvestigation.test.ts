import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { analyzeIdentityTimeline } from '../../../server/lib/identityInvestigation';
import { createIdentityRouter } from '../../../server/routes/identity';

test('analyzeIdentityTimeline detects impossible travel, login anomalies, privilege changes, and user-to-device links', () => {
  const report = analyzeIdentityTimeline('alice@cyberorbit.sec', [
    {
      provider: 'ENTRA_ID',
      principal: 'alice@cyberorbit.sec',
      action: 'SIGN_IN',
      outcome: 'SUCCESS',
      timestamp: '2026-12-26T10:00:00Z',
      source_ip: '198.51.100.10',
      country: 'US',
      city: 'New York',
      lat: 40.7128,
      lon: -74.006,
      device_id: 'dev-mac-01',
      device_name: 'Alice-MacBook-Pro',
      device_os: 'macOS 15',
    },
    {
      provider: 'OKTA',
      principal: 'alice@cyberorbit.sec',
      action: 'USER_LOGIN',
      outcome: 'SUCCESS',
      timestamp: '2026-12-26T11:00:00Z',
      source_ip: '203.0.113.55',
      country: 'JP',
      city: 'Tokyo',
      lat: 35.6762,
      lon: 139.6503,
      device_id: 'dev-win-02',
      device_name: 'Unknown-Win11-VM',
      device_os: 'Windows 11',
    },
    {
      provider: 'AWS_IAM',
      principal: 'alice@cyberorbit.sec',
      action: 'AttachUserPolicy',
      outcome: 'SUCCESS',
      timestamp: '2026-12-26T11:05:00Z',
      source_ip: '203.0.113.55',
      privilege_target: 'arn:aws:iam::aws:policy/AdministratorAccess',
    },
  ]);

  assert.equal(report.event_count, 3);
  assert.deepEqual(report.providers_seen.sort(), ['AWS_IAM', 'ENTRA_ID', 'OKTA']);
  assert.ok(report.findings.some((f) => f.kind === 'IMPOSSIBLE_TRAVEL' && f.severity === 'CRITICAL'));
  assert.ok(report.findings.some((f) => f.kind === 'LOGIN_ANOMALY' && f.mitre_id === 'T1078'));
  assert.ok(report.findings.some((f) => f.kind === 'PRIVILEGE_CHANGE' && f.mitre_id === 'T1098'));
  assert.equal(report.devices.length, 2);
  assert.ok(report.risk_score >= 80);
});

test('POST /api/identity/events and GET /api/identity/investigate/:principal work end-to-end', async () => {
  const app = express();
  app.use(express.json());
  app.use(
    '/api',
    createIdentityRouter({
      supabaseServer: null,
      requireApiAuth: false,
      memoryAuditLogs: [
        {
          id: 'aud-role-1',
          user: 'bob@cyberorbit.sec',
          action: 'ROLE_CHANGED',
          entity: 'bob@cyberorbit.sec',
          old_value: { role: 'VIEWER' },
          new_value: { role: 'ADMIN' },
          timestamp: '2026-12-26T12:00:00Z',
        },
      ],
    })
  );

  const server = app.listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  const { port } = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${port}/api`;

  try {
    const postRes = await fetch(`${baseUrl}/identity/events`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        events: [
          {
            provider: 'ENTRA_ID',
            principal: 'bob@cyberorbit.sec',
            action: 'LOGIN',
            outcome: 'FAILURE',
            timestamp: '2026-12-26T11:55:00Z',
            source_ip: '198.51.100.99',
            device_id: 'dev-bob-1',
            device_name: 'Bob-Laptop',
            device_os: 'Ubuntu 24.04',
          },
        ],
      }),
    });
    assert.equal(postRes.status, 200);

    const invRes = await fetch(`${baseUrl}/identity/investigate/${encodeURIComponent('bob@cyberorbit.sec')}`);
    assert.equal(invRes.status, 200);
    const body = await invRes.json();
    assert.equal(body.event_count, 2);
    assert.ok(body.findings.some((f: any) => f.kind === 'LOGIN_ANOMALY'));
    assert.ok(body.findings.some((f: any) => f.kind === 'PRIVILEGE_CHANGE'));
    assert.equal(body.devices[0].device_name, 'Bob-Laptop');
  } finally {
    server.closeAllConnections();
    server.close();
  }
});
