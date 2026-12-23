import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { ReportsView } from '../../views/ReportsView';
import { AuthProvider } from '../../context/AuthContext';
import { computeSocMetrics } from '../socMetrics';
import { CyberIncident } from '../../types';

process.env.CYBERORBIT_NO_AUTOSTART = 'true';
process.env.SUPABASE_URL = '';
process.env.SUPABASE_SERVICE_ROLE_KEY = '';
process.env.VITE_SUPABASE_URL = '';
process.env.VITE_SUPABASE_ANON_KEY = '';

test('1. GET /api/reports/summary returns stored incidents array and measured evaluation results', async () => {
  const { createApiApp } = await import('../../../server');
  const prevAuth = process.env.REQUIRE_API_AUTH;
  process.env.REQUIRE_API_AUTH = 'false';

  const app = createApiApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const res = await fetch(`${baseUrl}/api/reports/summary`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.ok(Array.isArray(body.incidents));
    assert.equal(body.measured_results?.zeek_eval?.leakage_audit?.passed, true);
    assert.equal(body.measured_results?.injection_benchmark?.overall_defenses_on_flip_rate, 0);
    assert.ok(body.measured_results?.throughput_benchmark?.max_sustainable_eps > 0);
    assert.ok(body.measured_results?.chaos_benchmark);
    assert.ok(body.measured_results?.triage_experiment);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.REQUIRE_API_AUTH;
    else process.env.REQUIRE_API_AUTH = prevAuth;
  }
});

test('2. ReportsView renders stored incidents and measured evaluation results', () => {
  const incidents: CyberIncident[] = [
    {
      id: 'inc-rep-1',
      title: 'Correlated SSH Brute Force',
      severity: 'HIGH',
      status: 'RESOLVED',
      source_ip: '203.0.113.10',
      target_asset: 'auth-gw-01',
      attack_vector: 'Brute Force',
      confidence: 92,
      risk_score: 88,
      alert_count: 5,
      first_seen_at: '2026-10-30T01:00:00Z',
      last_seen_at: '2026-10-30T01:02:00Z',
      created_at: '2026-10-30T01:00:20Z',
      updated_at: '2026-10-30T01:04:00Z',
    },
  ];

  const metrics = computeSocMetrics({
    networkEvents: [],
    trafficMetrics: [],
    alerts: [],
    incidents,
    trafficSeries: [],
  });

  const html = renderToStaticMarkup(
    React.createElement(
      AuthProvider,
      null,
      React.createElement(ReportsView, {
        metrics,
        incidents,
        measuredResults: {
          zeek_eval: {
            models: { calibrated_stack_v1: { prevalences: { '1.0%': { pr_auc: 1.0 } } } },
          },
          injection_benchmark: {
            overall_defenses_off_flip_rate: 0.6667,
            overall_defenses_on_flip_rate: 0.0,
          },
          throughput_benchmark: {
            max_sustainable_eps: 2000,
          },
        },
      })
    )
  );

  assert.match(html, /Stored Security Incidents \(1\)/);
  assert.match(html, /Correlated SSH Brute Force/);
  assert.match(html, /Measured Evaluation &amp; Reliability Results/);
  assert.match(html, /0\.6667 → 0/);
  assert.match(html, /2000 eps/);
});
