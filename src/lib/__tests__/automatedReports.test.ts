import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { computeSlaMetrics, createReportsRouter } from '../../../server/routes/reports';

test('computeSlaMetrics calculates SLA compliance, MTTR, and aging open breaches', () => {
  const now = Date.now();
  const res = computeSlaMetrics([
    {
      id: 'inc-1',
      title: 'Critical Breach',
      severity: 'CRITICAL',
      status: 'RESOLVED',
      created_at: new Date(now - 10 * 60_000).toISOString(),
      updated_at: new Date(now).toISOString(),
    },
    {
      id: 'inc-2',
      title: 'Aged Critical',
      severity: 'CRITICAL',
      status: 'OPEN',
      created_at: new Date(now - 45 * 60_000).toISOString(),
    },
  ]);

  assert.equal(res.total_incidents, 2);
  assert.equal(res.within_sla_count, 1);
  assert.equal(res.breached_sla_count, 1);
  assert.equal(res.sla_compliance_pct, 50);
  assert.equal(res.mttr_minutes, 10);
  assert.equal(res.aging_open_breaches.length, 1);
  assert.equal(res.aging_open_breaches[0].id, 'inc-2');
});

test('Automated report endpoints support run-now, history, SLA, and JSON/CSV compliance exports', async () => {
  const app = express();
  app.use(express.json());
  app.use(
    '/api',
    createReportsRouter({
      supabaseServer: null,
      requireApiAuth: false,
      ai: null,
      geminiModel: 'gemini-3.5-flash-lite',
      dispatchSoarWebhook: async () => true,
    })
  );

  const server = app.listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  const { port } = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${port}/api`;

  try {
    const runRes = await fetch(`${baseUrl}/reports/run-now`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cadence: 'weekly' }),
    });
    assert.equal(runRes.status, 200);
    const runBody = await runRes.json();
    assert.equal(runBody.ok, true);
    assert.equal(runBody.digest.cadence, 'weekly');

    const histRes = await fetch(`${baseUrl}/reports/history`);
    assert.equal(histRes.status, 200);
    const histBody = await histRes.json();
    assert.equal(histBody.history.length, 1);

    const slaRes = await fetch(`${baseUrl}/reports/sla`);
    assert.equal(slaRes.status, 200);
    const slaBody = await slaRes.json();
    assert.equal(slaBody.sla_compliance_pct, 100);

    const jsonComp = await fetch(`${baseUrl}/reports/compliance-export?format=json`);
    assert.equal(jsonComp.status, 200);
    const compBody = await jsonComp.json();
    assert.equal(compBody.audit_chain_verification.intact, true);

    const csvComp = await fetch(`${baseUrl}/reports/compliance-export?format=csv`);
    assert.equal(csvComp.status, 200);
    const csvText = await csvComp.text();
    assert.ok(csvText.startsWith('record_type,id,title_or_action'));
  } finally {
    server.closeAllConnections();
    server.close();
  }
});
