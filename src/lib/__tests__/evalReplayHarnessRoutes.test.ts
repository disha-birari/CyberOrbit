import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { AttackReplayView } from '../../views/AttackReplayView';
import { AuthProvider } from '../../context/AuthContext';

process.env.CYBERORBIT_NO_AUTOSTART = 'true';
process.env.SUPABASE_URL = '';
process.env.SUPABASE_SERVICE_ROLE_KEY = '';
process.env.VITE_SUPABASE_URL = '';
process.env.VITE_SUPABASE_ANON_KEY = '';

test('1. GET /api/eval/scorecards and POST /api/eval/run return real detection and triage results', async () => {
  const { createApiApp } = await import('../../../server');
  const prevAuth = process.env.REQUIRE_API_AUTH;
  const prevKey = process.env.GEMINI_API_KEY;
  process.env.REQUIRE_API_AUTH = 'false';
  process.env.GEMINI_API_KEY = '';

  const app = createApiApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const scRes = await fetch(`${baseUrl}/api/eval/scorecards`);
    assert.equal(scRes.status, 200);
    const scBody = await scRes.json();
    assert.equal(scBody.zeek_eval?.leakage_audit?.passed, true);
    assert.equal(scBody.injection_benchmark?.overall_defenses_on_flip_rate, 0);

    const runRes = await fetch(`${baseUrl}/api/eval/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal(runRes.status, 200);
    const runBody = await runRes.json();
    assert.equal(runBody.total_events, 5);
    assert.equal(runBody.detection?.true_positives, 3);
    assert.equal(runBody.detection?.false_positives, 0);
    assert.equal(runBody.detection?.false_negatives, 0);
    assert.equal(runBody.detection?.precision, 1);
    assert.equal(runBody.detection?.recall, 1);
    assert.equal(runBody.triage?.verification_rate, 1);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.REQUIRE_API_AUTH;
    else process.env.REQUIRE_API_AUTH = prevAuth;
    if (prevKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = prevKey;
  }
});

test('2. AttackReplayView renders the Reproducible Evaluation Harness panel', () => {
  const html = renderToStaticMarkup(
    React.createElement(
      AuthProvider,
      null,
      React.createElement(AttackReplayView, { client: null })
    )
  );
  assert.match(html, /Reproducible Evaluation Harness/);
  assert.match(html, /Run Labelled Replay/);
});
