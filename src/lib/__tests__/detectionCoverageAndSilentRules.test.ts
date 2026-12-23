import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createDefaultSigmaRegistry } from '../../../server/lib/sigmaRegistry';
import {
  computeDetectionCoverage,
  monitorSilentRules,
} from '../../../server/lib/detectionCoverage';
import { MitreAttackMatrix } from '../../components/MitreAttackMatrix';

process.env.CYBERORBIT_NO_AUTOSTART = 'true';
process.env.SUPABASE_URL = '';
process.env.SUPABASE_SERVICE_ROLE_KEY = '';
process.env.VITE_SUPABASE_URL = '';
process.env.VITE_SUPABASE_ANON_KEY = '';

test('1. computeDetectionCoverage separates collected, tagged, and tested coverage', () => {
  const reg = createDefaultSigmaRegistry();
  // Break SIGMA-WEB-002 (T1190) test case so it is tagged but NOT tested
  const modified = reg.map((r) =>
    r.id === 'SIGMA-WEB-002'
      ? {
          ...r,
          testCase: {
            ...r.testCase,
            positiveEvent: { id: 'broken-pos', payload: 'benign normal traffic' },
          },
        }
      : r
  );

  const report = computeDetectionCoverage({
    sigmaRegistry: modified,
    collectedSources: ['zeek_conn', 'zeek_dns', 'suricata_eve', 'wazuh_auth'], // excludes ebpf_exec
  });

  const t1190 = report.techniques.find((t) => t.id === 'T1190');
  assert.equal(t1190?.collected, true);
  assert.equal(t1190?.tagged, true);
  assert.equal(t1190?.tested, false, 'Failing test case must exclude T1190 from tested coverage');

  const t1059 = report.techniques.find((t) => t.id === 'T1059'); // requires ebpf_exec
  assert.equal(t1059?.collected, false);
  assert.equal(t1059?.tagged, false);
  assert.equal(t1059?.tested, false);

  assert.ok(report.summary.collected_count > report.summary.tagged_count);
  assert.ok(report.summary.tagged_count > report.summary.tested_count);
});

test('2. monitorSilentRules detects NEVER_FIRED, SILENT_STALE, and ACTIVE rules', () => {
  const reg = createDefaultSigmaRegistry();
  const nowMs = Date.parse('2026-12-24T00:00:00Z');
  reg[0].lastFiredAt = '2026-12-23T12:00:00Z'; // 0.5 days ago -> ACTIVE
  reg[1].lastFiredAt = '2026-12-01T00:00:00Z'; // 23 days ago -> SILENT_STALE
  reg[2].lastFiredAt = null; // NEVER_FIRED

  const monitored = monitorSilentRules(reg, { staleAfterDays: 7, nowMs });
  assert.equal(monitored[0].silentStatus, 'ACTIVE');
  assert.equal(monitored[1].silentStatus, 'SILENT_STALE');
  assert.equal(monitored[2].silentStatus, 'NEVER_FIRED');
});

test('3. GET /api/detection/coverage and MitreAttackMatrix expose collected, tagged, tested, and silent rules', async () => {
  const { createApiApp } = await import('../../../server');
  const prevAuth = process.env.REQUIRE_API_AUTH;
  process.env.REQUIRE_API_AUTH = 'false';

  const app = createApiApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const res = await fetch(`${baseUrl}/api/detection/coverage`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(typeof body.summary?.collected_count, 'number');
    assert.equal(typeof body.summary?.tagged_count, 'number');
    assert.equal(typeof body.summary?.tested_count, 'number');
    assert.ok(Array.isArray(body.silent_rules));
    assert.ok(body.silent_count >= 1);

    const html = renderToStaticMarkup(
      React.createElement(MitreAttackMatrix, {
        alerts: [],
        incidents: [],
        coverageSummary: body.summary,
        silentRuleCount: body.silent_count,
      })
    );
    assert.match(html, /Collected Coverage/);
    assert.match(html, /Tagged Coverage/);
    assert.match(html, /Tested Coverage/);
    assert.match(html, /Silent Rules/);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.REQUIRE_API_AUTH;
    else process.env.REQUIRE_API_AUTH = prevAuth;
  }
});
