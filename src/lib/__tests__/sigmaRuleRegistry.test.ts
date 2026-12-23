import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import {
  createDefaultSigmaRegistry,
  runSigmaRegistryAgainstEvents,
  verifySigmaRuleTestCase,
} from '../../../server/lib/sigmaRegistry';

process.env.CYBERORBIT_NO_AUTOSTART = 'true';
process.env.SUPABASE_URL = '';
process.env.SUPABASE_SERVICE_ROLE_KEY = '';
process.env.VITE_SUPABASE_URL = '';
process.env.VITE_SUPABASE_ANON_KEY = '';

test('1. Every Sigma rule in registry has owner, testCase, lastFiredAt, and HEALTHY status', () => {
  const reg = createDefaultSigmaRegistry();
  assert.ok(reg.length >= 3);
  for (const rule of reg) {
    assert.ok(rule.owner.length > 0);
    assert.ok(rule.testCase.positiveEvent);
    assert.ok(rule.testCase.negativeEvent);
    assert.equal(rule.healthStatus, 'HEALTHY');
    assert.equal(rule.testCase.lastTestPassed, true);
    assert.equal(rule.lastFiredAt, null);
  }

  // Broken test case flips healthStatus to FAILING_TEST
  const broken = verifySigmaRuleTestCase({
    ...reg[0],
    testCase: {
      ...reg[0].testCase,
      positiveEvent: { destination_port: 443, event_type: 'benign' },
    },
  });
  assert.equal(broken.healthStatus, 'FAILING_TEST');
  assert.equal(broken.testCase.lastTestPassed, false);
});

test('2. runSigmaRegistryAgainstEvents evaluates events and updates lastFiredAt only for matched rules', () => {
  const reg = createDefaultSigmaRegistry();
  const firedAt = '2026-12-24T00:00:00.000Z';
  const result = runSigmaRegistryAgainstEvents(
    reg,
    [
      { id: 'ev-ssh-1', destination_port: 22, event_type: 'ssh_auth_failure' },
      { id: 'ev-benign-1', destination_port: 443, event_type: 'tls_handshake' },
    ],
    firedAt
  );

  assert.equal(result.matches.length, 1);
  assert.equal(result.matches[0].ruleId, 'SIGMA-AUTH-001');
  assert.equal(result.matches[0].eventId, 'ev-ssh-1');
  assert.deepEqual(result.firedRuleIds, ['SIGMA-AUTH-001']);

  const sshRule = result.updatedRegistry.find((r) => r.id === 'SIGMA-AUTH-001');
  const sqliRule = result.updatedRegistry.find((r) => r.id === 'SIGMA-WEB-002');
  assert.equal(sshRule?.lastFiredAt, firedAt);
  assert.equal(sqliRule?.lastFiredAt, null);
});

test('3. GET /api/rules/sigma and POST /api/rules/sigma/run execute against events and update lastFiredAt', async () => {
  const { createApiApp } = await import('../../../server');
  const prevAuth = process.env.REQUIRE_API_AUTH;
  process.env.REQUIRE_API_AUTH = 'false';

  const app = createApiApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const getRes = await fetch(`${baseUrl}/api/rules/sigma`);
    assert.equal(getRes.status, 200);
    const getBody = await getRes.json();
    assert.ok(Array.isArray(getBody.rules));
    assert.ok(getBody.rules.every((r: any) => r.healthStatus === 'HEALTHY' && r.owner));

    const runRes = await fetch(`${baseUrl}/api/rules/sigma/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        events: [
          { id: 'live-1', payload: "GET /login?user=' OR '1'='1 HTTP/1.1" },
          { id: 'live-2', destination_port: 53, query: 'exfil.tunnel.attacker.example' },
        ],
      }),
    });
    assert.equal(runRes.status, 200);
    const runBody = await runRes.json();
    assert.equal(runBody.total_events, 2);
    assert.equal(runBody.total_matches, 2);
    assert.ok(runBody.fired_rule_ids.includes('SIGMA-WEB-002'));
    assert.ok(runBody.fired_rule_ids.includes('SIGMA-DNS-003'));

    const webRule = runBody.rules.find((r: any) => r.id === 'SIGMA-WEB-002');
    assert.ok(webRule?.lastFiredAt);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.REQUIRE_API_AUTH;
    else process.env.REQUIRE_API_AUTH = prevAuth;
  }
});
