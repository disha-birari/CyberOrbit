import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import {
  DEFAULT_PROTECTED_ASSETS,
  checkProtectedAsset,
  ipMatchesCidr,
  isContainmentAction,
} from '../../../server/lib/cidr';
import { createPlaybooksRouter } from '../../../server/routes/playbooks';

process.env.CYBERORBIT_NO_AUTOSTART = 'true';

async function withServer(app: express.Express, fn: (baseUrl: string) => Promise<void>) {
  const server = await new Promise<import('node:http').Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  try {
    const addr = server.address() as import('node:net').AddressInfo;
    await fn(`http://127.0.0.1:${addr.port}`);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

test('1. CIDR helper matches IPv4/IPv6 CIDRs and protected hostnames accurately', () => {
  assert.equal(ipMatchesCidr('127.0.0.1', '127.0.0.0/8'), true);
  assert.equal(ipMatchesCidr('169.254.169.254', '169.254.0.0/16'), true);
  assert.equal(ipMatchesCidr('::1', '::1/128'), true);
  assert.equal(ipMatchesCidr('185.220.101.47', '127.0.0.0/8'), false);

  assert.equal(checkProtectedAsset('127.0.0.1', DEFAULT_PROTECTED_ASSETS).protected, true);
  assert.equal(checkProtectedAsset('auth-gateway-01', DEFAULT_PROTECTED_ASSETS).protected, true);
  assert.equal(checkProtectedAsset('dns-resolver-01', DEFAULT_PROTECTED_ASSETS).protected, true);
  assert.equal(checkProtectedAsset('185.220.101.47', DEFAULT_PROTECTED_ASSETS).protected, false);

  assert.equal(isContainmentAction('BLOCK_IP'), true);
  assert.equal(isContainmentAction('ISOLATE_HOST'), true);
  assert.equal(isContainmentAction('MONITOR_HOST'), false);
});

test('1b. Never-block list blocks CIDR bypasses, IPv4-mapped IPv6, wildcards, and shell injection', () => {
  // Single-host CIDR and overlapping supernet
  assert.equal(checkProtectedAsset('127.0.0.1/32', DEFAULT_PROTECTED_ASSETS).protected, true);
  assert.equal(checkProtectedAsset('127.0.0.0/7', DEFAULT_PROTECTED_ASSETS).protected, true);
  assert.equal(checkProtectedAsset('169.254.169.254/32', DEFAULT_PROTECTED_ASSETS).protected, true);

  // IPv4-mapped IPv6 addresses (dotted & hex)
  assert.equal(checkProtectedAsset('::ffff:127.0.0.1', DEFAULT_PROTECTED_ASSETS).protected, true);
  assert.equal(checkProtectedAsset('::ffff:127.0.0.1/128', DEFAULT_PROTECTED_ASSETS).protected, true);
  assert.equal(checkProtectedAsset('::ffff:7f00:1', DEFAULT_PROTECTED_ASSETS).protected, true);
  assert.equal(checkProtectedAsset('::ffff:169.254.169.254', DEFAULT_PROTECTED_ASSETS).protected, true);
  assert.equal(checkProtectedAsset('::ffff:185.220.101.47', DEFAULT_PROTECTED_ASSETS).protected, false);

  // Wildcard CIDRs
  assert.equal(checkProtectedAsset('0.0.0.0/0', DEFAULT_PROTECTED_ASSETS).protected, true);
  assert.equal(checkProtectedAsset('::/0', DEFAULT_PROTECTED_ASSETS).protected, true);

  // Shell injection / invalid target syntax
  assert.equal(checkProtectedAsset('8.8.8.8; rm -rf /', DEFAULT_PROTECTED_ASSETS).protected, true);
  assert.equal(checkProtectedAsset('8.8.8.8 && whoami', DEFAULT_PROTECTED_ASSETS).protected, true);
  assert.equal(checkProtectedAsset('8.8.8.8$(id)', DEFAULT_PROTECTED_ASSETS).protected, true);
  assert.equal(checkProtectedAsset('185.220.101.47\nfoo', DEFAULT_PROTECTED_ASSETS).protected, true);

  // Legitimate external IP and CIDR remain allowed
  assert.equal(checkProtectedAsset('185.220.101.47/32', DEFAULT_PROTECTED_ASSETS).protected, false);
  assert.equal(checkProtectedAsset('198.51.100.0/24', DEFAULT_PROTECTED_ASSETS).protected, false);
  assert.equal(checkProtectedAsset('app-worker-07', DEFAULT_PROTECTED_ASSETS).protected, false);
});

test('2. Playbooks router refuses to queue BLOCK_IP for protected targets while allowing external IPs', async () => {
  const memoryActions: any[] = [];
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.actor = { userId: 'soc-lead-1', email: 'lead@cyberorbit.test', role: 'SOC_LEAD', source: 'test' };
    next();
  });
  app.use(
    '/api',
    createPlaybooksRouter({
      supabaseServer: null,
      requireApiAuth: false,
      memoryResponseActions: memoryActions,
      dispatchSoarWebhook: async () => false,
    })
  );

  await withServer(app, async (baseUrl) => {
    await fetch(`${baseUrl}/api/playbooks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Auto Block Critical',
        trigger_severity: 'CRITICAL',
        require_threat_intel: false,
        action_queue_block_ip: true,
        action_auto_create_incident: false,
        action_notify_webhook: false,
      }),
    });

    const protEval = await (
      await fetch(`${baseUrl}/api/playbooks/evaluate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ severity: 'CRITICAL', ip: '127.0.0.1' }),
      })
    ).json();
    assert.equal(protEval.triggered_count, 1);
    assert.equal(protEval.triggered[0].blocked_by_protected_list, true);
    assert.equal(protEval.triggered[0].queued_action_id, null);
    assert.equal(memoryActions.length, 0);

    const extEval = await (
      await fetch(`${baseUrl}/api/playbooks/evaluate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ severity: 'CRITICAL', ip: '185.220.101.47' }),
      })
    ).json();
    assert.equal(extEval.triggered[0].blocked_by_protected_list, false);
    assert.ok(extEval.triggered[0].queued_action_id);
    assert.equal(memoryActions.length, 1);
  });
});

test('3. /api/response-actions/recommend refuses protected targets and custom protected CIDRs with 403', async () => {
  const { createApiApp } = await import('../../../server');
  process.env.REQUIRE_API_AUTH = 'false';
  const app = createApiApp();
  await withServer(app, async (baseUrl) => {
    // Default protected loopback
    const res1 = await fetch(`${baseUrl}/api/response-actions/recommend`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'BLOCK_IP', target: '127.0.0.1', reason: 'Test' }),
    });
    assert.equal(res1.status, 403);
    const body1 = await res1.json();
    assert.match(body1.error, /protected/i);

    // Add custom protected CIDR
    const addRes = await fetch(`${baseUrl}/api/protected-assets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cidr: '10.99.0.0/24', label: 'Prod DB Subnet', reason: 'Core database tier' }),
    });
    assert.equal(addRes.status, 200);

    const res2 = await fetch(`${baseUrl}/api/response-actions/recommend`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'BLOCK_IP', target: '10.99.0.42', reason: 'Test' }),
    });
    assert.equal(res2.status, 403);
  });
});
