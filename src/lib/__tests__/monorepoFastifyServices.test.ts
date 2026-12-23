import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import { OcsfEventSchema, SigmaRuleSchema } from '../../../packages/shared/src/index';
import { createFastifyApp } from '../../../services/api/src/app';

test('1. packages/shared validates SigmaRuleSchema and OcsfEventSchema', () => {
  const sigma = SigmaRuleSchema.parse({
    id: 'sig-ssh-01',
    title: 'SSH Brute Force Burst',
    level: 'high',
    logsource: { category: 'network', product: 'zeek', service: 'ssh' },
    detection: { selection: { dst_port: 22 }, condition: 'selection' },
    tags: ['attack.t1110'],
  });
  assert.equal(sigma.id, 'sig-ssh-01');

  const ocsf = OcsfEventSchema.parse({
    timestamp: '2026-12-24T00:00:00Z',
    source_ip: '203.0.113.5',
    destination_ip: '10.0.0.5',
    destination_port: 22,
    event_type: 'ssh_auth_failure',
    severity: 'HIGH',
    raw_source: 'zeek',
  });
  assert.equal(ocsf.protocol, 'TCP');
});

test('2. services/api Fastify enforces auth, tenant isolation, constrained triage, policy, and audit chain', async () => {
  const app = await createFastifyApp({ requireAuth: true, aiClient: null });
  try {
    // Unauthenticated rejected
    const unauth = await app.inject({ method: 'GET', url: '/api/tenants' });
    assert.equal(unauth.statusCode, 401);

    const headersA = { authorization: 'Bearer token-tenant-a', 'x-tenant-id': 'tenant-a', 'x-actor-role': 'ADMIN' };
    const headersB = { authorization: 'Bearer token-tenant-b', 'x-tenant-id': 'tenant-b', 'x-actor-role': 'ANALYST' };

    const health = await app.inject({ method: 'GET', url: '/healthz' });
    assert.equal(health.statusCode, 200);
    assert.equal(health.json().service, 'cyberorbit-fastify-api');

    const tenantRes = await app.inject({ method: 'GET', url: '/api/tenants', headers: headersA });
    assert.equal(tenantRes.statusCode, 200);
    assert.equal(tenantRes.json().active_tenant, 'tenant-a');

    // Tenant A creates alert; Tenant B cannot see it
    const createAlert = await app.inject({
      method: 'POST',
      url: '/api/alerts',
      headers: headersA,
      payload: { id: 'al-fast-1', event: 'SSH Brute Force', ip: '198.51.100.77', severity: 'CRITICAL' },
    });
    assert.equal(createAlert.statusCode, 201);

    const listB = await app.inject({ method: 'GET', url: '/api/alerts', headers: headersB });
    assert.equal(listB.statusCode, 200);
    assert.equal(listB.json().alerts.length, 0);

    // Constrained triage via services/triage
    const triage = await app.inject({
      method: 'POST',
      url: '/api/analyze-alert',
      headers: headersA,
      payload: { alert: { id: 'al-fast-1', event: 'SSH Brute Force', ip: '198.51.100.77', severity: 'CRITICAL' } },
    });
    assert.equal(triage.statusCode, 200);
    assert.equal(triage.json().is_advisory_only, true);
    assert.equal(triage.json().investigation.verification_rate, 1);

    // Policy engine refuses protected IP, queues advisory PENDING for external IP
    const protRec = await app.inject({
      method: 'POST',
      url: '/api/response-actions/recommend',
      headers: headersA,
      payload: { action: 'BLOCK_IP', target: '127.0.0.1' },
    });
    assert.equal(protRec.statusCode, 403);

    const extRec = await app.inject({
      method: 'POST',
      url: '/api/response-actions/recommend',
      headers: headersA,
      payload: { action: 'BLOCK_IP', target: '198.51.100.77', reason: 'Confirmed brute force' },
    });
    assert.equal(extRec.statusCode, 200);
    assert.equal(extRec.json().status, 'PENDING');

    const audit = await app.inject({ method: 'GET', url: '/api/audit/verify', headers: headersA });
    assert.equal(audit.statusCode, 200);
    assert.equal(audit.json().intact, true);
    assert.equal(audit.json().checked, 1);
  } finally {
    await app.close();
  }
});

test('3. services/api Fastify SSE /api/alerts/stream delivers live tenant-scoped alerts', async () => {
  const app = await createFastifyApp({ requireAuth: false });
  await app.listen({ port: 0, host: '127.0.0.1' });
  const { port } = app.server.address() as AddressInfo;

  try {
    const received = await new Promise<string>((resolve, reject) => {
      const req = http.get(
        `http://127.0.0.1:${port}/api/alerts/stream`,
        { headers: { 'x-tenant-id': 'tenant-sse' } },
        (res) => {
          let buf = '';
          res.on('data', (chunk) => {
            buf += chunk.toString('utf8');
            if (buf.includes('event: connected') && !buf.includes('al-sse-1')) {
              void fetch(`http://127.0.0.1:${port}/api/alerts`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'x-tenant-id': 'tenant-sse' },
                body: JSON.stringify({ id: 'al-sse-1', event: 'Live SSE Test Alert' }),
              });
            }
            if (buf.includes('al-sse-1')) {
              req.destroy();
              resolve(buf);
            }
          });
        }
      );
      req.on('error', reject);
      setTimeout(() => {
        req.destroy();
        reject(new Error('SSE stream timeout'));
      }, 4000);
    });

    assert.match(received, /event: connected/);
    assert.match(received, /event: alert/);
    assert.match(received, /al-sse-1/);
  } finally {
    await app.close();
  }
});
