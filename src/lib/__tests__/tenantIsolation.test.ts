import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import {
  applyTenantOrOrgFilter,
  hashCollectorToken,
  isOrgMember,
  resolveActiveOrgId,
  resolveIngestOwnerId,
  stampTenantOwner,
} from '../../../server/lib/serverSecurity';
import { createSensorsRouter } from '../../../server/routes/sensors';
import { createPlaybooksRouter } from '../../../server/routes/playbooks';
import { createMlRouter } from '../../../server/routes/ml';

/**
 * In-memory tenant-aware Supabase query mock that enforces `.eq()` and `.or()` filters
 * so any unscoped service-role query immediately leaks Tenant B rows to Tenant A.
 */
function createTenantMockSupabase(seedRows: Record<string, any[]>) {
  return {
    from(table: string) {
      const filters: Array<(row: any) => boolean> = [];
      let pendingUpdate: Record<string, any> | null = null;
      let pendingInsert: any[] | null = null;
      let rowLimit = Infinity;

      const builder: any = {
        select() {
          return builder;
        },
        insert(rows: any[]) {
          pendingInsert = rows;
          return builder;
        },
        update(patch: Record<string, any>) {
          pendingUpdate = patch;
          return builder;
        },
        delete() {
          return builder;
        },
        eq(col: string, val: any) {
          filters.push((r) => r?.[col] === val);
          return builder;
        },
        or(expr: string) {
          const clauses = expr.split(',').map((c) => c.trim());
          filters.push((r) =>
            clauses.some((cl) => {
              const parts = cl.split('.eq.');
              if (parts.length === 2) {
                return String(r?.[parts[0]]) === parts[1];
              }
              return false;
            })
          );
          return builder;
        },
        gte() {
          return builder;
        },
        order() {
          return builder;
        },
        limit(n: number) {
          rowLimit = n;
          return builder;
        },
        maybeSingle() {
          return builder.then((res: any) => ({
            data: Array.isArray(res.data) ? res.data[0] ?? null : res.data ?? null,
            error: res.error,
          }));
        },
        single() {
          return builder.then((res: any) => ({
            data: Array.isArray(res.data) ? res.data[0] ?? null : res.data ?? null,
            error: res.error,
          }));
        },
        then(resolve: any, reject?: any) {
          try {
            const tableRows = seedRows[table] || [];
            if (pendingInsert) {
              const inserted = pendingInsert.map((r) => ({ ...r }));
              tableRows.push(...inserted);
              seedRows[table] = tableRows;
              return Promise.resolve({ data: inserted, error: null }).then(resolve, reject);
            }
            const matched = tableRows.filter((r) => filters.every((fn) => fn(r))).slice(0, rowLimit);
            if (pendingUpdate) {
              for (const r of matched) Object.assign(r, pendingUpdate);
            }
            return Promise.resolve({ data: matched, error: null }).then(resolve, reject);
          } catch (err) {
            return Promise.resolve({ data: null, error: err }).then(resolve, reject);
          }
        },
      };
      return builder;
    },
  };
}

function injectActor(userId: string, role: 'ADMIN' | 'SOC_LEAD' | 'ANALYST' | 'VIEWER' = 'SOC_LEAD') {
  return (req: any, _res: any, next: any) => {
    req.actor = { userId, email: `${userId}@cyberorbit.test`, role, source: 'test' };
    next();
  };
}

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

test('1. applyTenantOrOrgFilter and stampTenantOwner isolate tenant records', () => {
  const rows = [
    { id: '1', owner_id: 'tenant-a', org_id: 'org-a', secret: 'A' },
    { id: '2', owner_id: 'tenant-b', org_id: 'org-b', secret: 'B' },
  ];
  const db = createTenantMockSupabase({ alerts: rows });
  return applyTenantOrOrgFilter(db.from('alerts').select('*'), 'tenant-a', 'org-a').then((res: any) => {
    assert.equal(res.data.length, 1);
    assert.equal(res.data[0].id, '1');
    const stamped = stampTenantOwner([{ event: 'scan' }], 'tenant-a');
    assert.equal(stamped[0].owner_id, 'tenant-a');
  });
});

test('2. Collector tokens are SHA-256 hashed at rest and resolve only for active owner', async () => {
  const raw = 'cb_col_supersecret123';
  const hashed = hashCollectorToken(raw);
  assert.notEqual(hashed, raw);
  assert.equal(hashed.length, 64);

  const db = createTenantMockSupabase({
    collector_tokens: [
      { id: 'tok-b', owner_id: 'tenant-b', token_hash: hashed, is_active: true },
    ],
    user_profiles: [{ user_id: 'tenant-b', role: 'ANALYST' }],
  });
  const resolved = await resolveIngestOwnerId({
    supabaseClient: db as any,
    collectorToken: raw,
  });
  assert.equal(resolved.ok, true);
  assert.equal(resolved.ownerId, 'tenant-b');
});

test('3. Sensors router prevents Tenant A from viewing or revoking Tenant B collector tokens', async () => {
  const db = createTenantMockSupabase({
    collector_tokens: [
      { id: 'tok-a', owner_id: 'tenant-a', label: 'A-Sensor', token_prefix: 'cb_col_aaa', is_active: true },
      { id: 'tok-b', owner_id: 'tenant-b', label: 'B-Sensor', token_prefix: 'cb_col_bbb', is_active: true },
    ],
    network_events: [
      { id: 'ev-b', owner_id: 'tenant-b', source: 'suricata', timestamp: new Date().toISOString() },
    ],
  });

  const app = express();
  app.use(express.json());
  app.use(injectActor('tenant-a', 'ADMIN'));
  app.use('/api', createSensorsRouter({ supabaseServer: db as any, requireApiAuth: false }));

  await withServer(app, async (baseUrl) => {
    const hb = await (await fetch(`${baseUrl}/api/sensors/heartbeat`)).json();
    assert.equal(hb.sensors.length, 1);
    assert.equal(hb.sensors[0].id, 'tok-a');
    assert.equal(hb.total_events_last_60s, 0);

    await fetch(`${baseUrl}/api/sensors/tokens/tok-b`, { method: 'DELETE' });
    assert.equal(db.from('collector_tokens') ? true : false, true);
    const bToken = await db.from('collector_tokens').select('*').eq('id', 'tok-b').maybeSingle();
    assert.equal(bToken.data.is_active, true);
  });
});

test('4. Playbooks router isolates SOAR playbooks and threat indicators across tenants', async () => {
  const seed = {
    user_profiles: [{ id: 'tenant-a', user_id: 'tenant-a', org_id: 'org-a' }],
    soar_playbooks: [
      { id: 'pb-a', owner_id: 'tenant-a', org_id: 'org-a', name: 'A Playbook', enabled: true, trigger_severity: 'CRITICAL', require_threat_intel: true, action_notify_webhook: false, action_queue_block_ip: false, action_auto_create_incident: false, execution_count: 0 },
      { id: 'pb-b', owner_id: 'tenant-b', org_id: 'org-b', name: 'B Playbook', enabled: true, trigger_severity: 'CRITICAL', require_threat_intel: false, action_notify_webhook: false, action_queue_block_ip: false, action_auto_create_incident: false, execution_count: 0 },
    ],
    threat_indicators: [
      { id: 'ti-b', owner_id: 'tenant-b', org_id: 'org-b', indicator: '198.51.100.77' },
    ],
    incidents: [],
    response_actions: [],
  };
  const db = createTenantMockSupabase(seed);

  const app = express();
  app.use(express.json());
  app.use(injectActor('tenant-a', 'SOC_LEAD'));
  app.use('/api', createPlaybooksRouter({
    supabaseServer: db as any,
    requireApiAuth: false,
    memoryResponseActions: [],
    dispatchSoarWebhook: async () => false,
  }));

  await withServer(app, async (baseUrl) => {
    const list = await (await fetch(`${baseUrl}/api/playbooks`)).json();
    assert.equal(list.playbooks.length, 1);
    assert.equal(list.playbooks[0].id, 'pb-a');

    // Evaluating Tenant B's IOC IP as Tenant A must NOT match Tenant B's threat_indicators or trigger Tenant B's playbook
    const evalRes = await (await fetch(`${baseUrl}/api/playbooks/evaluate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ severity: 'CRITICAL', ip: '198.51.100.77', threat_intel_match: false }),
    })).json();
    assert.equal(evalRes.triggered_count, 0);
    assert.equal(seed.soar_playbooks[1].execution_count, 0);
  });
});

test('5. ML router scopes ML alerts and feedback updates to authenticated tenant only', async () => {
  const seed = {
    alerts: [
      { id: 'ml-a', owner_id: 'tenant-a', source: 'stream-worker-ml', status: 'OPEN', timestamp: new Date().toISOString() },
      { id: 'ml-b', owner_id: 'tenant-b', source: 'stream-worker-ml', status: 'OPEN', timestamp: new Date().toISOString() },
    ],
    audit_logs: [],
  };
  const db = createTenantMockSupabase(seed);

  const app = express();
  app.use(express.json());
  app.use(injectActor('tenant-a', 'ANALYST'));
  app.use('/api', createMlRouter({ supabaseServer: db as any, requireApiAuth: false }));

  await withServer(app, async (baseUrl) => {
    const statusRes = await (await fetch(`${baseUrl}/api/ml/status`)).json();
    assert.equal(statusRes.recent_ml_alerts.length, 1);
    assert.equal(statusRes.recent_ml_alerts[0].id, 'ml-a');

    // Tenant A cannot mark Tenant B's ML alert as FALSE_POSITIVE
    const fbResp = await fetch(`${baseUrl}/api/ml/feedback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ alert_id: 'ml-b', verdict: 'FALSE_POSITIVE' }),
    });
    assert.equal(fbResp.status, 404);
    assert.equal(seed.alerts[1].status, 'OPEN');
  });
});

test('6. resolveActiveOrgId verifies real organization_members membership before returning org_id', async () => {
  const db = createTenantMockSupabase({
    user_profiles: [
      { id: 'user-stale', user_id: 'user-stale', org_id: 'org-team-b' },
      { id: 'user-valid', user_id: 'user-valid', org_id: 'org-team-a' },
      { id: 'user-noprofileorg', user_id: 'user-noprofileorg', org_id: null },
    ],
    organization_members: [
      { org_id: 'org-team-a', user_id: 'user-valid', role: 'ANALYST', created_at: '2026-01-01T00:00:00Z' },
      { org_id: 'org-team-a', user_id: 'user-noprofileorg', role: 'ANALYST', created_at: '2026-01-02T00:00:00Z' },
    ],
  });

  // Stale/forged user_profiles.org_id without organization_members row must return null
  assert.equal(await resolveActiveOrgId(db, 'user-stale'), null);
  // Verified member gets their active org_id
  assert.equal(await resolveActiveOrgId(db, 'user-valid'), 'org-team-a');
  // Member without user_profiles.org_id still resolves via organization_members
  assert.equal(await resolveActiveOrgId(db, 'user-noprofileorg'), 'org-team-a');
  // Direct membership check blocks cross-team org_id parameter spoofing
  assert.equal(await isOrgMember(db, 'user-valid', 'org-team-a'), true);
  assert.equal(await isOrgMember(db, 'user-stale', 'org-team-b'), false);
});
