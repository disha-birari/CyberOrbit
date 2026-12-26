import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import { raiseForAsset } from '../../../server/lib/assetPriority';
import { createAssetsRouter } from '../../../server/routes/assets';
import { createEvidenceRouter } from '../../../server/routes/evidence';
import { createResponseRouter } from '../../../server/routes/response';

function withServer(app: express.Express): Promise<{ baseUrl: string; close: () => Promise<void> }> {
  return new Promise((resolve) => {
    const server = app.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({
        baseUrl: `http://127.0.0.1:${port}`,
        close: () => new Promise<void>((res) => server.close(() => res())),
      });
    });
  });
}

test('Step 1: AlertDetailDrawer displays Verified / Not verified and Not enough evidence', () => {
  const drawerPath = path.resolve(process.cwd(), 'src/components/AlertDetailDrawer.tsx');
  const src = fs.readFileSync(drawerPath, 'utf8');
  assert.match(src, /Not enough evidence/);
  assert.match(src, /'Verified' : 'Not verified'/);
  assert.match(src, /c\.eventIds\.join/);
});

test('Step 2: raiseForAsset boosts severity for critical/high assets and caps at CRITICAL', () => {
  const assets = [
    { ip: '10.0.1.50', hostname: 'prod-auth-01', importance: 'critical' },
    { ip: '10.0.1.60', hostname: 'dev-box', importance: 'low' },
  ];

  const boosted: Record<string, any> = raiseForAsset({ ip: '10.0.1.50', severity: 'LOW' }, assets);
  assert.equal(boosted.severity, 'MEDIUM');
  assert.equal(boosted.asset, 'prod-auth-01');
  assert.equal(boosted.asset_importance, 'critical');

  const capped = raiseForAsset({ dest_ip: '10.0.1.50', severity: 'CRITICAL' }, assets);
  assert.equal(capped.severity, 'CRITICAL');

  const lowAsset = raiseForAsset({ ip: '10.0.1.60', severity: 'LOW' }, assets);
  assert.equal(lowAsset.severity, 'LOW');

  const unmatched = raiseForAsset({ ip: '192.0.2.99', severity: 'LOW' }, assets);
  assert.equal(unmatched.severity, 'LOW');
});

test('Step 2: /api/assets validates input and persists via Supabase mock', async () => {
  const stored: any[] = [];
  const fakeSupabase: any = {
    from(table: string) {
      assert.equal(table, 'assets');
      return {
        select() {
          return {
            order() {
              return {
                limit: async () => ({ data: stored, error: null }),
              };
            },
          };
        },
        insert(row: any) {
          stored.unshift(row);
          return {
            select() {
              return {
                single: async () => ({ data: row, error: null }),
              };
            },
          };
        },
      };
    },
  };

  const app = express();
  app.use(express.json());
  app.use('/api', createAssetsRouter({ supabaseServer: fakeSupabase, requireApiAuth: false }));

  const { baseUrl, close } = await withServer(app);
  try {
    const postRes = await fetch(`${baseUrl}/api/assets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip: '10.0.1.50', hostname: 'prod-db', owner: 'SecOps', importance: 'critical' }),
    });
    assert.equal(postRes.status, 201);
    const created = await postRes.json();
    assert.equal(created.asset.ip, '10.0.1.50');
    assert.equal(created.asset.importance, 'critical');

    const getRes = await fetch(`${baseUrl}/api/assets`);
    assert.equal(getRes.status, 200);
    const listBody = await getRes.json();
    assert.equal(listBody.assets.length, 1);
  } finally {
    await close();
  }
});

test('Step 4: EMERGENCY_STOP=true locks response-actions/decide and execute-simulated with HTTP 423', async () => {
  const prev = process.env.EMERGENCY_STOP;
  process.env.EMERGENCY_STOP = 'true';

  const app = express();
  app.use(express.json());
  app.use(
    '/api',
    createResponseRouter({
      supabaseServer: null,
      requireApiAuth: false,
      memoryResponseActions: [],
      memoryAuditLogs: [],
      memoryProtectedAssets: [],
      enableActiveContainment: false,
      loadProtectedAssets: async () => [],
      normalizeDbResponseAction: (a) => String(a || ''),
      dispatchSoarWebhook: async () => true,
      updateIncidentStatusIfPresent: async () => {},
      VALID_AUDIT_ACTIONS: [],
      persistAuditEntry: async () => {},
    }),
  );

  const { baseUrl, close } = await withServer(app);
  try {
    const decideRes = await fetch(`${baseUrl}/api/response-actions/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action_id: 'act-1', decision: 'APPROVED' }),
    });
    assert.equal(decideRes.status, 423);

    const execRes = await fetch(`${baseUrl}/api/response-actions/execute-simulated`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'BLOCK_IP', target: '203.0.113.10' }),
    });
    assert.equal(execRes.status, 423);
  } finally {
    if (prev === undefined) delete process.env.EMERGENCY_STOP;
    else process.env.EMERGENCY_STOP = prev;
    await close();
  }
});

test('Step 5: /api/incidents/:id/evidence enforces incident ownership and appends evidence', async () => {
  const evidenceRows: any[] = [];
  const fakeSupabase: any = {
    from(table: string) {
      if (table === 'incidents') {
        return {
          select() {
            return {
              eq(_col: string, val: string) {
                return {
                  limit: async () => ({
                    data: val === 'inc-owned' ? [{ id: 'inc-owned', org_id: null, owner_id: null }] : [],
                    error: null,
                  }),
                };
              },
            };
          },
        };
      }
      if (table === 'incident_evidence') {
        return {
          select() {
            return {
              eq() {
                return {
                  order() {
                    return {
                      limit: async () => ({ data: evidenceRows, error: null }),
                    };
                  },
                };
              },
            };
          },
          insert(row: any) {
            evidenceRows.push(row);
            return {
              select() {
                return {
                  single: async () => ({ data: row, error: null }),
                };
              },
            };
          },
        };
      }
      throw new Error(`Unexpected table ${table}`);
    },
  };

  const app = express();
  app.use(express.json());
  app.use('/api', createEvidenceRouter({ supabaseServer: fakeSupabase, requireApiAuth: false }));

  const { baseUrl, close } = await withServer(app);
  try {
    const foreignRes = await fetch(`${baseUrl}/api/incidents/inc-other/evidence`);
    assert.equal(foreignRes.status, 404);

    const postRes = await fetch(`${baseUrl}/api/incidents/inc-owned/evidence`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind: 'ioc', summary: 'Observed C2 beacon', reference: 'sha256:abcd' }),
    });
    assert.equal(postRes.status, 201);
    const created = await postRes.json();
    assert.equal(created.item.kind, 'ioc');

    const getRes = await fetch(`${baseUrl}/api/incidents/inc-owned/evidence`);
    assert.equal(getRes.status, 200);
    const body = await getRes.json();
    assert.equal(body.evidence.length, 1);
  } finally {
    await close();
  }
});
