import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { createAssetsRouter } from '../../../server/routes/assets';
import { createEvidenceRouter } from '../../../server/routes/evidence';

async function withServer(app: express.Express) {
  const server = await new Promise<import('node:http').Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const addr = server.address() as import('node:net').AddressInfo;
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

test('POST /api/assets validates IP/CIDR and field bounds, and DELETE /api/assets/:id removes owned assets', async () => {
  const stored: any[] = [];
  const fakeSupabase: any = {
    from(table: string) {
      assert.equal(table, 'assets');
      return {
        insert(row: any) {
          stored.push(row);
          return {
            select() {
              return {
                single: async () => ({ data: row, error: null }),
              };
            },
          };
        },
        delete() {
          return {
            eq(_col: string, id: string) {
              return {
                select: async () => {
                  const idx = stored.findIndex((r) => r.id === id);
                  if (idx === -1) return { data: [], error: null };
                  const [removed] = stored.splice(idx, 1);
                  return { data: [{ id: removed.id }], error: null };
                },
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
    const badIpRes = await fetch(`${baseUrl}/api/assets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip: 'not-an-ip', importance: 'high' }),
    });
    assert.equal(badIpRes.status, 400);

    const badCidrRes = await fetch(`${baseUrl}/api/assets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip: '10.0.0.0/33', importance: 'high' }),
    });
    assert.equal(badCidrRes.status, 400);

    const longHostRes = await fetch(`${baseUrl}/api/assets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip: '10.0.1.5', hostname: 'a'.repeat(161) }),
    });
    assert.equal(longHostRes.status, 400);

    const okRes = await fetch(`${baseUrl}/api/assets`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip: '10.0.1.0/24', hostname: 'core-subnet', owner: 'secops', importance: 'critical' }),
    });
    assert.equal(okRes.status, 201);
    const created = await okRes.json();
    assert.equal(created.asset.ip, '10.0.1.0/24');

    const delMissing = await fetch(`${baseUrl}/api/assets/missing-id`, { method: 'DELETE' });
    assert.equal(delMissing.status, 404);

    const delOk = await fetch(`${baseUrl}/api/assets/${created.asset.id}`, { method: 'DELETE' });
    assert.equal(delOk.status, 200);
    const delBody = await delOk.json();
    assert.equal(delBody.deleted, created.asset.id);
  } finally {
    await close();
  }
});

test('POST/DELETE /api/incidents/:id/evidence validates length bounds and supports deletion', async () => {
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
                    data: val === 'inc-1' ? [{ id: 'inc-1', org_id: null, owner_id: null }] : [],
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
          delete() {
            return {
              eq(_col1: string, id: string) {
                return {
                  eq(_col2: string, incId: string) {
                    return {
                      select: async () => {
                        const idx = evidenceRows.findIndex((r) => r.id === id && r.incident_id === incId);
                        if (idx === -1) return { data: [], error: null };
                        const [removed] = evidenceRows.splice(idx, 1);
                        return { data: [{ id: removed.id }], error: null };
                      },
                    };
                  },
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
    const longSummary = await fetch(`${baseUrl}/api/incidents/inc-1/evidence`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind: 'note', summary: 'x'.repeat(2001) }),
    });
    assert.equal(longSummary.status, 400);

    const longRef = await fetch(`${baseUrl}/api/incidents/inc-1/evidence`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind: 'ioc', summary: 'Valid summary', reference: 'r'.repeat(501) }),
    });
    assert.equal(longRef.status, 400);

    const okRes = await fetch(`${baseUrl}/api/incidents/inc-1/evidence`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind: 'ioc', summary: 'Beacon hash', reference: 'sha256:1234' }),
    });
    assert.equal(okRes.status, 201);
    const created = await okRes.json();

    const delMissing = await fetch(`${baseUrl}/api/incidents/inc-1/evidence/nonexistent`, {
      method: 'DELETE',
    });
    assert.equal(delMissing.status, 404);

    const delOk = await fetch(`${baseUrl}/api/incidents/inc-1/evidence/${created.item.id}`, {
      method: 'DELETE',
    });
    assert.equal(delOk.status, 200);
    const delBody = await delOk.json();
    assert.equal(delBody.deleted, created.item.id);
  } finally {
    await close();
  }
});
