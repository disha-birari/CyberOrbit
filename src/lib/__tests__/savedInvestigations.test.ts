import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { createInvestigationsRouter } from '../../../server/routes/investigations';

test('Saved threat-hunting queries, investigation templates, and pinned timelines isolate tenants', async () => {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    const user = req.header('x-test-user') || 'tenant-a';
    req.actor = { userId: user, email: `${user}@cyberorbit.sec`, role: 'ANALYST' };
    next();
  });
  app.use('/api', createInvestigationsRouter({ supabaseServer: null, requireApiAuth: false }));

  const server = app.listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  const { port } = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${port}/api`;

  try {
    // 1. Built-in templates
    const tplRes = await fetch(`${baseUrl}/investigations/templates`);
    assert.equal(tplRes.status, 200);
    const tplBody = await tplRes.json();
    assert.ok(tplBody.templates.length >= 3);

    // 2. Save a hunt query as Tenant A
    const qRes = await fetch(`${baseUrl}/investigations/queries`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-test-user': 'tenant-a' },
      body: JSON.stringify({ name: 'C2 Beacons', query: 'T1071', severity: 'HIGH' }),
    });
    assert.equal(qRes.status, 201);
    const qBody = await qRes.json();

    // Tenant A sees it; Tenant B does not
    const listA = await (await fetch(`${baseUrl}/investigations/queries`, { headers: { 'x-test-user': 'tenant-a' } })).json();
    const listB = await (await fetch(`${baseUrl}/investigations/queries`, { headers: { 'x-test-user': 'tenant-b' } })).json();
    assert.equal(listA.queries.length, 1);
    assert.equal(listB.queries.length, 0);

    // 3. Pin & unpin entity timeline
    const pinRes = await fetch(`${baseUrl}/investigations/pins`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-test-user': 'tenant-a' },
      body: JSON.stringify({ entity: '198.51.100.42', label: '198.51.100.42', notes: 'Active C2' }),
    });
    assert.equal(pinRes.status, 201);
    const pinsA = await (await fetch(`${baseUrl}/investigations/pins`, { headers: { 'x-test-user': 'tenant-a' } })).json();
    assert.equal(pinsA.pins.length, 1);

    const unpinRes = await fetch(`${baseUrl}/investigations/pins/${encodeURIComponent('198.51.100.42')}`, {
      method: 'DELETE',
      headers: { 'x-test-user': 'tenant-a' },
    });
    assert.equal(unpinRes.status, 200);

    const delQRes = await fetch(`${baseUrl}/investigations/queries/${qBody.query.id}`, {
      method: 'DELETE',
      headers: { 'x-test-user': 'tenant-a' },
    });
    assert.equal(delQRes.status, 200);
  } finally {
    server.closeAllConnections();
    server.close();
  }
});
