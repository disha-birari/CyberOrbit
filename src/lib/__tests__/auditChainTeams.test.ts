import assert from 'node:assert/strict';
import test from 'node:test';
import { createAuditPersister } from '../../../server/lib/auditLog';
import { verifyAuditHashChain, verifyAuditHashChains } from '../../../server/policy/engine';

/** Minimal Supabase stand-in: team membership, the org_id trigger and the 031 unique index. */
function fakeDb(rows: any[], conflictsToInject = 0) {
  let conflicts = conflictsToInject;
  return {
    from(table: string) {
      const filters: Array<(r: any) => boolean> = [];
      let userId = '';
      const q: any = {
        select: () => q, not: () => q, order: () => q, limit: () => q,
        or: (s: string) => { userId = s.split('eq.')[1].split(',')[0]; return q; },
        eq: (c: string, v: string) => { if (c === 'user_id' || c === 'id') userId = v; filters.push((r) => r[c] === v); return q; },
        maybeSingle: async () => ({ data: table === 'user_profiles' ? { org_id: 'team' } : { user_id: userId, org_id: 'team', role: 'ANALYST' } }),
        insert: async ([row]: any[]) => {
          if (conflicts-- > 0) return { error: { code: '23505', message: 'duplicate' } };
          rows.push({ ...row }); return { error: null };
        },
        then: (ok: any) => ok({ data: table === 'audit_logs'
          ? rows.filter((r) => filters.every((f) => f(r))).sort((a, b) => b.timestamp.localeCompare(a.timestamp)).slice(0, 1)
          : [{ user_id: userId, org_id: 'team', role: 'ANALYST' }] }),
      };
      return q;
    },
  };
}
const entry = (id: string, owner: string) => ({ id, user: owner, owner_id: owner, action: 'RESPONSE_APPROVED', entity: 'x', timestamp: '2026-01-01T00:00:00.000Z' });

test('two teammates share one intact chain', async () => {
  const rows: any[] = [];
  const persist = createAuditPersister(fakeDb(rows), []);
  await persist(entry('1', 'alice'));
  await persist(entry('2', 'bob'));
  await persist(entry('3', 'alice'));
  assert.deepEqual(rows.map((r) => r.org_id), ['team', 'team', 'team']);
  assert.equal(verifyAuditHashChains(rows).intact, true);
  rows[2].entity = 'edited';
  assert.equal(verifyAuditHashChains(rows).intact, false);
});

test('a lost insert race is retried', async () => {
  const rows: any[] = [];
  await createAuditPersister(fakeDb(rows, 2), [])(entry('1', 'alice'));
  assert.equal(rows.length, 1);
});

test('separate tenants are verified separately', async () => {
  const mem: any[] = [];
  const persist = createAuditPersister(null, mem);
  await persist(entry('1', 'alice'));
  await persist(entry('2', 'zed'));
  assert.equal(verifyAuditHashChains([...mem].reverse()).intact, true);
  assert.equal(verifyAuditHashChain([...mem].reverse()).intact, false);
});
