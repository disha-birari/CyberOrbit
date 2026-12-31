import test from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_PROTECTED_ASSETS } from '../../../server/lib/cidr';
import {
  computeAuditRowHash,
  decidePolicy,
  deriveAutonomyFromDrift,
  verifyAuditHashChain,
} from '../../../server/policy/engine';

test('1. decidePolicy rejects malformed, protected, missing-TTL, over-cap, and observe-mode actions', () => {
  const baseCtx = {
    protectedTargets: DEFAULT_PROTECTED_ASSETS,
    autonomy: 'approve' as const,
    actionsLastHour: 0,
    rateCap: 10,
  };

  // Malformed action
  assert.equal(decidePolicy({ kind: 'DROP_ALL', target: '1.2.3.4' }, baseCtx).outcome, 'deny');
  // Protected target
  assert.equal(decidePolicy({ kind: 'BLOCK_IP', target: '127.0.0.1', ttlMinutes: 60 }, baseCtx).outcome, 'deny');
  // Missing TTL on T2
  assert.equal(decidePolicy({ kind: 'BLOCK_IP', target: '185.220.101.5' }, baseCtx).outcome, 'deny');
  // Over rate cap
  assert.equal(
    decidePolicy({ kind: 'BLOCK_IP', target: '185.220.101.5', ttlMinutes: 60 }, { ...baseCtx, actionsLastHour: 10 }).outcome,
    'deny'
  );
  // Observe-only autonomy blocks containment but allows non-disruptive MONITOR_HOST and UNBLOCK_IP
  assert.equal(
    decidePolicy({ kind: 'BLOCK_IP', target: '185.220.101.5', ttlMinutes: 60 }, { ...baseCtx, autonomy: 'observe' }).outcome,
    'deny'
  );
  assert.equal(
    decidePolicy({ kind: 'MONITOR_HOST', target: 'app-node-02' }, { ...baseCtx, autonomy: 'observe' }).allowed,
    true
  );
  assert.equal(
    decidePolicy({ kind: 'UNBLOCK_IP', target: '185.220.101.5' }, { ...baseCtx, autonomy: 'observe' }).allowed,
    true
  );
  // Valid T2 under approve autonomy requires 1 approval; T3 requires 2
  const t2 = decidePolicy({ kind: 'BLOCK_IP', target: '185.220.101.5', ttlMinutes: 60 }, baseCtx);
  assert.equal(t2.outcome, 'need_approvals');
  assert.equal(t2.requiredApprovals, 1);

  const t3 = decidePolicy({ kind: 'ISOLATE_HOST', target: 'app-node-02', ttlMinutes: 60 }, baseCtx);
  assert.equal(t3.outcome, 'need_approvals');
  assert.equal(t3.requiredApprovals, 2);
});

test('2. Advisory-only v1 default never auto-blocks; earned autonomy downgrades auto -> approve -> observe as PSI rises', () => {
  // Default v1 advisory-only: healthy model recommends approval ('approve'), never 'auto'
  assert.equal(deriveAutonomyFromDrift({ driftStatus: 'HEALTHY', psiScore: 0.05, modelConfidence: 0.92 }).autonomy, 'approve');
  // Once earned autonomy is unlocked, drift-gating transitions auto -> approve -> observe
  assert.equal(
    deriveAutonomyFromDrift({ driftStatus: 'HEALTHY', psiScore: 0.05, modelConfidence: 0.92, earnedAutonomyUnlocked: true }).autonomy,
    'auto'
  );
  assert.equal(
    deriveAutonomyFromDrift({ driftStatus: 'WARNING', psiScore: 0.18, modelConfidence: 0.9, earnedAutonomyUnlocked: true }).autonomy,
    'approve'
  );
  assert.equal(
    deriveAutonomyFromDrift({ driftStatus: 'DRIFT_DETECTED', psiScore: 0.35, modelConfidence: 0.9, earnedAutonomyUnlocked: true }).autonomy,
    'observe'
  );
});

test('3. Audit hash chain verifies intact logs and detects single-row tampering', () => {
  const row1: Record<string, any> = {
    id: 'aud-1',
    user: 'analyst@cyberorbit.sec',
    action: 'RESPONSE_REQUESTED',
    entity: 'act-1',
    old_value: null,
    new_value: { status: 'PENDING' },
    timestamp: '2026-12-23T00:00:00Z',
    prev_hash: null,
  };
  row1.row_hash = computeAuditRowHash(row1, null);

  const row2: Record<string, any> = {
    id: 'aud-2',
    user: 'lead@cyberorbit.sec',
    action: 'RESPONSE_APPROVED',
    entity: 'act-1',
    old_value: { status: 'PENDING' },
    new_value: { status: 'APPROVED' },
    timestamp: '2026-12-23T00:01:00Z',
    prev_hash: row1.row_hash,
  };
  row2.row_hash = computeAuditRowHash(row2, row1.row_hash);

  const intact = verifyAuditHashChain([row1, row2]);
  assert.equal(intact.intact, true);
  assert.equal(intact.checked, 2);

  // Tamper with row1's action field
  const tamperedRow1 = { ...row1, action: 'LOGIN' };
  const tampered = verifyAuditHashChain([tamperedRow1, row2]);
  assert.equal(tampered.intact, false);
  assert.equal(tampered.broken_id, 'aud-1');

  // Missing row_hash is treated as tampered (never silently skipped)
  const missingHashRow = { ...row1, row_hash: null };
  const missingHash = verifyAuditHashChain([missingHashRow, row2]);
  assert.equal(missingHash.intact, false);
  assert.equal(missingHash.broken_id, 'aud-1');
});

test('4. createAuditPersister serializes concurrent writes per tenant without forking the hash chain', async () => {
  const { createAuditPersister } = await import('../../../server/lib/auditLog');
  const inserted: any[] = [];
  const fakeSupabase: any = {
    from: () => {
      const q: any = {
        select: () => q,
        not: () => q,
        eq: () => q,
        or: () => q,
        order: () => q,
        limit: () => q,
        then: (resolve: any, reject: any) =>
          new Promise((res) =>
            setTimeout(() => res({ data: inserted.length ? [inserted[inserted.length - 1]] : [], error: null }), 5)
          ).then(resolve, reject),
        insert: (rows: any[]) => {
          inserted.push(...rows);
          return Promise.resolve({ error: null });
        },
      };
      return q;
    },
  };
  const persist = createAuditPersister(fakeSupabase, []);
  await Promise.all([
    persist({
      id: 'aud-c1',
      owner_id: 'tenant-1',
      user: 'a@test.sec',
      action: 'LOGIN',
      entity: 'sess-1',
      timestamp: '2026-12-31T00:00:01Z',
    }),
    persist({
      id: 'aud-c2',
      owner_id: 'tenant-1',
      user: 'a@test.sec',
      action: 'RESPONSE_REQUESTED',
      entity: 'act-1',
      timestamp: '2026-12-31T00:00:02Z',
    }),
    persist({
      id: 'aud-c3',
      owner_id: 'tenant-1',
      user: 'a@test.sec',
      action: 'RESPONSE_APPROVED',
      entity: 'act-1',
      timestamp: '2026-12-31T00:00:03Z',
    }),
  ]);
  const res = verifyAuditHashChain(inserted);
  assert.equal(res.intact, true);
  assert.equal(res.checked, 3);
});

test('5. Two team members in the same org resolve org_id before hashing and serialize via DB lock RPC', async () => {
  const { createAuditPersister } = await import('../../../server/lib/auditLog');
  const dbRows: any[] = [];
  const memberships: Record<string, string> = {
    'member-a': 'org-team-1',
    'member-b': 'org-team-1',
  };

  const fakeSupabase: any = {
    from: (table: string) => {
      if (table === 'user_profiles') {
        const q: any = {
          _uid: null as string | null,
          select: () => q,
          or: (expr: string) => {
            const m = expr.match(/id\.eq\.([^,]+)/);
            q._uid = m ? m[1] : null;
            return q;
          },
          limit: () => q,
          maybeSingle: async () => ({
            data: q._uid && memberships[q._uid] ? { org_id: memberships[q._uid] } : null,
            error: null,
          }),
        };
        return q;
      }
      if (table === 'organization_members') {
        const q: any = {
          _uid: null as string | null,
          select: () => q,
          eq: (_col: string, val: string) => {
            q._uid = val;
            return q;
          },
          order: () => q,
          limit: () => q,
          maybeSingle: async () => ({
            data: q._uid && memberships[q._uid] ? { org_id: memberships[q._uid] } : null,
            error: null,
          }),
        };
        return q;
      }
      const q: any = {
        select: () => q,
        not: () => q,
        eq: () => q,
        or: () => q,
        order: () => q,
        limit: () => q,
        insert: async (rows: any[]) => {
          for (const row of rows) {
            const latest = dbRows.length ? dbRows[dbRows.length - 1].row_hash : null;
            if (latest !== row.prev_hash) {
              return {
                error: {
                  code: '23505',
                  message: 'duplicate key value violates unique constraint "idx_audit_logs_chain_link"',
                },
              };
            }
            dbRows.push(row);
          }
          return { error: null };
        },
        then: (resolve: any, reject: any) =>
          Promise.resolve({ data: dbRows.length ? [dbRows[dbRows.length - 1]] : [], error: null }).then(resolve, reject),
      };
      return q;
    },
    rpc: async (fn: string, args: Record<string, any>) => {
      assert.equal(fn, 'append_audit_log_locked');
      // Simulate DB advisory lock check on latest row_hash
      const latest = dbRows.length ? dbRows[dbRows.length - 1].row_hash : null;
      if (latest !== args.p_prev_hash) {
        return { data: { ok: false, expected_prev_hash: latest }, error: null };
      }
      dbRows.push({
        id: args.p_id,
        owner_id: args.p_owner_id,
        org_id: args.p_org_id,
        user: args.p_user,
        action: args.p_action,
        entity: args.p_entity,
        old_value: args.p_old_value,
        new_value: args.p_new_value,
        timestamp: args.p_timestamp,
        prev_hash: args.p_prev_hash,
        row_hash: args.p_row_hash,
      });
      return { data: { ok: true }, error: null };
    },
  };

  // Two separate persister instances (simulating two servers / two team members)
  const persistA = createAuditPersister(fakeSupabase, []);
  const persistB = createAuditPersister(fakeSupabase, []);

  await Promise.all([
    persistA({
      id: 'aud-team-1',
      owner_id: 'member-a',
      user: 'alice@team.sec',
      action: 'LOGIN',
      entity: 'sess-a',
      timestamp: '2026-12-31T01:00:01Z',
    }),
    persistB({
      id: 'aud-team-2',
      owner_id: 'member-b',
      user: 'bob@team.sec',
      action: 'ALERT_ACKNOWLEDGED',
      entity: 'al-1',
      timestamp: '2026-12-31T01:00:02Z',
    }),
    persistA({
      id: 'aud-team-3',
      owner_id: 'member-a',
      user: 'alice@team.sec',
      action: 'RESPONSE_REQUESTED',
      entity: 'act-1',
      timestamp: '2026-12-31T01:00:03Z',
    }),
    persistB({
      id: 'aud-team-4',
      owner_id: 'member-b',
      user: 'bob@team.sec',
      action: 'RESPONSE_APPROVED',
      entity: 'act-1',
      timestamp: '2026-12-31T01:00:04Z',
    }),
  ]);

  assert.equal(dbRows.length, 4);
  for (const r of dbRows) {
    assert.equal(r.org_id, 'org-team-1', 'org_id must be resolved before hashing');
  }
  const verification = verifyAuditHashChain(dbRows);
  assert.equal(verification.intact, true);
  assert.equal(verification.checked, 4);
});
