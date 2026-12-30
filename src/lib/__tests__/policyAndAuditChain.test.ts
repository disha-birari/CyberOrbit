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
