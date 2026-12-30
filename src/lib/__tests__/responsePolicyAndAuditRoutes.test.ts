import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';

process.env.CYBERORBIT_NO_AUTOSTART = 'true';
process.env.SUPABASE_URL = '';
process.env.SUPABASE_SERVICE_ROLE_KEY = '';
process.env.VITE_SUPABASE_URL = '';
process.env.VITE_SUPABASE_ANON_KEY = '';

test('1. Advisory-only recommendation -> policy decide -> audit hash chain verification end-to-end', async () => {
  const { createApiApp } = await import('../../../server');
  const prevAuth = process.env.REQUIRE_API_AUTH;
  process.env.REQUIRE_API_AUTH = 'false';

  const app = createApiApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Protected asset recommendation is refused by policy (403)
    const protRes = await fetch(`${baseUrl}/api/response-actions/recommend`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action: 'BLOCK_IP',
        target: '127.0.0.1',
        reason: 'Attempted block on loopback',
      }),
    });
    assert.equal(protRes.status, 403);
    const protBody = await protRes.json();
    assert.match(String(protBody.error || ''), /protected|never-block/i);

    // 2. External IP recommendation is advisory-only (status=PENDING, never auto-executed)
    const recRes = await fetch(`${baseUrl}/api/response-actions/recommend`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action: 'BLOCK_IP',
        target: '198.51.100.44',
        reason: 'High-confidence SSH brute force',
      }),
    });
    assert.equal(recRes.status, 200);
    const recBody = await recRes.json();
    assert.equal(recBody.status, 'PENDING');
    assert.equal(recBody.policy_decision?.autonomy, 'approve');
    assert.equal(recBody.policy_decision?.outcome, 'need_approvals');

    // 3. Dry-run preview + live simulated approval of T2 action with explicit TTL
    const dryRes = await fetch(`${baseUrl}/api/response-actions/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action_id: recBody.id,
        decision: 'APPROVED',
        ttl_minutes: 30,
        dry_run: true,
      }),
    });
    assert.equal(dryRes.status, 200);
    const dryBody = await dryRes.json();
    assert.equal(dryBody.dry_run, true);
    assert.match(String(dryBody.command_preview || ''), /198\.51\.100\.44/);

    const decRes = await fetch(`${baseUrl}/api/response-actions/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action_id: recBody.id,
        decision: 'APPROVED',
        ttl_minutes: 30,
        dry_run: false,
      }),
    });
    assert.equal(decRes.status, 200);
    const decBody = await decRes.json();
    assert.equal(decBody.status, 'SIMULATED');

    // 4. T3 disruptive action (ISOLATE_HOST) requires two distinct approvers
    const t3RecRes = await fetch(`${baseUrl}/api/response-actions/recommend`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action: 'ISOLATE_HOST',
        target: 'app-worker-07',
        reason: 'Suspected lateral movement',
      }),
    });
    assert.equal(t3RecRes.status, 200);
    const t3Rec = await t3RecRes.json();
    assert.equal(t3Rec.status, 'PENDING');

    const t3FirstApprove = await fetch(`${baseUrl}/api/response-actions/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action_id: t3Rec.id,
        decision: 'APPROVED',
        ttl_minutes: 60,
        dry_run: false,
      }),
    });
    assert.equal(t3FirstApprove.status, 200);
    const t3FirstBody = await t3FirstApprove.json();
    assert.equal(t3FirstBody.status, 'PENDING_SECOND_APPROVAL');

    // Same approver attempting second approval is rejected with 403
    const t3SameApprover = await fetch(`${baseUrl}/api/response-actions/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action_id: t3Rec.id,
        decision: 'APPROVED',
        ttl_minutes: 60,
        dry_run: false,
      }),
    });
    assert.equal(t3SameApprover.status, 403);

    // 5. Audit hash chain verification passes across all recorded events
    const verifyRes = await fetch(`${baseUrl}/api/audit/verify`);
    assert.equal(verifyRes.status, 200);
    const verifyBody = await verifyRes.json();
    assert.equal(verifyBody.intact, true);
    assert.ok(verifyBody.checked >= 4, `Expected >= 4 chained audit entries, got ${verifyBody.checked}`);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.REQUIRE_API_AUTH;
    else process.env.REQUIRE_API_AUTH = prevAuth;
  }
});

test('2. Two-person approval completes for a second SOC_LEAD in the same org (and blocks self & cross-org)', async () => {
  const express = (await import('express')).default;
  const { createResponseRouter } = await import('../../../server/routes/response');

  const tables: Record<string, any[]> = {
    response_actions: [],
    user_profiles: [
      { id: 'lead-1', user_id: 'lead-1', org_id: 'org-a' },
      { id: 'lead-2', user_id: 'lead-2', org_id: 'org-a' },
      { id: 'outsider', user_id: 'outsider', org_id: 'org-b' },
    ],
    organization_members: [
      { org_id: 'org-a', user_id: 'lead-1' },
      { org_id: 'org-a', user_id: 'lead-2' },
      { org_id: 'org-b', user_id: 'outsider' },
    ],
    ml_drift_snapshots: [],
    audit_logs: [],
  };

  function matchesOrExpr(row: any, expr: string): boolean {
    return expr.split(',').some((clause) => {
      const parts = clause.trim().split('.');
      if (parts.length < 3 || parts[1] !== 'eq') return false;
      return String(row[parts[0]] ?? '') === parts.slice(2).join('.');
    });
  }

  function makeQuery(table: string) {
    const rows = () => (tables[table] ||= []);
    const filters: Array<(r: any) => boolean> = [];
    let pendingInsert: any[] | null = null;
    let pendingUpdate: Record<string, any> | null = null;
    let limitN: number | null = null;
    let single = false;

    const execute = () => {
      let target = rows();
      if (pendingInsert) {
        const inserted = pendingInsert.map((r) => ({ ...r }));
        target.push(...inserted);
        return { data: single ? inserted[0] ?? null : inserted, error: null };
      }
      const matched = target.filter((r) => filters.every((f) => f(r)));
      if (pendingUpdate) {
        const updated = matched.map((r) => Object.assign(r, pendingUpdate));
        return { data: single ? updated[0] ?? null : updated, error: null };
      }
      const sliced = limitN === null ? matched : matched.slice(0, limitN);
      return { data: single ? sliced[0] ?? null : sliced, error: null };
    };

    const q: any = {
      select: () => q,
      insert: (arr: any[]) => {
        pendingInsert = arr;
        return q;
      },
      update: (patch: Record<string, any>) => {
        pendingUpdate = patch;
        return q;
      },
      gte: (col: string, val: any) => {
        filters.push((r) => r[col] >= val);
        return q;
      },
      eq: (col: string, val: any) => {
        filters.push((r) => r[col] === val);
        return q;
      },
      or: (expr: string) => {
        filters.push((r) => matchesOrExpr(r, expr));
        return q;
      },
      order: () => q,
      limit: (n: number) => {
        limitN = n;
        return q;
      },
      maybeSingle: () => {
        single = true;
        return Promise.resolve(execute());
      },
      single: () => {
        single = true;
        return Promise.resolve(execute());
      },
      then: (resolve: any, reject: any) => Promise.resolve(execute()).then(resolve, reject),
    };
    return q;
  }

  const fakeSupabase: any = { from: (table: string) => makeQuery(table) };
  const auditEntries: any[] = [];
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    const actorHeader = String(req.headers['x-test-actor'] || 'lead-1');
    const emailMap: Record<string, string> = {
      'lead-1': 'lead1@example.com',
      'lead-2': 'lead2@example.com',
      outsider: 'outsider@example.com',
    };
    req.actor = { userId: actorHeader, email: emailMap[actorHeader], role: 'SOC_LEAD' };
    next();
  });
  app.use(
    '/api',
    createResponseRouter({
      supabaseServer: fakeSupabase,
      requireApiAuth: false,
      memoryResponseActions: [],
      memoryAuditLogs: [],
      memoryProtectedAssets: [],
      enableActiveContainment: false,
      loadProtectedAssets: async () => [],
      normalizeDbResponseAction: (a) => String(a || 'BLOCK_IP').toUpperCase(),
      dispatchSoarWebhook: async () => false,
      updateIncidentStatusIfPresent: async () => {},
      VALID_AUDIT_ACTIONS: ['RESPONSE_REQUESTED', 'RESPONSE_APPROVED', 'RESPONSE_REJECTED'],
      persistAuditEntry: async (entry) => {
        auditEntries.push(entry);
      },
    })
  );

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. lead-1 creates T3 recommendation (stamped with org-a)
    const recRes = await fetch(`${baseUrl}/api/response-actions/recommend`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-test-actor': 'lead-1' },
      body: JSON.stringify({
        action: 'ISOLATE_HOST',
        target: 'app-worker-09',
        reason: 'Confirmed lateral movement',
      }),
    });
    assert.equal(recRes.status, 200);
    const rec = await recRes.json();
    assert.equal(rec.org_id, 'org-a');
    assert.equal(rec.owner_id, 'lead-1');

    // 2. lead-1 gives first approval -> PENDING_SECOND_APPROVAL
    const firstRes = await fetch(`${baseUrl}/api/response-actions/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-test-actor': 'lead-1' },
      body: JSON.stringify({ action_id: rec.id, decision: 'APPROVED', ttl_minutes: 60 }),
    });
    assert.equal(firstRes.status, 200);
    const firstBody = await firstRes.json();
    assert.equal(firstBody.status, 'PENDING_SECOND_APPROVAL');
    assert.equal(firstBody.awaiting_second_approver, true);

    // 3. Same approver (lead-1) is blocked with 403
    const selfRes = await fetch(`${baseUrl}/api/response-actions/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-test-actor': 'lead-1' },
      body: JSON.stringify({ action_id: rec.id, decision: 'APPROVED', ttl_minutes: 60 }),
    });
    assert.equal(selfRes.status, 403);

    // 4. Cross-org user (outsider in org-b) gets 404
    const crossRes = await fetch(`${baseUrl}/api/response-actions/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-test-actor': 'outsider' },
      body: JSON.stringify({ action_id: rec.id, decision: 'APPROVED', ttl_minutes: 60 }),
    });
    assert.equal(crossRes.status, 404);

    // 5. Second approver in same org (lead-2 in org-a) succeeds!
    const secondRes = await fetch(`${baseUrl}/api/response-actions/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-test-actor': 'lead-2' },
      body: JSON.stringify({ action_id: rec.id, decision: 'APPROVED', ttl_minutes: 60 }),
    });
    assert.equal(secondRes.status, 200);
    const secondBody = await secondRes.json();
    assert.equal(secondBody.status, 'SIMULATED');
    assert.equal(secondBody.first_approved_by, 'lead1@example.com');
    assert.equal(secondBody.second_approved_by, 'lead2@example.com');

    // Audit trail preserves both approvers
    const finalAudit = auditEntries[auditEntries.length - 1];
    assert.equal(finalAudit.action, 'RESPONSE_APPROVED');
    assert.equal(finalAudit.new_value.first_approver, 'lead1@example.com');
    assert.equal(finalAudit.new_value.second_approver, 'lead2@example.com');

    // 6. Finalized (SIMULATED) action cannot be decided again (409)
    const reApproveRes = await fetch(`${baseUrl}/api/response-actions/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-test-actor': 'lead-2' },
      body: JSON.stringify({ action_id: rec.id, decision: 'APPROVED', ttl_minutes: 60 }),
    });
    assert.equal(reApproveRes.status, 409);

    const reRejectAfterApproveRes = await fetch(`${baseUrl}/api/response-actions/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-test-actor': 'lead-1' },
      body: JSON.stringify({ action_id: rec.id, decision: 'REJECTED' }),
    });
    assert.equal(reRejectAfterApproveRes.status, 409);

    // 7. Rejected action cannot be approved or rejected again (409)
    const rejRecRes = await fetch(`${baseUrl}/api/response-actions/recommend`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-test-actor': 'lead-1' },
      body: JSON.stringify({
        action: 'BLOCK_IP',
        target: '198.51.100.55',
        reason: 'False alarm test',
      }),
    });
    assert.equal(rejRecRes.status, 200);
    const rejRec = await rejRecRes.json();

    const firstReject = await fetch(`${baseUrl}/api/response-actions/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-test-actor': 'lead-1' },
      body: JSON.stringify({ action_id: rejRec.id, decision: 'REJECTED' }),
    });
    assert.equal(firstReject.status, 200);
    assert.equal((await firstReject.json()).status, 'REJECTED');

    const approveAfterReject = await fetch(`${baseUrl}/api/response-actions/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-test-actor': 'lead-2' },
      body: JSON.stringify({ action_id: rejRec.id, decision: 'APPROVED', ttl_minutes: 30 }),
    });
    assert.equal(approveAfterReject.status, 409);

    const rejectAfterReject = await fetch(`${baseUrl}/api/response-actions/decide`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-test-actor': 'lead-1' },
      body: JSON.stringify({ action_id: rejRec.id, decision: 'REJECTED' }),
    });
    assert.equal(rejectAfterReject.status, 409);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
