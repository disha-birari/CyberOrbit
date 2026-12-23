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
