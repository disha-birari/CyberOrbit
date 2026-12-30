import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AuthenticatedRequest,
  createRateLimiter,
  createSupabaseAuthMiddleware,
  embedResolvedIncident,
  hashCollectorToken,
  requireRole,
  resolveIngestOwnerId,
  retrieveSimilarSecurityCases,
  stampTenantOwner,
} from '../../../server/lib/serverSecurity';

function createMockRes() {
  const headers: Record<string, string> = {};
  const res: any = {
    statusCode: 200,
    body: null as any,
    setHeader(k: string, v: string) {
      headers[k] = v;
    },
    status(code: number) {
      res.statusCode = code;
      return res;
    },
    json(payload: any) {
      res.body = payload;
      return res;
    },
  };
  return { res, headers };
}

test('1. Rate limiter allows requests within threshold and returns 429 with Retry-After when exceeded', () => {
  let now = 1_000_000;
  const limiter = createRateLimiter({
    windowMs: 10_000,
    maxRequests: 2,
    nowFn: () => now,
  });

  const req: any = { ip: '10.0.0.1' };
  let nextCount = 0;

  limiter(req, createMockRes().res, () => {
    nextCount += 1;
  });
  limiter(req, createMockRes().res, () => {
    nextCount += 1;
  });
  assert.equal(nextCount, 2);

  const blocked = createMockRes();
  limiter(req, blocked.res, () => {
    nextCount += 1;
  });
  assert.equal(nextCount, 2);
  assert.equal(blocked.res.statusCode, 429);
  assert.equal(blocked.headers['Retry-After'], '10');

  // Window resets after 10s
  now += 10_001;
  limiter(req, createMockRes().res, () => {
    nextCount += 1;
  });
  assert.equal(nextCount, 3);
});

test('2. JWT middleware rejects missing/invalid tokens when requireAuth=true and resolves RBAC role', async () => {
  const mockSupabase = {
    auth: {
      async getUser(jwt: string) {
        if (jwt === 'valid-viewer-jwt') {
          return { data: { user: { id: 'u-viewer', email: 'viewer@sec.local' } }, error: null };
        }
        if (jwt === 'valid-lead-jwt') {
          return { data: { user: { id: 'u-lead', email: 'lead@sec.local' } }, error: null };
        }
        return { data: { user: null }, error: { message: 'Invalid token' } };
      },
    },
    from() {
      let targetUserId = '';
      const b: any = {
        select: () => b,
        eq: (_col: string, val: string) => {
          targetUserId = val;
          return b;
        },
        limit: () =>
          Promise.resolve({
            data: [{ role: targetUserId === 'u-lead' ? 'SOC_LEAD' : 'VIEWER' }],
            error: null,
          }),
      };
      return b;
    },
  };

  const authMiddleware = createSupabaseAuthMiddleware({
    supabaseClient: mockSupabase,
    requireAuth: true,
  });

  // Missing token -> 401
  const missingRes = createMockRes();
  await authMiddleware({ headers: {} } as AuthenticatedRequest, missingRes.res, () => {});
  assert.equal(missingRes.res.statusCode, 401);

  // Valid VIEWER JWT passes auth, but fails requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST']) with 403
  const viewerReq = { headers: { authorization: 'Bearer valid-viewer-jwt' } } as AuthenticatedRequest;
  let passedAuth = false;
  await authMiddleware(viewerReq, createMockRes().res, () => {
    passedAuth = true;
  });
  assert.equal(passedAuth, true);
  assert.equal(viewerReq.actor?.role, 'VIEWER');

  const roleGuard = requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], true);
  const forbiddenRes = createMockRes();
  let passedRole = false;
  roleGuard(viewerReq, forbiddenRes.res, () => {
    passedRole = true;
  });
  assert.equal(passedRole, false);
  assert.equal(forbiddenRes.res.statusCode, 403);

  // Valid SOC_LEAD JWT passes both auth and role guard
  const leadReq = { headers: { authorization: 'Bearer valid-lead-jwt' } } as AuthenticatedRequest;
  await authMiddleware(leadReq, createMockRes().res, () => {});
  roleGuard(leadReq, createMockRes().res, () => {
    passedRole = true;
  });
  assert.equal(passedRole, true);
});

test('3. pgvector RAG helper embeds alert context and queries match_security_knowledge safely', async () => {
  const mockAi = {
    models: {
      async embedContent() {
        return { embeddings: [{ values: [0.1, 0.2, 0.3] }] };
      },
    },
  };
  const mockSupabase = {
    async rpc(fn: string, args: Record<string, any>) {
      assert.equal(fn, 'match_security_knowledge');
      assert.equal(args.match_count, 3);
      return {
        data: [
          {
            id: 'rag-1',
            source_type: 'incident',
            source_id: 'inc-99',
            title: 'Past SQLi Attempt on Login',
            content: 'Blocked via WAF RL-1001',
            similarity: 0.91234,
          },
        ],
        error: null,
      };
    },
  };

  const cases = await retrieveSimilarSecurityCases({
    ai: mockAi,
    supabaseClient: mockSupabase,
    alert: {
      event: 'SQL Injection',
      attackVector: 'WAF',
      payloadSnippet: "' OR 1=1",
      asset: 'auth-gateway-01',
    },
  });

  assert.equal(cases.length, 1);
  assert.equal(cases[0].source_id, 'inc-99');
  assert.equal(cases[0].similarity, 0.9123);

  // Returns [] safely when AI or DB is unconfigured
  const empty = await retrieveSimilarSecurityCases({
    ai: null,
    supabaseClient: null,
    alert: { event: 'Test' },
  });
  assert.deepEqual(empty, []);
});

test('4. Per-user telemetry ingestion resolves collector token hash and enforces tenant owner_id', async () => {
  const rawToken = 'cyb_user_a_secret_token';
  const expectedHash = hashCollectorToken(rawToken);

  let ownerRole = 'ANALYST';
  // Serves both the role lookup (awaited) and the active-team lookup (ends in maybeSingle)
  const profileResult = (b: any) => Object.assign(Promise.resolve({ data: [{ role: ownerRole }], error: null }), b);
  const mockSupabase = {
    from(table: string) {
      let queriedHash = '';
      const b: any = {
        select: () => b,
        update: () => b,
        or: () => b,
        order: () => b,
        eq: (col: string, val: any) => {
          if (col === 'token_hash') queriedHash = val;
          return b;
        },
        maybeSingle: () => Promise.resolve({ data: null, error: null }),
        limit: () =>
          table === 'user_profiles' ? profileResult(b) : table !== 'collector_tokens' ? b : Promise.resolve({
            data:
              queriedHash === expectedHash
                ? [{ id: 'tok-1', owner_id: 'user-a-uuid', is_active: true }]
                : [],
            error: null,
          }),
      };
      return b;
    },
  };

  // Missing token and actor -> 401
  const missing = await resolveIngestOwnerId({ supabaseClient: mockSupabase });
  assert.equal(missing.ok, false);
  if (!missing.ok) assert.equal(missing.status, 401);

  // Invalid token -> 401
  const bad = await resolveIngestOwnerId({
    supabaseClient: mockSupabase,
    collectorToken: 'cyb_wrong_token',
  });
  assert.equal(bad.ok, false);

  // A VIEWER's token cannot ingest
  ownerRole = 'VIEWER';
  const viewer = await resolveIngestOwnerId({ supabaseClient: mockSupabase, collectorToken: rawToken });
  assert.equal(viewer.ok, false);
  if (!viewer.ok) assert.equal(viewer.status, 403);
  ownerRole = 'ANALYST';

  // Valid token -> resolves user-a-uuid
  const good = await resolveIngestOwnerId({
    supabaseClient: mockSupabase,
    collectorToken: rawToken,
  });
  assert.equal(good.ok, true);
  if (good.ok) {
    assert.equal(good.ownerId, 'user-a-uuid');
    // Spoofed owner_id in payload is overwritten with authenticated tenant owner_id
    const stamped = stampTenantOwner(
      [{ id: 'ev-1', owner_id: 'attacker-uuid', protocol: 'TCP' }],
      good.ownerId
    );
    assert.equal(stamped[0].owner_id, 'user-a-uuid');
  }
});

test('5. embedResolvedIncident embeds RESOLVED incidents into security_knowledge_embeddings', async () => {
  let upsertedRows: any[] = [];
  const mockAi = {
    models: {
      embedContent: async () => ({ embedding: { values: [0.25, 0.5, 0.75] } }),
    },
  };
  const mockSupabase = {
    from(table: string) {
      assert.equal(table, 'security_knowledge_embeddings');
      return {
        upsert: async (rows: any[]) => {
          upsertedRows = rows;
          return { error: null };
        },
      };
    },
  };

  // Non-resolved incident is skipped cleanly
  const openRes = await embedResolvedIncident({
    ai: mockAi,
    supabaseClient: mockSupabase,
    incident: { id: 'inc-1', status: 'OPEN', title: 'Open Incident' },
    ownerId: 'user-a-uuid',
  });
  assert.equal(openRes.ok, true);
  assert.equal(openRes.embedded, false);

  // Resolved incident embeds into pgvector table with owner_id
  const resolvedRes = await embedResolvedIncident({
    ai: mockAi,
    supabaseClient: mockSupabase,
    incident: {
      id: 'inc-2',
      status: 'RESOLVED',
      title: 'C2 Beacon Contained',
      severity: 'CRITICAL',
      source_ip: '198.51.100.99',
      target_asset: 'app-node-01',
      rule_ids: ['RL-TI-4000'],
    },
    ownerId: 'user-a-uuid',
  });
  assert.equal(resolvedRes.ok, true);
  assert.equal(resolvedRes.embedded, true);
  assert.equal(upsertedRows.length, 1);
  assert.equal(upsertedRows[0].source_type, 'incident');
  assert.equal(upsertedRows[0].source_id, 'inc-2');
  assert.equal(upsertedRows[0].owner_id, 'user-a-uuid');
  assert.deepEqual(upsertedRows[0].embedding, [0.25, 0.5, 0.75]);
});
