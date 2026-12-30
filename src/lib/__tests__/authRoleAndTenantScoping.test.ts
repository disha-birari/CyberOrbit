import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import express from 'express';
import { DEMO_PROFILES, ROLE_PERMISSIONS } from '../../context/AuthContext';
import { createSupabaseAuthMiddleware, requireRole, type AuthenticatedRequest } from '../../../server/lib/serverSecurity';

process.env.CYBERORBIT_NO_AUTOSTART = 'true';
process.env.SUPABASE_URL = '';
process.env.SUPABASE_SERVICE_ROLE_KEY = '';
process.env.VITE_SUPABASE_URL = '';
process.env.VITE_SUPABASE_ANON_KEY = '';

test('1. DEMO_PROFILES and ROLE_PERMISSIONS enforce distinct tenant IDs and least-privilege boundaries', () => {
  const ids = new Set(Object.values(DEMO_PROFILES).map((p) => p.id));
  assert.equal(ids.size, 4, 'Each role profile must have its own tenant/user ID');

  assert.equal(ROLE_PERMISSIONS.VIEWER.isReadOnly, true);
  assert.equal(ROLE_PERMISSIONS.VIEWER.canTriageAlerts, false);
  assert.equal(ROLE_PERMISSIONS.ANALYST.canTriageAlerts, true);
  assert.equal(ROLE_PERMISSIONS.ANALYST.canApproveResponseActions, false);
  assert.equal(ROLE_PERMISSIONS.SOC_LEAD.canApproveResponseActions, true);
  assert.equal(ROLE_PERMISSIONS.SOC_LEAD.canManageUserRoles, false);
  assert.equal(ROLE_PERMISSIONS.ADMIN.canManageUserRoles, true);
});

test('2. /api/auth/me enforces 401 when REQUIRE_API_AUTH=true and unauthenticated', async () => {
  const { createApiApp } = await import('../../../server');
  const prevAuth = process.env.REQUIRE_API_AUTH;
  process.env.REQUIRE_API_AUTH = 'true';

  const app = createApiApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const unauth = await fetch(`${baseUrl}/api/auth/me`);
    assert.equal(unauth.status, 401);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.REQUIRE_API_AUTH;
    else process.env.REQUIRE_API_AUTH = prevAuth;
  }
});

test('3. JWT auth middleware resolves real roles and tenant scopes and blocks privilege escalation', async () => {
  const tokenMap: Record<string, { id: string; email: string; role: string }> = {
    'jwt-viewer-a': { id: 'usr-viewer-a', email: 'viewer@tenant-a.sec', role: 'VIEWER' },
    'jwt-analyst-a': { id: 'usr-analyst-a', email: 'analyst@tenant-a.sec', role: 'ANALYST' },
    'jwt-lead-b': { id: 'usr-lead-b', email: 'lead@tenant-b.sec', role: 'SOC_LEAD' },
  };

  const mockSupabase: any = {
    auth: {
      async getUser(token: string) {
        const u = tokenMap[token];
        if (!u) return { data: { user: null }, error: new Error('Invalid JWT') };
        return { data: { user: { id: u.id, email: u.email } }, error: null };
      },
    },
    from() {
      let targetUserId = '';
      const q: any = {
        select: () => q,
        eq: (_col: string, val: string) => {
          targetUserId = val;
          return q;
        },
        limit: async () => {
          const match = Object.values(tokenMap).find((u) => u.id === targetUserId);
          return { data: match ? [{ role: match.role }] : [], error: null };
        },
      };
      return q;
    },
  };

  const app = express();
  app.use(express.json());
  app.use(createSupabaseAuthMiddleware({ supabaseClient: mockSupabase, requireAuth: true }));

  app.get('/api/auth/me', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], true), (req: AuthenticatedRequest, res) => {
    return res.json({
      authenticated: Boolean(req.actor),
      user_id: req.actor?.userId,
      email: req.actor?.email,
      role: req.actor?.role,
      tenant_scoped: Boolean(req.actor?.userId),
    });
  });

  app.post('/api/analyst-only', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], true), (_req, res) => {
    res.json({ ok: true });
  });

  app.post('/api/lead-only', requireRole(['ADMIN', 'SOC_LEAD'], true), (_req, res) => {
    res.json({ ok: true });
  });

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // VIEWER resolves tenant-a and VIEWER role, blocked from analyst-only
    const viewerMe = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { Authorization: 'Bearer jwt-viewer-a' },
    });
    assert.equal(viewerMe.status, 200);
    const vBody = await viewerMe.json();
    assert.equal(vBody.user_id, 'usr-viewer-a');
    assert.equal(vBody.role, 'VIEWER');
    assert.equal(vBody.tenant_scoped, true);

    const viewerWrite = await fetch(`${baseUrl}/api/analyst-only`, {
      method: 'POST',
      headers: { Authorization: 'Bearer jwt-viewer-a' },
    });
    assert.equal(viewerWrite.status, 403);

    // ANALYST allowed on analyst-only, blocked from lead-only
    const analystOk = await fetch(`${baseUrl}/api/analyst-only`, {
      method: 'POST',
      headers: { Authorization: 'Bearer jwt-analyst-a' },
    });
    assert.equal(analystOk.status, 200);

    const analystEsc = await fetch(`${baseUrl}/api/lead-only`, {
      method: 'POST',
      headers: { Authorization: 'Bearer jwt-analyst-a' },
    });
    assert.equal(analystEsc.status, 403);

    // SOC_LEAD on tenant-b resolves usr-lead-b and is allowed on lead-only
    const leadMe = await fetch(`${baseUrl}/api/auth/me`, {
      headers: { Authorization: 'Bearer jwt-lead-b' },
    });
    const lBody = await leadMe.json();
    assert.equal(lBody.user_id, 'usr-lead-b');
    assert.equal(lBody.role, 'SOC_LEAD');

    const leadOk = await fetch(`${baseUrl}/api/lead-only`, {
      method: 'POST',
      headers: { Authorization: 'Bearer jwt-lead-b' },
    });
    assert.equal(leadOk.status, 200);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
