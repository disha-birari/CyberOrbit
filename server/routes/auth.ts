import express from 'express';
import {
  requireRole,
  resolveActiveOrgId,
  type AuthenticatedRequest,
} from '../../src/lib/serverSecurity';

export function createAuthRouter({ supabaseServer, requireApiAuth }: { supabaseServer: any; requireApiAuth: boolean }) {
  const router = express.Router();

  // Authenticated Role & Tenant Scope Introspection
  router.get('/auth/me', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const userId = req.actor?.userId ?? null;
    const orgId = supabaseServer && userId ? await resolveActiveOrgId(supabaseServer, userId) : null;
    return res.json({
      authenticated: Boolean(req.actor),
      user_id: userId,
      email: req.actor?.email ?? null,
      role: req.actor?.role ?? 'ANALYST',
      org_id: orgId,
      tenant_scoped: Boolean(userId),
    });
  });

  return router;
}
