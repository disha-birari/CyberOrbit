import crypto from 'node:crypto';
import { Router } from 'express';
import type { SupabaseClient } from '@supabase/supabase-js';
import { AuthenticatedRequest, requireRole } from '../lib/serverSecurity';
import { safeErrorResponse } from '../lib/errors';

export function createOrgsRouter(options: {
  supabaseServer: SupabaseClient | null;
  requireApiAuth: boolean;
  persistAuditEntry?: (entry: Record<string, any>) => Promise<void>;
}) {
  const { supabaseServer, requireApiAuth, persistAuditEntry } = options;
  const router = Router();
  const writeAudit = async (entry: Record<string, any>) => {
    if (persistAuditEntry) {
      await persistAuditEntry(entry);
    } else {
      const { createAuditPersister } = await import('../lib/auditLog');
      await createAuditPersister(supabaseServer, [])(entry);
    }
  };

  router.get('/orgs', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.json({ organizations: [], active_org_id: null });
    }
    const [{ data: memberships }, { data: profileRow }] = await Promise.all([
      supabaseServer
        .from('organization_members')
        .select('org_id, role, organizations(id, name, slug, created_at)')
        .eq('user_id', req.actor.userId),
      supabaseServer
        .from('user_profiles')
        .select('org_id')
        .or(`id.eq.${req.actor.userId},user_id.eq.${req.actor.userId}`)
        .limit(1)
        .maybeSingle(),
    ]);
    return res.json({
      organizations: Array.isArray(memberships) ? memberships : [],
      active_org_id: profileRow?.org_id ?? null,
    });
  });

  router.post('/orgs', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.status(503).json({ error: 'Authenticated Supabase session required.' });
    }
    const name = String(req.body?.name || '').trim();
    if (!name) return res.status(400).json({ error: 'Organization name is required.' });
    const slug = `${name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')}-${crypto.randomBytes(2).toString('hex')}`;
    const { data: org, error: orgErr } = await supabaseServer
      .from('organizations')
      .insert([{ name, slug, created_by: req.actor.userId }])
      .select()
      .single();
    if (orgErr || !org) {
      return safeErrorResponse(res, 500, 'Failed to create organization.', orgErr);
    }
    await supabaseServer.from('organization_members').insert([
      { org_id: org.id, user_id: req.actor.userId, role: 'ADMIN' },
    ]);
    await supabaseServer
      .from('user_profiles')
      .update({ org_id: org.id })
      .or(`id.eq.${req.actor.userId},user_id.eq.${req.actor.userId}`);
    return res.json({ ok: true, organization: org });
  });

  router.post('/orgs/switch', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.status(503).json({ error: 'Authenticated Supabase session required.' });
    }
    const orgId = req.body?.org_id ? String(req.body.org_id).trim() : null;
    if (orgId) {
      const { data: member } = await supabaseServer
        .from('organization_members')
        .select('org_id')
        .eq('org_id', orgId)
        .eq('user_id', req.actor.userId)
        .maybeSingle();
      if (!member) {
        return res.status(403).json({ error: 'You are not a member of that organization.' });
      }
    }
    const { error } = await supabaseServer
      .from('user_profiles')
      .update({ org_id: orgId })
      .or(`id.eq.${req.actor.userId},user_id.eq.${req.actor.userId}`);
    if (error) {
      return safeErrorResponse(res, 500, 'Organization database operation failed.', error);
    }
    return res.json({ ok: true, active_org_id: orgId });
  });

  router.get('/orgs/:orgId/members', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.json({ members: [] });
    }
    const { orgId } = req.params;
    const { data: myMembership } = await supabaseServer
      .from('organization_members')
      .select('role')
      .eq('org_id', orgId)
      .eq('user_id', req.actor.userId)
      .maybeSingle();
    if (!myMembership) {
      return res.status(403).json({ error: 'Access denied to this organization.' });
    }
    const { data: rows, error } = await supabaseServer
      .from('organization_members')
      .select('org_id, user_id, role, created_at')
      .eq('org_id', orgId);
    if (error) {
      return safeErrorResponse(res, 500, 'Organization database operation failed.', error);
    }
    const userIds = (rows || []).map((r: any) => r.user_id).filter(Boolean);
    const profilesById: Record<string, { email?: string; name?: string }> = {};
    if (userIds.length > 0) {
      const { data: profs } = await supabaseServer
        .from('user_profiles')
        .select('id, user_id, email, name')
        .or(`id.in.(${userIds.join(',')}),user_id.in.(${userIds.join(',')})`);
      for (const p of profs || []) {
        if (p.id) profilesById[p.id] = { email: p.email, name: p.name };
        if (p.user_id) profilesById[p.user_id] = { email: p.email, name: p.name };
      }
    }
    const members = (rows || []).map((r: any) => ({
      ...r,
      email: profilesById[r.user_id]?.email || r.user_id,
      name: profilesById[r.user_id]?.name || 'SOC Member',
    }));
    return res.json({ members, requester_role: myMembership.role });
  });

  router.post('/orgs/:orgId/invite', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.status(503).json({ error: 'Authenticated Supabase session required.' });
    }
    const { orgId } = req.params;
    const email = String(req.body?.email || '').trim().toLowerCase();
    const invitedRole = String(req.body?.role || 'ANALYST').toUpperCase();
    const allowedRoles = ['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'];
    if (!email || !allowedRoles.includes(invitedRole)) {
      return res.status(400).json({ error: 'Valid email and role (ADMIN, SOC_LEAD, ANALYST, VIEWER) are required.' });
    }
    const { data: requester } = await supabaseServer
      .from('organization_members')
      .select('role')
      .eq('org_id', orgId)
      .eq('user_id', req.actor.userId)
      .maybeSingle();
    if (!requester || !['ADMIN', 'SOC_LEAD'].includes(requester.role)) {
      return res.status(403).json({ error: 'Only organization ADMIN or SOC_LEAD can invite members.' });
    }
    const { data: targetProfile } = await supabaseServer
      .from('user_profiles')
      .select('id, user_id, email, name, org_id')
      .ilike('email', email.replace(/[\\%_]/g, '\\$&'))
      .limit(1)
      .maybeSingle();
    const targetUserId = targetProfile?.user_id || targetProfile?.id;
    if (!targetUserId) {
      return res.status(404).json({ error: `No registered CyberOrbit user found with email ${email}. Ask them to sign up first.` });
    }
    const { data: existing } = await supabaseServer
      .from('organization_members')
      .select('role')
      .eq('org_id', orgId)
      .eq('user_id', targetUserId)
      .maybeSingle();
    if (requester.role !== 'ADMIN' && (invitedRole === 'ADMIN' || existing?.role === 'ADMIN')) {
      return res.status(403).json({ error: 'Only an ADMIN can grant or change the ADMIN role.' });
    }
    // Existing members get the new role now; everyone else has to accept first.
    const { error: upsertErr } = await supabaseServer
      .from(existing ? 'organization_members' : 'organization_invites')
      .upsert([{ org_id: orgId, user_id: targetUserId, role: invitedRole }], { onConflict: 'org_id,user_id' });
    if (upsertErr) {
      return safeErrorResponse(res, 500, 'Failed to add organization member.', upsertErr);
    }
    await writeAudit({
      id: crypto.randomUUID(),
      user: req.actor.email || 'admin',
      action: 'USER_ROLE_CHANGED',
      entity: `${orgId}:${email}`,
      new_value: { org_id: orgId, role: invitedRole, invited_email: email },
      owner_id: req.actor.userId,
      org_id: orgId,
      timestamp: new Date().toISOString(),
    });
    return res.json({
      ok: true,
      pending: !existing,
      member: { org_id: orgId, user_id: targetUserId, email: targetProfile.email, name: targetProfile.name, role: invitedRole },
    });
  });

  router.get('/orgs/invites', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) return res.json({ invites: [] });
    const { data, error } = await supabaseServer
      .from('organization_invites')
      .select('org_id, role, organizations(name)')
      .eq('user_id', req.actor.userId);
    if (error) return safeErrorResponse(res, 500, 'Organization database operation failed.', error);
    return res.json({ invites: data || [] });
  });

  router.post('/orgs/invites/:orgId/accept', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.status(503).json({ error: 'Authenticated Supabase session required.' });
    }
    const { orgId } = req.params;
    const userId = req.actor.userId;
    const { data: invite } = await supabaseServer
      .from('organization_invites')
      .select('role')
      .eq('org_id', orgId)
      .eq('user_id', userId)
      .maybeSingle();
    if (!invite) return res.status(404).json({ error: 'Invite not found.' });
    const { error } = await supabaseServer
      .from('organization_members')
      .upsert([{ org_id: orgId, user_id: userId, role: invite.role }], { onConflict: 'org_id,user_id' });
    if (error) return safeErrorResponse(res, 500, 'Failed to join organization.', error);
    await supabaseServer.from('organization_invites').delete().eq('org_id', orgId).eq('user_id', userId);
    await supabaseServer
      .from('user_profiles')
      .update({ org_id: orgId })
      .or(`id.eq.${userId},user_id.eq.${userId}`);
    return res.json({ ok: true, active_org_id: orgId });
  });

  router.patch('/orgs/:orgId/members/:userId', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.status(503).json({ error: 'Authenticated Supabase session required.' });
    }
    const { orgId, userId } = req.params;
    const nextRole = String(req.body?.role || '').toUpperCase();
    if (!['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'].includes(nextRole)) {
      return res.status(400).json({ error: 'Invalid role.' });
    }
    const { data: requester } = await supabaseServer
      .from('organization_members')
      .select('role')
      .eq('org_id', orgId)
      .eq('user_id', req.actor.userId)
      .maybeSingle();
    if (!requester || requester.role !== 'ADMIN') {
      return res.status(403).json({ error: 'Only organization ADMINs can change member roles.' });
    }
    const { error } = await supabaseServer
      .from('organization_members')
      .update({ role: nextRole })
      .eq('org_id', orgId)
      .eq('user_id', userId);
    if (error) {
      return safeErrorResponse(res, 500, 'Organization database operation failed.', error);
    }
    await writeAudit({
      id: crypto.randomUUID(),
      user: req.actor.email || 'admin',
      action: 'USER_ROLE_CHANGED',
      entity: `${orgId}:${userId}`,
      new_value: { org_id: orgId, user_id: userId, role: nextRole },
      owner_id: req.actor.userId,
      org_id: orgId,
      timestamp: new Date().toISOString(),
    });
    return res.json({ ok: true, user_id: userId, role: nextRole });
  });

  return router;
}
