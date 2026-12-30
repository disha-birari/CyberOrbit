import crypto from 'node:crypto';
import { Router } from 'express';
import type { SupabaseClient } from '@supabase/supabase-js';
import {
  AuthenticatedRequest,
  applyTenantOrOrgFilter,
  requireRole,
  resolveActiveOrgId,
} from '../lib/serverSecurity';
import {
  analyzeIdentityTimeline,
  type IdentityEventInput,
  type IdentityProvider,
} from '../lib/identityInvestigation';

const VALID_PROVIDERS = new Set<IdentityProvider>(['ENTRA_ID', 'OKTA', 'AWS_IAM', 'LOCAL_AUDIT']);

export function createIdentityRouter(options: {
  supabaseServer: SupabaseClient | null;
  requireApiAuth: boolean;
  memoryAuditLogs: any[];
}) {
  const { supabaseServer, requireApiAuth, memoryAuditLogs } = options;
  const router = Router();
  const memoryIdentityEvents: IdentityEventInput[] = [];

  router.post(
    '/identity/events',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth),
    async (req: AuthenticatedRequest, res) => {
      const rawEvents = Array.isArray(req.body?.events) ? req.body.events : [req.body];
      const ownerId = req.actor?.userId ?? null;
      const orgId = supabaseServer && ownerId ? await resolveActiveOrgId(supabaseServer, ownerId) : null;

      const accepted: IdentityEventInput[] = [];
      for (const raw of rawEvents.slice(0, 200)) {
        if (!raw || typeof raw !== 'object' || !raw.principal || !raw.action) continue;
        const provider = VALID_PROVIDERS.has(raw.provider) ? raw.provider : 'ENTRA_ID';
        const ev: IdentityEventInput = {
          id: String(raw.id || crypto.randomUUID()),
          owner_id: ownerId,
          org_id: orgId,
          provider,
          principal: String(raw.principal).trim(),
          action: String(raw.action).trim(),
          outcome: raw.outcome === 'FAILURE' ? 'FAILURE' : 'SUCCESS',
          timestamp: typeof raw.timestamp === 'string' && raw.timestamp ? raw.timestamp : new Date().toISOString(),
          source_ip: raw.source_ip ? String(raw.source_ip).trim() : undefined,
          country: raw.country ? String(raw.country).trim() : undefined,
          city: raw.city ? String(raw.city).trim() : undefined,
          lat: typeof raw.lat === 'number' ? raw.lat : undefined,
          lon: typeof raw.lon === 'number' ? raw.lon : undefined,
          device_id: raw.device_id ? String(raw.device_id).trim() : undefined,
          device_name: raw.device_name ? String(raw.device_name).trim() : undefined,
          device_os: raw.device_os ? String(raw.device_os).trim() : undefined,
          privilege_target: raw.privilege_target ? String(raw.privilege_target).trim() : undefined,
          old_role: raw.old_role ? String(raw.old_role).trim() : undefined,
          new_role: raw.new_role ? String(raw.new_role).trim() : undefined,
          details: raw.details && typeof raw.details === 'object' ? raw.details : undefined,
        };
        accepted.push(ev);
      }

      if (accepted.length === 0) {
        return res.status(400).json({ error: 'At least one identity event with principal and action is required.' });
      }

      memoryIdentityEvents.unshift(...accepted);
      if (memoryIdentityEvents.length > 2000) memoryIdentityEvents.length = 2000;
      return res.json({ ok: true, ingested: accepted.length });
    }
  );

  router.get(
    '/identity/investigate/:principal',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth),
    async (req: AuthenticatedRequest, res) => {
      const principal = decodeURIComponent(String(req.params.principal || '')).trim();
      if (!principal) {
        return res.status(400).json({ error: 'principal is required.' });
      }

      const ownerId = req.actor?.userId ?? null;
      const orgId = supabaseServer && ownerId ? await resolveActiveOrgId(supabaseServer, ownerId) : null;

      const tenantEvents = memoryIdentityEvents.filter((e) => {
        if (!ownerId) return !e.owner_id;
        if (orgId && e.org_id === orgId) return true;
        return e.owner_id === ownerId;
      });

      // Merge matching SOC audit_logs (LOGIN, ROLE_CHANGED, etc.)
      let auditRows: any[] = [];
      if (supabaseServer && ownerId) {
        try {
          const escapedPrincipal = principal.replace(/[\\%_]/g, (ch) => `\\${ch}`);
          let q = supabaseServer
            .from('audit_logs')
            .select('*')
            .ilike('user', escapedPrincipal)
            .order('timestamp', { ascending: true })
            .limit(100);
          q = applyTenantOrOrgFilter(q, ownerId, orgId);
          const { data } = await q;
          if (Array.isArray(data)) auditRows = data;
        } catch {
          // Non-fatal
        }
      } else {
        auditRows = memoryAuditLogs.filter(
          (l) =>
            String(l.user || '').toLowerCase() === principal.toLowerCase() &&
            (!ownerId || l.owner_id === ownerId)
        );
      }

      const convertedAudit: IdentityEventInput[] = auditRows.map((l) => ({
        id: String(l.id || crypto.randomUUID()),
        owner_id: l.owner_id ?? null,
        provider: 'LOCAL_AUDIT',
        principal: String(l.user || principal),
        action: String(l.action || 'AUDIT_EVENT'),
        outcome: 'SUCCESS',
        timestamp: String(l.timestamp || new Date().toISOString()),
        old_role: l.old_value?.role ? String(l.old_value.role) : undefined,
        new_role: l.new_value?.role ? String(l.new_value.role) : undefined,
        privilege_target: l.entity ? String(l.entity) : undefined,
      }));

      const report = analyzeIdentityTimeline(principal, [...tenantEvents, ...convertedAudit]);
      return res.json(report);
    }
  );

  return router;
}
