import crypto from 'node:crypto';
import { Router } from 'express';
import type { SupabaseClient } from '@supabase/supabase-js';
import {
  AuthenticatedRequest,
  requireRole,
  resolveActiveOrgId,
} from '../lib/serverSecurity';

/** Treats %, _ and \ literally in ILIKE filters. */
const escapeLike = (value: string) => value.replace(/[\\%_]/g, '\\$&');

export interface SavedHuntQuery {
  id: string;
  owner_id: string | null;
  org_id: string | null;
  name: string;
  query: string;
  severity: string;
  category: string;
  description: string;
  created_by: string;
  created_at: string;
}

export interface InvestigationTemplate {
  id: string;
  owner_id: string | null;
  org_id: string | null;
  name: string;
  tactic: string;
  query: string;
  severity: string;
  checklist: string[];
  builtin: boolean;
}

export interface PinnedEntityTimeline {
  id: string;
  owner_id: string | null;
  org_id: string | null;
  entity: string;
  label: string;
  notes: string;
  pinned_by: string;
  pinned_at: string;
}

const BUILTIN_TEMPLATES: InvestigationTemplate[] = [
  {
    id: 'tpl-lateral-cred',
    owner_id: null,
    org_id: null,
    name: 'Credential Access & Brute Force Hunt',
    tactic: 'Credential Access (T1110)',
    query: 'T1110',
    severity: 'HIGH',
    checklist: [
      'Check failed authentication bursts by source IP',
      'Verify if any subsequent login succeeded (T1110.001)',
      'Inspect targeted service accounts and enforce MFA',
    ],
    builtin: true,
  },
  {
    id: 'tpl-dns-c2',
    owner_id: null,
    org_id: null,
    name: 'DNS Tunnelling & C2 Hunt',
    tactic: 'Command and Control (T1071.004)',
    query: 'T1071.004',
    severity: 'HIGH',
    checklist: [
      'Inspect high-entropy subdomains and TXT record sizes',
      'Review unique subdomain count per base domain',
      'Check outbound connections from affected host',
    ],
    builtin: true,
  },
  {
    id: 'tpl-exfil',
    owner_id: null,
    org_id: null,
    name: 'Data Exfiltration & Off-Hours Transfer Hunt',
    tactic: 'Exfiltration (T1041 / T1048)',
    query: 'Exfiltration',
    severity: 'CRITICAL',
    checklist: [
      'Verify destination IP reputation and ASN',
      'Compare upload-to-download byte ratio against host baseline',
      'Confirm whether transfer occurred outside normal active hours',
    ],
    builtin: true,
  },
];

export function createInvestigationsRouter(options: {
  supabaseServer: SupabaseClient | null;
  requireApiAuth: boolean;
}) {
  const { supabaseServer, requireApiAuth } = options;
  const router = Router();

  const savedQueries: SavedHuntQuery[] = [];
  const customTemplates: InvestigationTemplate[] = [];
  const pinnedEntities: PinnedEntityTimeline[] = [];

  const scopeFilter = <T extends { owner_id: string | null; org_id: string | null }>(
    items: T[],
    ownerId: string | null,
    orgId: string | null
  ) =>
    items.filter((item) => {
      if (!ownerId) return !item.owner_id;
      if (orgId && item.org_id === orgId) return true;
      return item.owner_id === ownerId;
    });

  const applyTenantScope = (q: any, ownerId: string | null, orgId: string | null) => {
    if (orgId && ownerId) return q.or(`org_id.eq.${orgId},owner_id.eq.${ownerId}`);
    if (ownerId) return q.eq('owner_id', ownerId);
    return q.is('owner_id', null);
  };

  router.get(
    '/investigations/queries',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth),
    async (req: AuthenticatedRequest, res) => {
      const ownerId = req.actor?.userId ?? null;
      const orgId = supabaseServer && ownerId ? await resolveActiveOrgId(supabaseServer, ownerId) : null;
      if (supabaseServer) {
        try {
          let q = supabaseServer.from('saved_hunt_queries').select('*').order('created_at', { ascending: false }).limit(200);
          q = applyTenantScope(q, ownerId, orgId);
          const { data, error } = await q;
          if (!error && Array.isArray(data)) return res.json({ queries: data });
        } catch {
          // Fallback to memory below
        }
      }
      return res.json({ queries: scopeFilter(savedQueries, ownerId, orgId) });
    }
  );

  router.post(
    '/investigations/queries',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth),
    async (req: AuthenticatedRequest, res) => {
      const name = String(req.body?.name || '').trim();
      const query = String(req.body?.query || '').trim();
      if (!name || !query) {
        return res.status(400).json({ error: 'name and query are required.' });
      }
      const ownerId = req.actor?.userId ?? null;
      const orgId = supabaseServer && ownerId ? await resolveActiveOrgId(supabaseServer, ownerId) : null;
      const record: SavedHuntQuery = {
        id: crypto.randomUUID(),
        owner_id: ownerId,
        org_id: orgId,
        name: name.slice(0, 120),
        query: query.slice(0, 300),
        severity: String(req.body?.severity || 'ALL').toUpperCase(),
        category: String(req.body?.category || 'ALL'),
        description: String(req.body?.description || '').slice(0, 300),
        created_by: req.actor?.email || 'analyst',
        created_at: new Date().toISOString(),
      };
      if (supabaseServer) {
        const { data, error } = await supabaseServer.from('saved_hunt_queries').insert([record]).select().single();
        if (!error && data) return res.status(201).json({ ok: true, query: data });
      }
      savedQueries.unshift(record);
      if (savedQueries.length > 500) savedQueries.length = 500;
      return res.status(201).json({ ok: true, query: record });
    }
  );

  router.delete(
    '/investigations/queries/:id',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth),
    async (req: AuthenticatedRequest, res) => {
      const id = String(req.params.id || '').trim();
      const ownerId = req.actor?.userId ?? null;
      const orgId = supabaseServer && ownerId ? await resolveActiveOrgId(supabaseServer, ownerId) : null;
      if (supabaseServer) {
        let q = supabaseServer.from('saved_hunt_queries').delete().eq('id', id);
        q = applyTenantScope(q, ownerId, orgId);
        const { data, error } = await q.select('id');
        if (!error && Array.isArray(data) && data.length > 0) return res.json({ ok: true });
        if (!error && Array.isArray(data) && data.length === 0) {
          return res.status(404).json({ error: 'Saved query not found.' });
        }
      }
      const idx = savedQueries.findIndex(
        (q) => q.id === id && (!ownerId ? !q.owner_id : q.owner_id === ownerId || (orgId && q.org_id === orgId))
      );
      if (idx === -1) return res.status(404).json({ error: 'Saved query not found.' });
      savedQueries.splice(idx, 1);
      return res.json({ ok: true });
    }
  );

  router.get(
    '/investigations/templates',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth),
    async (req: AuthenticatedRequest, res) => {
      const ownerId = req.actor?.userId ?? null;
      const orgId = supabaseServer && ownerId ? await resolveActiveOrgId(supabaseServer, ownerId) : null;
      if (supabaseServer) {
        try {
          let q = supabaseServer.from('investigation_templates').select('*').order('created_at', { ascending: false }).limit(100);
          q = applyTenantScope(q, ownerId, orgId);
          const { data, error } = await q;
          if (!error && Array.isArray(data)) {
            return res.json({ templates: [...BUILTIN_TEMPLATES, ...data] });
          }
        } catch {
          // Fallback to memory below
        }
      }
      return res.json({
        templates: [...BUILTIN_TEMPLATES, ...scopeFilter(customTemplates, ownerId, orgId)],
      });
    }
  );

  router.post(
    '/investigations/templates',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth),
    async (req: AuthenticatedRequest, res) => {
      const name = String(req.body?.name || '').trim();
      const query = String(req.body?.query || '').trim();
      if (!name || !query) {
        return res.status(400).json({ error: 'name and query are required.' });
      }
      const ownerId = req.actor?.userId ?? null;
      const orgId = supabaseServer && ownerId ? await resolveActiveOrgId(supabaseServer, ownerId) : null;
      const tpl: InvestigationTemplate = {
        id: crypto.randomUUID(),
        owner_id: ownerId,
        org_id: orgId,
        name: name.slice(0, 120),
        tactic: String(req.body?.tactic || 'Custom Hunt'),
        query: query.slice(0, 300),
        severity: String(req.body?.severity || 'ALL').toUpperCase(),
        checklist: Array.isArray(req.body?.checklist) ? req.body.checklist.map(String).slice(0, 10) : [],
        builtin: false,
      };
      if (supabaseServer) {
        const { data, error } = await supabaseServer.from('investigation_templates').insert([tpl]).select().single();
        if (!error && data) return res.status(201).json({ ok: true, template: data });
      }
      customTemplates.unshift(tpl);
      return res.status(201).json({ ok: true, template: tpl });
    }
  );

  router.get(
    '/investigations/pins',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth),
    async (req: AuthenticatedRequest, res) => {
      const ownerId = req.actor?.userId ?? null;
      const orgId = supabaseServer && ownerId ? await resolveActiveOrgId(supabaseServer, ownerId) : null;
      if (supabaseServer) {
        try {
          let q = supabaseServer.from('pinned_entity_timelines').select('*').order('pinned_at', { ascending: false }).limit(100);
          q = applyTenantScope(q, ownerId, orgId);
          const { data, error } = await q;
          if (!error && Array.isArray(data)) return res.json({ pins: data });
        } catch {
          // Fallback to memory below
        }
      }
      return res.json({ pins: scopeFilter(pinnedEntities, ownerId, orgId) });
    }
  );

  router.post(
    '/investigations/pins',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth),
    async (req: AuthenticatedRequest, res) => {
      const entity = String(req.body?.entity || '').trim();
      if (!entity) {
        return res.status(400).json({ error: 'entity is required.' });
      }
      const ownerId = req.actor?.userId ?? null;
      const orgId = supabaseServer && ownerId ? await resolveActiveOrgId(supabaseServer, ownerId) : null;
      if (supabaseServer) {
        try {
          let checkQ = supabaseServer.from('pinned_entity_timelines').select('*').ilike('entity', escapeLike(entity)).limit(1);
          checkQ = applyTenantScope(checkQ, ownerId, orgId);
          const { data: existingDb } = await checkQ;
          if (Array.isArray(existingDb) && existingDb[0]) {
            return res.json({ ok: true, pin: existingDb[0] });
          }
          const pinDb: PinnedEntityTimeline = {
            id: crypto.randomUUID(),
            owner_id: ownerId,
            org_id: orgId,
            entity,
            label: String(req.body?.label || entity).slice(0, 120),
            notes: String(req.body?.notes || '').slice(0, 300),
            pinned_by: req.actor?.email || 'analyst',
            pinned_at: new Date().toISOString(),
          };
          const { data, error } = await supabaseServer.from('pinned_entity_timelines').insert([pinDb]).select().single();
          if (!error && data) return res.status(201).json({ ok: true, pin: data });
        } catch {
          // Fallback to memory below
        }
      }
      const existing = scopeFilter(pinnedEntities, ownerId, orgId).find(
        (p) => p.entity.toLowerCase() === entity.toLowerCase()
      );
      if (existing) {
        return res.json({ ok: true, pin: existing });
      }
      const pin: PinnedEntityTimeline = {
        id: crypto.randomUUID(),
        owner_id: ownerId,
        org_id: orgId,
        entity,
        label: String(req.body?.label || entity).slice(0, 120),
        notes: String(req.body?.notes || '').slice(0, 300),
        pinned_by: req.actor?.email || 'analyst',
        pinned_at: new Date().toISOString(),
      };
      pinnedEntities.unshift(pin);
      return res.status(201).json({ ok: true, pin });
    }
  );

  router.delete(
    '/investigations/pins/:entity',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth),
    async (req: AuthenticatedRequest, res) => {
      const entity = String(req.params.entity || '').trim().toLowerCase();
      const ownerId = req.actor?.userId ?? null;
      const orgId = supabaseServer && ownerId ? await resolveActiveOrgId(supabaseServer, ownerId) : null;
      if (supabaseServer) {
        let q = supabaseServer.from('pinned_entity_timelines').delete().ilike('entity', escapeLike(entity));
        q = applyTenantScope(q, ownerId, orgId);
        const { data, error } = await q.select('id');
        if (!error && Array.isArray(data) && data.length > 0) return res.json({ ok: true });
        if (!error && Array.isArray(data) && data.length === 0) {
          return res.status(404).json({ error: 'Pinned entity not found.' });
        }
      }
      const idx = pinnedEntities.findIndex(
        (p) =>
          p.entity.toLowerCase() === entity &&
          (!ownerId ? !p.owner_id : p.owner_id === ownerId || (orgId && p.org_id === orgId))
      );
      if (idx === -1) return res.status(404).json({ error: 'Pinned entity not found.' });
      pinnedEntities.splice(idx, 1);
      return res.json({ ok: true });
    }
  );

  return router;
}
