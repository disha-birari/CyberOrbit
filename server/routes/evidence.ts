import crypto from 'node:crypto';
import { Router } from 'express';
import type { SupabaseClient } from '@supabase/supabase-js';
import {
  AuthenticatedRequest,
  applyTenantOrOrgFilter,
  requireRole,
  resolveActiveOrgId,
} from '../../src/lib/serverSecurity';
import { safeErrorResponse } from '../lib/errors';

const VALID_EVIDENCE_KINDS = new Set([
  'note',
  'ioc',
  'pcap_ref',
  'screenshot_ref',
  'command_output',
]);

export interface EvidenceRouterDeps {
  supabaseServer: SupabaseClient | null;
  requireApiAuth: boolean;
}

async function verifyIncidentOwnership(
  supabaseServer: SupabaseClient,
  incidentId: string,
  userId: string | null,
  orgId: string | null,
) {
  let query = supabaseServer
    .from('incidents')
    .select('id, org_id, owner_id')
    .eq('id', incidentId)
    .limit(1);
  query = applyTenantOrOrgFilter(query, userId, orgId);
  const { data, error } = await query;
  if (error) throw error;
  return Array.isArray(data) && data.length > 0 ? data[0] : null;
}

export function createEvidenceRouter({ supabaseServer, requireApiAuth }: EvidenceRouterDeps) {
  const router = Router();

  router.get(
    '/incidents/:id/evidence',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth),
    async (req: AuthenticatedRequest, res) => {
      if (!supabaseServer) {
        return res.status(503).json({ error: 'Supabase server client not configured.' });
      }
      try {
        const incidentId = String(req.params.id || '').trim();
        if (!incidentId) {
          return res.status(400).json({ error: 'Incident ID is required.' });
        }

        const userId = req.actor?.userId || null;
        const orgId = userId ? await resolveActiveOrgId(supabaseServer, userId) : null;
        const owned = await verifyIncidentOwnership(supabaseServer, incidentId, userId, orgId);
        if (!owned) {
          return res.status(404).json({ error: 'Incident not found for your team.' });
        }

        const { data, error } = await supabaseServer
          .from('incident_evidence')
          .select('id, incident_id, org_id, owner_id, kind, summary, reference, added_by, created_at')
          .eq('incident_id', incidentId)
          .order('created_at', { ascending: true })
          .limit(200);

        if (error) throw error;
        return res.json({ ok: true, evidence: data || [] });
      } catch (err: any) {
        return safeErrorResponse(res, 500, 'Failed to fetch incident evidence.', err);
      }
    },
  );

  router.post(
    '/incidents/:id/evidence',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth),
    async (req: AuthenticatedRequest, res) => {
      if (!supabaseServer) {
        return res.status(503).json({ error: 'Supabase server client not configured.' });
      }
      try {
        const incidentId = String(req.params.id || '').trim();
        if (!incidentId) {
          return res.status(400).json({ error: 'Incident ID is required.' });
        }

        const { kind = 'note', summary, reference = '' } = req.body || {};
        const trimmedSummary = typeof summary === 'string' ? summary.trim() : '';
        if (!trimmedSummary) {
          return res.status(400).json({ error: 'summary is required.' });
        }

        const normalizedKind = String(kind || 'note').trim().toLowerCase();
        if (!VALID_EVIDENCE_KINDS.has(normalizedKind)) {
          return res.status(400).json({
            error: 'kind must be one of note, ioc, pcap_ref, screenshot_ref, or command_output.',
          });
        }

        const userId = req.actor?.userId || null;
        const orgId = userId ? await resolveActiveOrgId(supabaseServer, userId) : null;
        const owned = await verifyIncidentOwnership(supabaseServer, incidentId, userId, orgId);
        if (!owned) {
          return res.status(404).json({ error: 'Incident not found for your team.' });
        }

        const addedBy =
          req.actor?.email || req.actor?.userId || 'analyst';

        const row = {
          id: crypto.randomUUID(),
          incident_id: incidentId,
          org_id: owned.org_id ?? orgId ?? null,
          owner_id: userId ?? owned.owner_id ?? null,
          kind: normalizedKind,
          summary: trimmedSummary,
          reference: typeof reference === 'string' ? reference.trim() : '',
          added_by: String(addedBy),
        };

        const { data, error } = await supabaseServer
          .from('incident_evidence')
          .insert(row)
          .select('id, incident_id, org_id, owner_id, kind, summary, reference, added_by, created_at')
          .single();

        if (error) throw error;
        return res.status(201).json({ ok: true, item: data });
      } catch (err: any) {
        return safeErrorResponse(res, 500, 'Failed to add incident evidence.', err);
      }
    },
  );

  return router;
}
