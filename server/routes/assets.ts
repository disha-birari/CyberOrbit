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

const VALID_IMPORTANCE = new Set(['critical', 'high', 'normal', 'low']);

export interface AssetsRouterDeps {
  supabaseServer: SupabaseClient | null;
  requireApiAuth: boolean;
}

export function createAssetsRouter({ supabaseServer, requireApiAuth }: AssetsRouterDeps) {
  const router = Router();

  router.get(
    '/assets',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth),
    async (req: AuthenticatedRequest, res) => {
      if (!supabaseServer) {
        return res.status(503).json({ error: 'Supabase server client not configured.' });
      }
      try {
        const userId = req.actor?.userId || null;
        const orgId = userId ? await resolveActiveOrgId(supabaseServer, userId) : null;

        let query = supabaseServer
          .from('assets')
          .select('id, org_id, owner_id, ip, hostname, owner, importance, created_at')
          .order('created_at', { ascending: false })
          .limit(500);

        query = applyTenantOrOrgFilter(query, userId, orgId);
        const { data, error } = await query;
        if (error) throw error;

        return res.json({ ok: true, assets: data || [] });
      } catch (err: any) {
        return safeErrorResponse(res, 500, 'Failed to fetch assets.', err);
      }
    },
  );

  router.post(
    '/assets',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth),
    async (req: AuthenticatedRequest, res) => {
      if (!supabaseServer) {
        return res.status(503).json({ error: 'Supabase server client not configured.' });
      }
      try {
        const { ip, hostname = '', owner = '', importance = 'normal' } = req.body || {};
        const trimmedIp = typeof ip === 'string' ? ip.trim() : '';
        if (!trimmedIp) {
          return res.status(400).json({ error: 'ip is required.' });
        }

        const normalizedImportance = String(importance || 'normal').trim().toLowerCase();
        if (!VALID_IMPORTANCE.has(normalizedImportance)) {
          return res.status(400).json({
            error: 'importance must be one of critical, high, normal, or low.',
          });
        }

        const userId = req.actor?.userId || null;
        const orgId = userId ? await resolveActiveOrgId(supabaseServer, userId) : null;

        const row = {
          id: crypto.randomUUID(),
          org_id: orgId ?? null,
          owner_id: userId ?? null,
          ip: trimmedIp,
          hostname: typeof hostname === 'string' ? hostname.trim() : '',
          owner: typeof owner === 'string' ? owner.trim() : '',
          importance: normalizedImportance,
        };

        const { data, error } = await supabaseServer
          .from('assets')
          .insert(row)
          .select('id, org_id, owner_id, ip, hostname, owner, importance, created_at')
          .single();

        if (error) throw error;
        return res.status(201).json({ ok: true, asset: data });
      } catch (err: any) {
        return safeErrorResponse(res, 500, 'Failed to create asset.', err);
      }
    },
  );

  return router;
}
