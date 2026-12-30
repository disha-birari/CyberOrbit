import crypto from 'node:crypto';
import net from 'node:net';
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
const MAX_HOSTNAME_LENGTH = 160;
const MAX_OWNER_LENGTH = 120;

function isValidIpOrCidr(value: string): boolean {
  const parts = value.split('/');
  if (parts.length > 2) return false;
  const ver = net.isIP(parts[0]);
  if (ver === 0) return false;
  if (parts.length === 1) return true;
  if (!/^\d+$/.test(parts[1])) return false;
  const prefix = Number(parts[1]);
  return ver === 4 ? prefix >= 0 && prefix <= 32 : prefix >= 0 && prefix <= 128;
}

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
        if (!trimmedIp || !isValidIpOrCidr(trimmedIp)) {
          return res.status(400).json({ error: 'ip must be a valid IPv4/IPv6 address or CIDR.' });
        }

        const trimmedHostname = typeof hostname === 'string' ? hostname.trim() : '';
        if (trimmedHostname.length > MAX_HOSTNAME_LENGTH) {
          return res.status(400).json({
            error: `hostname must be at most ${MAX_HOSTNAME_LENGTH} characters.`,
          });
        }

        const trimmedOwner = typeof owner === 'string' ? owner.trim() : '';
        if (trimmedOwner.length > MAX_OWNER_LENGTH) {
          return res.status(400).json({
            error: `owner must be at most ${MAX_OWNER_LENGTH} characters.`,
          });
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
          hostname: trimmedHostname,
          owner: trimmedOwner,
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

  router.delete(
    '/assets/:id',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth),
    async (req: AuthenticatedRequest, res) => {
      if (!supabaseServer) {
        return res.status(503).json({ error: 'Supabase server client not configured.' });
      }
      try {
        const assetId = String(req.params.id || '').trim();
        if (!assetId) {
          return res.status(400).json({ error: 'Asset ID is required.' });
        }

        const userId = req.actor?.userId || null;
        const orgId = userId ? await resolveActiveOrgId(supabaseServer, userId) : null;

        let query = supabaseServer
          .from('assets')
          .delete()
          .eq('id', assetId);
        query = applyTenantOrOrgFilter(query, userId, orgId);
        const { data, error } = await query.select('id');

        if (error) throw error;
        if (!Array.isArray(data) || data.length === 0) {
          return res.status(404).json({ error: 'Asset not found for your team.' });
        }

        return res.json({ ok: true, deleted: assetId });
      } catch (err: any) {
        return safeErrorResponse(res, 500, 'Failed to delete asset.', err);
      }
    },
  );

  return router;
}
