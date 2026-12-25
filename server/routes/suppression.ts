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
import { ApiSchemas, validateRequest } from '../middleware/validate';
import { isSuppressionRuleActive, type SuppressionRule } from '../lib/suppression';

export function createSuppressionRouter(options: {
  supabaseServer: SupabaseClient | null;
  requireApiAuth: boolean;
  memorySuppressionRules: SuppressionRule[];
  persistAuditEntry: (entry: Record<string, any>) => Promise<void>;
}) {
  const { supabaseServer, requireApiAuth, memorySuppressionRules, persistAuditEntry } = options;
  const router = Router();

  router.get(
    '/suppression-rules',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth),
    async (req: AuthenticatedRequest, res) => {
      const includeExpired = req.query.include_expired === '1';
      const nowMs = Date.now();
      const userId = req.actor?.userId ?? null;

      try {
        if (supabaseServer) {
          const orgId = await resolveActiveOrgId(supabaseServer, userId);
          let q = supabaseServer
            .from('alert_suppression_rules')
            .select('*')
            .order('created_at', { ascending: false })
            .limit(200);
          q = applyTenantOrOrgFilter(q, userId, orgId);
          const { data, error } = await q;
          if (error) return safeErrorResponse(res, 500, 'Failed to fetch suppression rules.', error);
          const rows = (Array.isArray(data) ? data : []) as SuppressionRule[];
          return res.json({
            rules: includeExpired ? rows : rows.filter((r) => isSuppressionRuleActive(r, nowMs)),
          });
        }

        const memRows = memorySuppressionRules.filter((r) => !userId || r.owner_id === userId);
        return res.json({
          rules: includeExpired ? memRows : memRows.filter((r) => isSuppressionRuleActive(r, nowMs)),
        });
      } catch (err: any) {
        return safeErrorResponse(res, 500, 'Failed to fetch suppression rules.', err);
      }
    }
  );

  router.post(
    '/suppression-rules',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth),
    validateRequest({ body: ApiSchemas.suppressionRule }),
    async (req: AuthenticatedRequest, res) => {
      const { rule_id, source_ip, asset, reason, expires_at } = req.body || {};
      const cleanRuleId = typeof rule_id === 'string' && rule_id.trim() ? rule_id.trim() : null;
      const cleanIp = typeof source_ip === 'string' && source_ip.trim() ? source_ip.trim() : null;
      const cleanAsset = typeof asset === 'string' && asset.trim() ? asset.trim() : null;

      if (!cleanRuleId && !cleanIp && !cleanAsset) {
        return res.status(400).json({
          error: 'At least one matcher (rule_id, source_ip, or asset) is required.',
        });
      }

      const expMs = new Date(expires_at).getTime();
      if (!Number.isFinite(expMs) || expMs <= Date.now()) {
        return res.status(400).json({
          error: 'expires_at must be a valid future timestamp.',
        });
      }

      const userId = req.actor?.userId ?? null;
      const orgId = supabaseServer && userId ? await resolveActiveOrgId(supabaseServer, userId) : null;
      const nowIso = new Date().toISOString();
      const record: SuppressionRule = {
        id: crypto.randomUUID(),
        ...(userId ? { owner_id: userId } : {}),
        ...(orgId ? { org_id: orgId } : {}),
        rule_id: cleanRuleId,
        source_ip: cleanIp,
        asset: cleanAsset,
        reason: String(reason).trim(),
        expires_at: new Date(expMs).toISOString(),
        created_by: req.actor?.email || 'analyst',
        is_active: true,
        created_at: nowIso,
      };

      try {
        if (supabaseServer) {
          const { data, error } = await supabaseServer
            .from('alert_suppression_rules')
            .insert([record])
            .select()
            .single();
          if (error) return safeErrorResponse(res, 500, 'Failed to create suppression rule.', error);
          await persistAuditEntry({
            id: crypto.randomUUID(),
            ...(userId ? { owner_id: userId } : {}),
            user: req.actor?.email || 'analyst',
            action: 'RULE_CREATED',
            entity: record.id,
            new_value: { type: 'suppression', rule_id: cleanRuleId, source_ip: cleanIp, asset: cleanAsset, expires_at: record.expires_at },
            timestamp: nowIso,
          });
          return res.status(201).json({ ok: true, rule: data || record });
        }

        memorySuppressionRules.unshift(record);
        await persistAuditEntry({
          id: crypto.randomUUID(),
          ...(userId ? { owner_id: userId } : {}),
          user: req.actor?.email || 'analyst',
          action: 'RULE_CREATED',
          entity: record.id,
          new_value: { type: 'suppression', rule_id: cleanRuleId, source_ip: cleanIp, asset: cleanAsset, expires_at: record.expires_at },
          timestamp: nowIso,
        });
        return res.status(201).json({ ok: true, rule: record });
      } catch (err: any) {
        return safeErrorResponse(res, 500, 'Failed to create suppression rule.', err);
      }
    }
  );

  router.delete(
    '/suppression-rules/:id',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth),
    async (req: AuthenticatedRequest, res) => {
      const { id } = req.params;
      const userId = req.actor?.userId ?? null;

      try {
        if (supabaseServer && userId) {
          const orgId = await resolveActiveOrgId(supabaseServer, userId);
          let q = supabaseServer.from('alert_suppression_rules').delete().eq('id', id);
          q = applyTenantOrOrgFilter(q, userId, orgId);
          const { data, error } = await q.select('id');
          if (error) return safeErrorResponse(res, 500, 'Failed to delete suppression rule.', error);
          if (!Array.isArray(data) || data.length === 0) {
            return res.status(404).json({ error: 'Suppression rule not found.' });
          }
          return res.json({ ok: true, deleted: id });
        }

        const idx = memorySuppressionRules.findIndex(
          (r) => r.id === id && (!userId || r.owner_id === userId)
        );
        if (idx === -1) {
          return res.status(404).json({ error: 'Suppression rule not found.' });
        }
        memorySuppressionRules.splice(idx, 1);
        return res.json({ ok: true, deleted: id });
      } catch (err: any) {
        return safeErrorResponse(res, 500, 'Failed to delete suppression rule.', err);
      }
    }
  );

  return router;
}
