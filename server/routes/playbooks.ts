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
  DEFAULT_PROTECTED_ASSETS,
  checkProtectedAsset,
  isValidContainmentTarget,
  type ProtectedAssetEntry,
} from '../lib/cidr';
import { deriveAutonomyFromDrift } from '../policy/engine';
import { safeErrorResponse } from '../lib/errors';

export function createPlaybooksRouter(options: {
  supabaseServer: SupabaseClient | null;
  requireApiAuth: boolean;
  memoryResponseActions: any[];
  dispatchSoarWebhook: (payload: Record<string, any>) => Promise<boolean>;
}) {
  const { supabaseServer, requireApiAuth, memoryResponseActions, dispatchSoarWebhook } = options;
  const router = Router();
  const memorySoarPlaybooks: any[] = [];

  router.get('/playbooks', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (supabaseServer && req.actor?.userId) {
      const orgId = await resolveActiveOrgId(supabaseServer, req.actor.userId);
      const baseQ = supabaseServer
        .from('soar_playbooks')
        .select('*')
        .order('created_at', { ascending: false });
      const { data, error } = await applyTenantOrOrgFilter(baseQ, req.actor.userId, orgId);
      if (!error && Array.isArray(data)) {
        return res.json({ playbooks: data });
      }
    }
    const list = req.actor?.userId
      ? memorySoarPlaybooks.filter((p) => p.owner_id === req.actor?.userId)
      : memorySoarPlaybooks;
    return res.json({ playbooks: list });
  });

  router.post('/playbooks', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const body = req.body || {};
    const name = String(body.name || '').trim();
    if (!name) return res.status(400).json({ error: 'Playbook name is required.' });
    const triggerSeverity = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'ANY'].includes(
      String(body.trigger_severity || '').toUpperCase()
    )
      ? String(body.trigger_severity).toUpperCase()
      : 'CRITICAL';
    const ttlMinutes = Math.max(5, Math.min(43200, Number(body.action_block_ttl_minutes || 60)));
    const nowIso = new Date().toISOString();
    const record: Record<string, any> = {
      id: crypto.randomUUID(),
      ...(req.actor?.userId ? { owner_id: req.actor.userId } : {}),
      name,
      description: String(body.description || '').trim() || null,
      enabled: body.enabled !== false,
      trigger_severity: triggerSeverity,
      require_threat_intel: Boolean(body.require_threat_intel),
      action_notify_webhook: body.action_notify_webhook !== false,
      action_queue_block_ip: body.action_queue_block_ip !== false,
      action_block_ttl_minutes: ttlMinutes,
      action_auto_create_incident: body.action_auto_create_incident !== false,
      execution_count: 0,
      last_triggered_at: null,
      created_at: nowIso,
      updated_at: nowIso,
    };

    if (supabaseServer && req.actor?.userId) {
      const orgId = await resolveActiveOrgId(supabaseServer, req.actor.userId);
      if (orgId) record.org_id = orgId;
      const { data, error } = await supabaseServer
        .from('soar_playbooks')
        .insert([record])
        .select()
        .single();
      if (error) return safeErrorResponse(res, 500, 'Playbook database operation failed.', error);
      return res.json({ ok: true, playbook: data });
    }
    memorySoarPlaybooks.unshift(record);
    return res.json({ ok: true, playbook: record });
  });

  router.patch('/playbooks/:id', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const { id } = req.params;
    const patch: Record<string, any> = { updated_at: new Date().toISOString() };
    if (typeof req.body?.enabled === 'boolean') patch.enabled = req.body.enabled;
    if (typeof req.body?.name === 'string' && req.body.name.trim()) patch.name = req.body.name.trim();

    if (supabaseServer && req.actor?.userId) {
      const { data, error } = await supabaseServer
        .from('soar_playbooks')
        .update(patch)
        .eq('id', id)
        .eq('owner_id', req.actor.userId)
        .select()
        .maybeSingle();
      if (error) return safeErrorResponse(res, 500, 'Playbook database operation failed.', error);
      return res.json({ ok: true, playbook: data });
    }
    const found = memorySoarPlaybooks.find(
      (p) => p.id === id && (!req.actor?.userId || p.owner_id === req.actor.userId)
    );
    if (!found) return res.status(404).json({ error: 'Playbook not found.' });
    Object.assign(found, patch);
    return res.json({ ok: true, playbook: found });
  });

  router.delete('/playbooks/:id', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const { id } = req.params;
    if (supabaseServer && req.actor?.userId) {
      const { error } = await supabaseServer
        .from('soar_playbooks')
        .delete()
        .eq('id', id)
        .eq('owner_id', req.actor.userId);
      if (error) return safeErrorResponse(res, 500, 'Playbook database operation failed.', error);
      return res.json({ ok: true, id });
    }
    const idx = memorySoarPlaybooks.findIndex(
      (p) => p.id === id && (!req.actor?.userId || p.owner_id === req.actor.userId)
    );
    if (idx >= 0) memorySoarPlaybooks.splice(idx, 1);
    return res.json({ ok: true, id });
  });

  router.post('/playbooks/evaluate', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const severity = String(req.body?.severity || 'CRITICAL').toUpperCase();
    const ip = String(req.body?.ip || '185.220.101.47').trim();
    const asset = String(req.body?.asset || 'edge-api-01').trim();
    const eventName = String(req.body?.event || 'Critical Threat Intel Match').trim();
    let threatIntelMatch = Boolean(req.body?.threat_intel_match);

    const orgId = supabaseServer && req.actor?.userId
      ? await resolveActiveOrgId(supabaseServer, req.actor.userId)
      : null;

    let driftStatus = 'HEALTHY';
    let psiScore = 0;
    if (supabaseServer && req.actor?.userId) {
      try {
        const { data: driftRow } = await supabaseServer
          .from('ml_drift_snapshots')
          .select('status, psi_score')
          .eq('owner_id', req.actor.userId)
          .order('created_at', { ascending: false })
          .limit(1)
          .maybeSingle();
        if (driftRow) {
          driftStatus = String(driftRow.status || 'HEALTHY');
          psiScore = Number(driftRow.psi_score ?? 0);
        }
      } catch {
        // Non-fatal
      }
    }
    const autonomyInfo = deriveAutonomyFromDrift({
      driftStatus,
      psiScore,
      earnedAutonomyUnlocked: process.env.CYBERORBIT_EARNED_AUTONOMY === 'true',
    });

    if (!threatIntelMatch && supabaseServer && ip && isValidContainmentTarget(ip)) {
      let iocQ = supabaseServer
        .from('threat_indicators')
        .select('id')
        .eq('origin', ip)
        .limit(1);
      if (req.actor?.userId) {
        iocQ = applyTenantOrOrgFilter(iocQ, req.actor.userId, orgId);
      }
      const { data: ioc } = await iocQ.maybeSingle();
      if (ioc) threatIntelMatch = true;
    }

    let playbooks: any[] = memorySoarPlaybooks;
    if (supabaseServer && req.actor?.userId) {
      const pbQ = supabaseServer
        .from('soar_playbooks')
        .select('*')
        .eq('enabled', true);
      const { data } = await applyTenantOrOrgFilter(pbQ, req.actor.userId, orgId);
      if (Array.isArray(data)) playbooks = data;
    } else {
      playbooks = memorySoarPlaybooks.filter((p) => p.enabled);
    }

    const nowIso = new Date().toISOString();
    const matchedResults: any[] = [];

    for (const pb of playbooks) {
      const sevMatches = pb.trigger_severity === 'ANY' || pb.trigger_severity === severity;
      const tiMatches = !pb.require_threat_intel || threatIntelMatch;
      if (!sevMatches || !tiMatches) continue;

      let incidentId: string | null = null;
      let queuedActionId: string | null = null;
      let webhookSent = false;
      let blockedByProtectedList = false;
      let protectedReason: string | null = null;

      if (pb.action_auto_create_incident && supabaseServer && req.actor?.userId) {
        incidentId = crypto.randomUUID();
        await supabaseServer.from('incidents').insert([
          {
            id: incidentId,
            owner_id: req.actor.userId,
            title: `[Playbook: ${pb.name}] ${eventName}`,
            severity,
            status: 'OPEN',
            source_ip: ip,
            target_asset: asset,
            attack_vector: pb.name,
            confidence: 95,
            risk_score: severity === 'CRITICAL' ? 94 : 78,
            alert_count: 1,
            summary: `Automatically opened by SOAR Playbook "${pb.name}" for ${ip} targeting ${asset}.`,
            first_seen_at: nowIso,
            last_seen_at: nowIso,
          },
        ]);
      }

      if (pb.action_queue_block_ip) {
        let protectedEntries: ProtectedAssetEntry[] = [...DEFAULT_PROTECTED_ASSETS];
        if (supabaseServer && req.actor?.userId) {
          try {
            let paQ = supabaseServer.from('protected_assets').select('id, cidr, label, reason');
            paQ = applyTenantOrOrgFilter(paQ, req.actor.userId, orgId);
            const { data: paRows } = await paQ;
            if (Array.isArray(paRows)) {
              protectedEntries = [...paRows, ...DEFAULT_PROTECTED_ASSETS];
            }
          } catch {
            // Fall back to default protected list if migration 014 not yet applied
          }
        }
        const protCheck = checkProtectedAsset(ip, protectedEntries);
        if (autonomyInfo.autonomy === 'observe') {
          blockedByProtectedList = true;
          protectedReason = autonomyInfo.reason;
        } else if (protCheck.protected) {
          blockedByProtectedList = true;
          protectedReason = protCheck.reason || 'Target is on the protected-assets never-block list.';
        } else {
          queuedActionId = crypto.randomUUID();
          const actionRec: Record<string, any> = {
            id: queuedActionId,
            ...(req.actor?.userId ? { owner_id: req.actor.userId } : {}),
            requested_by: `SOAR Playbook: ${pb.name}`,
            approved_by: 'Pending Analyst Review',
            action: 'BLOCK_IP',
            target: ip,
            reason: `Playbook "${pb.name}" matched (${severity}${threatIntelMatch ? ' + Threat Intel' : ''}) — TTL ${pb.action_block_ttl_minutes}m`,
            timestamp: nowIso,
            status: 'PENDING',
            ttl_minutes: pb.action_block_ttl_minutes || 60,
            incident_id: incidentId,
          };
          if (supabaseServer) {
            await supabaseServer.from('response_actions').insert([actionRec]);
          } else {
            memoryResponseActions.unshift(actionRec);
          }
        }
      }

      if (pb.action_notify_webhook) {
        webhookSent = await dispatchSoarWebhook({
          event: 'soar_playbook_triggered',
          playbook: pb.name,
          severity,
          ip,
          asset,
          threat_intel_match: threatIntelMatch,
          queued_block_ip: Boolean(queuedActionId),
          incident_id: incidentId,
        });
      }

      if (supabaseServer && req.actor?.userId) {
        let pbUpd = supabaseServer
          .from('soar_playbooks')
          .update({
            execution_count: Number(pb.execution_count || 0) + 1,
            last_triggered_at: nowIso,
            updated_at: nowIso,
          })
          .eq('id', pb.id);
        pbUpd = applyTenantOrOrgFilter(pbUpd, req.actor.userId, orgId);
        await pbUpd;
      } else {
        pb.execution_count = Number(pb.execution_count || 0) + 1;
        pb.last_triggered_at = nowIso;
      }

      matchedResults.push({
        playbook_id: pb.id,
        playbook_name: pb.name,
        incident_id: incidentId,
        queued_action_id: queuedActionId,
        blocked_by_protected_list: blockedByProtectedList,
        protected_reason: protectedReason,
        webhook_sent: webhookSent,
      });
    }

    return res.json({
      ok: true,
      evaluated_count: playbooks.length,
      triggered_count: matchedResults.length,
      autonomy: autonomyInfo,
      triggered: matchedResults,
    });
  });

  return router;
}
