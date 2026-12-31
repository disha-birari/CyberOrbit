import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { Router } from 'express';
import type { SupabaseClient } from '@supabase/supabase-js';
import {
  AuthenticatedRequest,
  applyTenantOrOrgFilter,
  requireRole,
  resolveActiveOrgId,
} from '../lib/serverSecurity';
import { safeErrorResponse } from '../lib/errors';
import { ApiSchemas, validateRequest } from '../middleware/validate';
import { checkProtectedAsset, isContainmentAction, isValidContainmentTarget, type ProtectedAssetEntry } from '../lib/cidr';
import {
  decidePolicy,
  deriveAutonomyFromDrift,
  inferActionTier,
  verifyAuditHashChains,
} from '../policy/engine';

export function createResponseRouter(options: {
  supabaseServer: SupabaseClient | null;
  requireApiAuth: boolean;
  memoryResponseActions: any[];
  memoryAuditLogs: any[];
  memoryProtectedAssets: Array<ProtectedAssetEntry & { owner_id?: string | null }>;
  enableActiveContainment: boolean;
  loadProtectedAssets: (ownerId?: string | null) => Promise<ProtectedAssetEntry[]>;
  normalizeDbResponseAction: (rawAction: unknown) => string;
  dispatchSoarWebhook: (eventPayload: Record<string, any>) => Promise<boolean>;
  updateIncidentStatusIfPresent: (
    incidentId: string | null | undefined,
    nextStatus: string,
    ownerId?: string | null
  ) => Promise<void>;
  VALID_AUDIT_ACTIONS: string[];
  persistAuditEntry: (entry: Record<string, any>) => Promise<void>;
}) {
  const {
    supabaseServer,
    requireApiAuth,
    memoryResponseActions,
    memoryAuditLogs,
    memoryProtectedAssets,
    enableActiveContainment,
    loadProtectedAssets,
    normalizeDbResponseAction,
    dispatchSoarWebhook,
    updateIncidentStatusIfPresent,
    VALID_AUDIT_ACTIONS,
    persistAuditEntry,
  } = options;
  const router = Router();

  /** Containment actions run for this tenant in the past hour. A failed lookup counts as over the cap. */
  async function actionsLastHour(userId?: string | null): Promise<number> {
    const since = new Date(Date.now() - 3_600_000).toISOString();
    const kinds = ['BLOCK_IP', 'ISOLATE_HOST', 'RATE_LIMIT'];
    const done = ['EXECUTED', 'SIMULATED'];
    const orgId = supabaseServer ? await resolveActiveOrgId(supabaseServer, userId) : null;
    if (!supabaseServer) {
      return memoryResponseActions.filter(
        (a) =>
          (!userId || a.owner_id === userId) &&
          kinds.includes(a.action) &&
          done.includes(a.status) &&
          a.timestamp >= since
      ).length;
    }
    try {
      let q: any = supabaseServer.from('response_actions').select('action, status, timestamp').gte('timestamp', since);
      q = applyTenantOrOrgFilter(q, userId, orgId);
      const { data, error } = await q;
      if (error || !Array.isArray(data)) return Number.MAX_SAFE_INTEGER;
      return data.filter((a: any) => kinds.includes(a.action) && done.includes(a.status)).length;
    } catch {
      return Number.MAX_SAFE_INTEGER;
    }
  }

  router.get('/audit/verify', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    let rows: any[] = [];
    if (supabaseServer) {
      try {
        const orgId = await resolveActiveOrgId(supabaseServer, req.actor?.userId);
        // Read the whole trail page by page; a fixed limit would leave newer rows unchecked.
        const pageSize = 1000;
        for (let from = 0; ; from += pageSize) {
          let q: any = supabaseServer
            .from('audit_logs')
            .select('*')
            .order('timestamp', { ascending: true })
            .order('id', { ascending: true });
          q = applyTenantOrOrgFilter(q, req.actor?.userId, orgId);
          const paged = typeof q.range === 'function';
          const { data, error } = await (paged ? q.range(from, from + pageSize - 1) : q);
          if (error) throw error;
          if (!Array.isArray(data)) break;
          rows.push(...data);
          if (!paged || data.length < pageSize) break;
        }
      } catch (err) {
        return safeErrorResponse(res, 500, 'Audit verification could not read the audit log.', err);
      }
    } else {
      rows = [...memoryAuditLogs]
        .filter((l) => !req.actor?.userId || l.owner_id === req.actor?.userId)
        .reverse();
    }
    return res.json(verifyAuditHashChains(rows));
  });

  async function resolveTenantAutonomy(
    ownerId?: string | null,
    collateralRisk: 'LOW' | 'MEDIUM' | 'HIGH' = 'LOW'
  ) {
    let driftStatus = 'HEALTHY';
    let psiScore = 0;
    if (supabaseServer && ownerId) {
      try {
        const { data } = await supabaseServer
          .from('ml_drift_snapshots')
          .select('status, psi_score')
          .eq('owner_id', ownerId)
          .order('created_at', { ascending: false })
          .limit(1)
          .maybeSingle();
        if (data) {
          driftStatus = String(data.status || 'HEALTHY');
          psiScore = Number(data.psi_score ?? 0);
        }
      } catch {
        // Non-fatal
      }
    }
    const earnedAutonomyUnlocked = process.env.CYBERORBIT_EARNED_AUTONOMY === 'true';
    const derived = deriveAutonomyFromDrift({
      driftStatus,
      psiScore,
      collateralRisk,
      earnedAutonomyUnlocked,
    });
    return {
      ...derived,
      advisory_only: derived.autonomy !== 'auto',
      earned_autonomy_unlocked: earnedAutonomyUnlocked,
      drift_status: driftStatus,
      psi_score: psiScore,
    };
  }

  router.get('/policy/autonomy', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const info = await resolveTenantAutonomy(req.actor?.userId ?? null);
    return res.json(info);
  });

  router.get('/audit-logs', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (supabaseServer) {
      try {
        const orgId = await resolveActiveOrgId(supabaseServer, req.actor?.userId);
        let q = supabaseServer.from('audit_logs').select('*').order('timestamp', { ascending: false }).limit(100);
        q = applyTenantOrOrgFilter(q, req.actor?.userId, orgId);
        const { data, error } = await q;
        if (!error && Array.isArray(data)) {
          return res.json(data);
        }
      } catch {
        // Fall back to memoryAuditLogs below
      }
    }
    const scopedLogs = req.actor?.userId
      ? memoryAuditLogs.filter((l) => l.owner_id === req.actor?.userId)
      : memoryAuditLogs;
    return res.json(scopedLogs);
  });

  router.post('/audit-logs', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const { action, entity, old_value = null, new_value = null } = req.body || {};
    const actionClean = String(action || '').toUpperCase().trim();

    if (!VALID_AUDIT_ACTIONS.includes(actionClean)) {
      return res.status(400).json({
        error: `Invalid audit action '${action}'. Must be one of: ${VALID_AUDIT_ACTIONS.join(', ')}`,
      });
    }

    if (actionClean.startsWith('RESPONSE_') || actionClean === 'USER_ROLE_CHANGED') {
      return res.status(403).json({ error: `'${actionClean}' entries are written by the server only.` });
    }

    const newRecord: Record<string, any> = {
      id: crypto.randomUUID(),
      user: req.actor?.email || 'SYSTEM',
      action: actionClean,
      entity: entity || 'N/A',
      old_value,
      new_value,
      timestamp: new Date().toISOString(),
    };
    if (req.actor?.userId) newRecord.owner_id = req.actor.userId;

    await persistAuditEntry(newRecord);
    return res.json(newRecord);
  });

  router.get('/response-actions', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (supabaseServer) {
      try {
        const orgId = await resolveActiveOrgId(supabaseServer, req.actor?.userId);
        let q = supabaseServer.from('response_actions').select('*').order('timestamp', { ascending: false }).limit(50);
        q = applyTenantOrOrgFilter(q, req.actor?.userId, orgId);
        const { data, error } = await q;
        if (!error && Array.isArray(data)) {
          return res.json(data);
        }
      } catch {
        // Fall back to memoryResponseActions
      }
    }
    const scopedActions = req.actor?.userId
      ? memoryResponseActions.filter((a) => a.owner_id === req.actor?.userId)
      : memoryResponseActions;
    return res.json(scopedActions);
  });

  async function computeBlastRadius(params: {
    target: string;
    action: string;
    ownerId?: string | null;
  }) {
    const targetStr = String(params.target || '').trim();
    const actionUpper = String(params.action || 'BLOCK_IP').toUpperCase();
    const sinceIso = new Date(Date.now() - 15 * 60_000).toISOString();
    const lowerTarget = targetStr.toLowerCase();

    const criticalInfraKeywords = ['gateway', 'db-cluster', 'dns', 'auth-', 'edge-api', 'core-router'];
    let isCriticalInfrastructure = criticalInfraKeywords.some((kw) => lowerTarget.includes(kw));

    let activeLegitimateFlows = 0;
    const peerHosts = new Set<string>();
    let relatedAlertsCount = 0;

    if (supabaseServer && targetStr && isValidContainmentTarget(targetStr)) {
      try {
        let evQ = supabaseServer
          .from('network_events')
          .select('source_ip, destination_ip, event_type')
          .gte('timestamp', sinceIso)
          .or(`source_ip.eq.${targetStr},destination_ip.eq.${targetStr}`)
          .limit(500);
        if (params.ownerId) evQ = evQ.eq('owner_id', params.ownerId);

        let alQ = supabaseServer
          .from('alerts')
          .select('id', { count: 'exact', head: true })
          .gte('timestamp', sinceIso)
          .or(`ip.eq.${targetStr},asset.eq.${targetStr}`);
        if (params.ownerId) alQ = alQ.eq('owner_id', params.ownerId);

        const [{ data: evRows }, { count: alertCnt }] = await Promise.all([evQ, alQ]);
        if (Array.isArray(evRows)) {
          activeLegitimateFlows = evRows.length;
          for (const ev of evRows) {
            if (ev.source_ip && ev.source_ip !== targetStr) peerHosts.add(ev.source_ip);
            if (ev.destination_ip && ev.destination_ip !== targetStr) peerHosts.add(ev.destination_ip);
          }
        }
        relatedAlertsCount = Number(alertCnt || 0);
      } catch {
        // Non-fatal fallback
      }
    }

    const uniquePeerHosts = peerHosts.size;
    if (uniquePeerHosts >= 10 || activeLegitimateFlows >= 50) {
      isCriticalInfrastructure = true;
    }

    let collateralRisk: 'LOW' | 'MEDIUM' | 'HIGH' = 'LOW';
    if (
      (isCriticalInfrastructure && (actionUpper === 'ISOLATE_HOST' || actionUpper === 'BLOCK_IP')) ||
      activeLegitimateFlows >= 50 ||
      uniquePeerHosts >= 15
    ) {
      collateralRisk = 'HIGH';
    } else if (activeLegitimateFlows >= 5 || uniquePeerHosts >= 3 || isCriticalInfrastructure) {
      collateralRisk = 'MEDIUM';
    }

    const saferAlternative =
      collateralRisk === 'HIGH'
        ? `Use RATE_LIMIT or targeted WAF rule instead of full ${actionUpper} on ${targetStr}`
        : collateralRisk === 'MEDIUM'
          ? `Apply short-TTL (15m) rate limit or scoped ACL before full ${actionUpper}`
          : null;

    return {
      target: targetStr,
      action: actionUpper,
      window_minutes: 15,
      active_legitimate_flows: activeLegitimateFlows,
      unique_peer_hosts: uniquePeerHosts,
      related_alerts_15m: relatedAlertsCount,
      is_critical_infrastructure: isCriticalInfrastructure,
      collateral_risk: collateralRisk,
      safer_alternative: saferAlternative,
      recommended_alternative: saferAlternative,
      computed_at: new Date().toISOString(),
    };
  }

  router.post('/response-actions/blast-radius', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const { target, action } = req.body || {};
    if (!target) {
      return res.status(400).json({ error: 'target is required.' });
    }
    const result = await computeBlastRadius({
      target: String(target),
      action: normalizeDbResponseAction(action || 'BLOCK_IP'),
      ownerId: req.actor?.userId ?? null,
    });
    return res.json(result);
  });

  router.get('/protected-assets', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const assets = await loadProtectedAssets(req.actor?.userId ?? null);
    return res.json({ protected_assets: assets });
  });

  router.post('/protected-assets', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), validateRequest({ body: ApiSchemas.protectedAsset }), async (req: AuthenticatedRequest, res) => {
    const cidr = String(req.body?.cidr || '').trim();
    const label = String(req.body?.label || '').trim();
    const reason = String(req.body?.reason || 'Protected infrastructure asset').trim();
    if (!cidr || !label) {
      return res.status(400).json({ error: 'cidr and label are required.' });
    }
    const entry: Record<string, any> = {
      id: crypto.randomUUID(),
      cidr,
      label,
      reason,
      ...(req.actor?.userId ? { owner_id: req.actor.userId } : {}),
    };
    if (supabaseServer && req.actor?.userId) {
      const orgId = await resolveActiveOrgId(supabaseServer, req.actor.userId);
      if (orgId) entry.org_id = orgId;
      const { data, error } = await supabaseServer.from('protected_assets').insert([entry]).select().single();
      if (error) return safeErrorResponse(res, 500, 'Database operation failed.', error);
      return res.json({ ok: true, asset: data });
    }
    memoryProtectedAssets.unshift(entry as any);
    return res.json({ ok: true, asset: entry });
  });

  router.delete('/protected-assets/:id', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const { id } = req.params;
    if (supabaseServer && req.actor?.userId) {
      const { error } = await supabaseServer
        .from('protected_assets')
        .delete()
        .eq('id', id)
        .eq('owner_id', req.actor.userId);
      if (error) return safeErrorResponse(res, 500, 'Database operation failed.', error);
      return res.json({ ok: true, id });
    }
    const idx = memoryProtectedAssets.findIndex(
      (p) => p.id === id && (!req.actor?.userId || p.owner_id === req.actor.userId)
    );
    if (idx >= 0) memoryProtectedAssets.splice(idx, 1);
    return res.json({ ok: true, id });
  });

  router.post('/response-actions/recommend', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const { action, target, reason, incident_id, alert_id } = req.body || {};
    const dbAction = normalizeDbResponseAction(action);
    const targetStr = String(target || 'Unknown Target').trim();
    const blastRadius = await computeBlastRadius({
      target: String(target || 'Unknown Target'),
      action: dbAction,
      ownerId: req.actor?.userId ?? null,
    });
    const protectedList = await loadProtectedAssets(req.actor?.userId ?? null);
    const autonomyInfo = await resolveTenantAutonomy(
      req.actor?.userId ?? null,
      blastRadius.collateral_risk
    );
    const policyKind = (
      ['BLOCK_IP', 'RATE_LIMIT', 'ISOLATE_HOST', 'MONITOR_HOST', 'UNBLOCK_IP'].includes(dbAction)
        ? dbAction
        : 'MONITOR_HOST'
    ) as any;
    const ttlReq = typeof req.body?.ttl_minutes === 'number' ? req.body.ttl_minutes : 60;
    const policyDecision = decidePolicy(
      {
        kind: policyKind,
        target: targetStr,
        ttlMinutes: ttlReq,
        collateralRisk: blastRadius.collateral_risk,
      },
      {
        protectedTargets: protectedList,
        autonomy: autonomyInfo.autonomy,
        actionsLastHour: await actionsLastHour(req.actor?.userId),
        rateCap: Number(process.env.POLICY_HOURLY_RATE_CAP || 25),
      }
    );

    if (!policyDecision.allowed) {
      return res.status(403).json({
        error: policyDecision.reasons[0] || 'Blocked by deterministic policy engine.',
        policy_decision: policyDecision,
        refused_reason: policyDecision.reasons[0],
      });
    }

    const newRecord: Record<string, any> = {
      id: crypto.randomUUID(),
      requested_by: req.actor?.email || 'Gemini SOC Copilot',
      approved_by: 'Pending Analyst Review',
      action: dbAction,
      target: target || 'Unknown Target',
      reason: reason || 'AI recommended containment advisory.',
      timestamp: new Date().toISOString(),
      status: 'PENDING', // AI CANNOT DIRECTLY EXECUTE - ALWAYS PENDING
      command_executed: null,
      incident_id: incident_id || null,
      alert_id: alert_id || null,
      ttl_minutes: ttlReq,
      policy_tier: `T${policyDecision.tier}`,
      policy_decision: policyDecision,
      blast_radius: blastRadius,
    };
    if (req.actor?.userId) newRecord.owner_id = req.actor.userId;
    if (supabaseServer && req.actor?.userId) {
      const orgId = await resolveActiveOrgId(supabaseServer, req.actor.userId);
      if (orgId) newRecord.org_id = orgId;
    }

    if (supabaseServer) {
      try {
        let { data, error } = await supabaseServer.from('response_actions').insert([newRecord]).select();
        if (error && String(error.message || '').includes('blast_radius')) {
          const fallbackRecord = { ...newRecord };
          delete fallbackRecord.blast_radius;
          ({ data, error } = await supabaseServer.from('response_actions').insert([fallbackRecord]).select());
        }
        if (error) throw error;
        if (Array.isArray(data) && data[0]) Object.assign(newRecord, data[0]);
      } catch (err: any) {
        return safeErrorResponse(res, 500, 'Failed to persist response recommendation.', err);
      }
    } else {
      memoryResponseActions.unshift(newRecord);
    }

    await persistAuditEntry({
      id: crypto.randomUUID(),
      ...(req.actor?.userId ? { owner_id: req.actor.userId } : {}),
      user: newRecord.requested_by,
      action: 'RESPONSE_REQUESTED',
      entity: newRecord.id,
      old_value: null,
      new_value: { action: newRecord.action, target: newRecord.target, reason: newRecord.reason, status: 'PENDING' },
      timestamp: newRecord.timestamp,
    });

    return res.json(newRecord);
  });

  router.post('/response-actions/decide', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (process.env.EMERGENCY_STOP === 'true') {
      return res.status(423).json({
        error: 'Emergency stop is active. Automated and manual response actions are locked.',
        code: 'EMERGENCY_STOP_ACTIVE',
      });
    }
    const { action_id, decision, ttl_minutes, dry_run = false } = req.body || {};
    if (decision !== 'APPROVED' && decision !== 'REJECTED') {
      return res.status(400).json({ error: 'Decision must be APPROVED or REJECTED.' });
    }

    const orgId = supabaseServer
      ? await resolveActiveOrgId(supabaseServer, req.actor?.userId)
      : null;

    let record: Record<string, any> | undefined;
    if (supabaseServer) {
      let q = supabaseServer.from('response_actions').select('*').eq('id', action_id).limit(1);
      q = applyTenantOrOrgFilter(q, req.actor?.userId, orgId);
      const { data } = await q;
      record = Array.isArray(data) ? data[0] : undefined;
    } else {
      record = memoryResponseActions.find(
        (a) =>
          a.id === action_id &&
          (!req.actor?.userId || a.owner_id === req.actor.userId || (a.org_id && a.org_id === orgId))
      );
    }

    if (!record) {
      return res.status(404).json({ error: 'Response action record not found.' });
    }

    const oldStatus = String(record.status || '');
    const oldStatusUpper = oldStatus.toUpperCase();
    if (!dry_run && oldStatusUpper !== 'PENDING' && oldStatusUpper !== 'PENDING_SECOND_APPROVAL') {
      return res.status(409).json({
        error: `Response action is already '${oldStatus}' and cannot be decided again.`,
      });
    }
    const actorName = req.actor?.email || 'SOC Lead';
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const ttlMin = typeof ttl_minutes === 'number' && ttl_minutes > 0 ? Math.min(43200, Math.round(ttl_minutes)) : 60;
    const expiresAt = decision === 'APPROVED' && String(record.action).toUpperCase() === 'BLOCK_IP'
      ? new Date(nowMs + ttlMin * 60_000).toISOString()
      : null;

    let nextStatus: string = decision;
    let cmd: string | null = null;
    let twoPersonFirstApprover: string | null = null;

    if (decision === 'REJECTED' && dry_run) {
      return res.json({ dry_run: true, action_id: record.id, action: record.action, target: record.target });
    }

    if (decision === 'APPROVED') {

      const act = String(record.action).toUpperCase();
      const protectedList = await loadProtectedAssets(req.actor?.userId ?? null);
      const autonomyInfo = await resolveTenantAutonomy(
        req.actor?.userId ?? null,
        (record.blast_radius?.collateral_risk as any) || 'LOW'
      );
      const policyKind = (
        ['BLOCK_IP', 'RATE_LIMIT', 'ISOLATE_HOST', 'MONITOR_HOST', 'UNBLOCK_IP'].includes(act)
          ? act
          : 'MONITOR_HOST'
      ) as any;
      const tier = inferActionTier(
        policyKind,
        (record.blast_radius?.collateral_risk as any) || 'LOW'
      );
      const policyDecision = decidePolicy(
        {
          kind: policyKind,
          target: String(record.target || ''),
          ttlMinutes: ttlMin,
          tier,
          collateralRisk: (record.blast_radius?.collateral_risk as any) || 'LOW',
        },
        {
          protectedTargets: protectedList,
          autonomy: autonomyInfo.autonomy,
          actionsLastHour: await actionsLastHour(req.actor?.userId),
          rateCap: Number(process.env.POLICY_HOURLY_RATE_CAP || 25),
        }
      );

      if (!policyDecision.allowed) {
        return res.status(403).json({
          error: policyDecision.reasons[0] || 'Blocked by deterministic policy engine.',
          policy_decision: policyDecision,
          refused_reason: policyDecision.reasons[0],
        });
      }

      if (policyDecision.requiredApprovals === 2 && !dry_run) {
        if (oldStatus !== 'PENDING_SECOND_APPROVAL') {
          const firstApprover = actorName;
          if (supabaseServer) {
            let pendingUpd = supabaseServer
              .from('response_actions')
              .update({
                approved_by: firstApprover,
                status: 'PENDING_SECOND_APPROVAL',
                policy_tier: 'T3',
                policy_decision: policyDecision,
                timestamp: nowIso,
              })
              .eq('id', action_id)
              .eq('status', oldStatus);
            pendingUpd = applyTenantOrOrgFilter(pendingUpd, req.actor?.userId, orgId);
            const { data: pendingRows, error: pendingErr } = await pendingUpd.select();
            if (pendingErr) {
              return safeErrorResponse(res, 500, 'Database operation failed.', pendingErr);
            }
            if (Array.isArray(pendingRows) && pendingRows.length === 0) {
              return res.status(409).json({
                error: 'Response action status changed concurrently and cannot be decided again.',
              });
            }
          } else {
            record.approved_by = firstApprover;
            record.status = 'PENDING_SECOND_APPROVAL';
            record.policy_tier = 'T3';
            record.policy_decision = policyDecision;
            record.timestamp = nowIso;
          }
          await persistAuditEntry({
            id: crypto.randomUUID(),
            ...(req.actor?.userId ? { owner_id: req.actor.userId } : {}),
            user: firstApprover,
            action: 'RESPONSE_APPROVED',
            entity: record.id,
            old_value: { status: oldStatus },
            new_value: { status: 'PENDING_SECOND_APPROVAL', tier: 'T3', first_approver: firstApprover },
            timestamp: nowIso,
          });
          return res.json({
            ...record,
            status: 'PENDING_SECOND_APPROVAL',
            policy_tier: 'T3',
            awaiting_second_approver: true,
          });
        }

        if (String(record.approved_by || '').toLowerCase() === actorName.toLowerCase()) {
          return res.status(403).json({
            error: 'Two-person approval required: second approver must be a different SOC_LEAD or ADMIN.',
          });
        }
        twoPersonFirstApprover = String(record.approved_by || '');
        record.second_approved_by = actorName;
      }
      const prefix = enableActiveContainment && !dry_run ? '[ACTIVE_CONTAINMENT_ADAPTER]' : '[DRY-RUN / SIMULATED]';
      cmd = `${prefix} nft add element inet filter cyberorbit_blocklist { ${record.target} timeout ${ttlMin}m }`;
      if (act === 'UNBLOCK_IP') cmd = `${prefix} nft delete element inet filter cyberorbit_blocklist { ${record.target} }`;
      else if (act === 'ISOLATE_HOST') cmd = `${prefix} network-cli host isolate --target=${record.target}`;
      else if (act === 'MONITOR_HOST' || act === 'MONITOR_TRAFFIC') cmd = `${prefix} tcpdump -i any host ${record.target} -c 500`;
      else if (act === 'INVESTIGATE_HOST') cmd = `${prefix} soc-collector capture-dump --host=${record.target}`;

      if (dry_run) {
        return res.json({
          dry_run: true,
          action_id: record.id,
          action: record.action,
          target: record.target,
          ttl_minutes: ttlMin,
          expires_at: expiresAt,
          command_preview: cmd,
          active_containment_enabled: enableActiveContainment,
        });
      }

      if (enableActiveContainment && (act === 'BLOCK_IP' || act === 'UNBLOCK_IP')) {
        try {
          const defaultPyBin = process.platform === 'win32' ? 'python' : 'python3';
          const pythonBin = (process.env.PYTHON_EXECUTABLE || defaultPyBin).trim();
          const pyCmd = act === 'BLOCK_IP'
            ? `import json; from backend.response.soar_adapters import NftablesFirewallAdapter; print(json.dumps(NftablesFirewallAdapter(active=True).block_ip(${JSON.stringify(String(record.target))}, duration_minutes=${ttlMin})))`
            : `import json; from backend.response.soar_adapters import NftablesFirewallAdapter; print(json.dumps(NftablesFirewallAdapter(active=True).unblock_ip(${JSON.stringify(String(record.target))})))`;
          const applied = await new Promise<boolean>((resolve) => {
            const p = spawn(pythonBin, ['-c', pyCmd], { cwd: process.cwd(), timeout: 5000 });
            let out = '';
            p.stdout.on('data', (c: Buffer) => { out += c.toString('utf8'); });
            p.stderr.resume();
            p.on('close', (code) => resolve(code === 0 && /"status": "EXECUTED"/.test(out)));
            p.on('error', () => resolve(false));
          });
          nextStatus = applied ? 'EXECUTED' : 'FAILED';
        } catch {
          nextStatus = 'FAILED';
        }
      } else {
        nextStatus = 'SIMULATED';
      }
    }

    if (supabaseServer) {
      let upd = supabaseServer
        .from('response_actions')
        .update({
          approved_by: actorName,
          status: nextStatus,
          command_executed: cmd,
          timestamp: nowIso,
          ...(expiresAt ? { ttl_minutes: ttlMin, expires_at: expiresAt } : {}),
        })
        .eq('id', action_id)
        .eq('status', oldStatus);
      upd = applyTenantOrOrgFilter(upd, req.actor?.userId, orgId);
      const { data, error } = await upd.select();
      if (error) {
        return safeErrorResponse(res, 500, 'Database operation failed.', error);
      }
      if (!Array.isArray(data) || data.length === 0) {
        return res.status(409).json({
          error: 'Response action status changed concurrently and cannot be decided again.',
        });
      }
      record = {
        ...data[0],
        ...(twoPersonFirstApprover
          ? { first_approved_by: twoPersonFirstApprover, second_approved_by: actorName }
          : {}),
      };
    } else {
      record.approved_by = actorName;
      record.status = nextStatus;
      record.command_executed = cmd;
      record.timestamp = nowIso;
      if (twoPersonFirstApprover) {
        record.first_approved_by = twoPersonFirstApprover;
        record.second_approved_by = actorName;
      }
      if (expiresAt) {
        record.ttl_minutes = ttlMin;
        record.expires_at = expiresAt;
      }
    }

    if (!record) {
      return res.status(404).json({ error: 'Response action record not found.' });
    }

    let soarDispatched = false;
    if (decision === 'APPROVED') {
      const act = String(record.action).toUpperCase();
      const incNext =
        act === 'UNBLOCK_IP'
          ? 'ACKNOWLEDGED'
          : act === 'MONITOR_HOST' || act === 'MONITOR_TRAFFIC' || act === 'INVESTIGATE_HOST'
            ? 'INVESTIGATING'
            : 'CONTAINED';
      if (nextStatus !== 'FAILED') await updateIncidentStatusIfPresent(record.incident_id, incNext, req.actor?.userId);
      soarDispatched = await dispatchSoarWebhook({
        event: 'response_action_approved',
        action: record.action,
        target: record.target,
        approved_by: actorName,
        ...(twoPersonFirstApprover ? { first_approver: twoPersonFirstApprover, second_approver: actorName } : {}),
        incident_id: record.incident_id || null,
        command_executed: cmd,
      });
    }

    await persistAuditEntry({
      id: crypto.randomUUID(),
      ...(req.actor?.userId ? { owner_id: req.actor.userId } : {}),
      user: actorName,
      action: decision === 'APPROVED' ? 'RESPONSE_APPROVED' : 'RESPONSE_REJECTED',
      entity: record.id,
      old_value: { status: oldStatus },
      new_value: {
        status: nextStatus,
        action: record.action,
        target: record.target,
        command_executed: cmd,
        ...(twoPersonFirstApprover ? { first_approver: twoPersonFirstApprover, second_approver: actorName } : {}),
      },
      timestamp: nowIso,
    });

    return res.json({ ...record, soar_dispatched: soarDispatched });
  });

  // Temporary IP Ban TTL & Auto-Rollback Sweeper
  const sweepExpiredBlockIps = async (ownerId?: string | null) => {
    const nowIso = new Date().toISOString();
    const nowMs = Date.now();
    const expiredRecords: any[] = [];

    if (supabaseServer) {
      try {
        let q = supabaseServer
          .from('response_actions')
          .select('*')
          .eq('action', 'BLOCK_IP')
          .in('status', ['SIMULATED', 'EXECUTED', 'APPROVED'])
          .not('expires_at', 'is', null)
          .lte('expires_at', nowIso)
          .limit(25);
        if (ownerId) q = q.eq('owner_id', ownerId);
        const { data } = await q;
        if (Array.isArray(data)) expiredRecords.push(...data);
      } catch {
        // Non-fatal
      }
    } else {
      for (const r of memoryResponseActions) {
        if (
          String(r.action).toUpperCase() === 'BLOCK_IP' &&
          ['SIMULATED', 'EXECUTED', 'APPROVED'].includes(String(r.status).toUpperCase()) &&
          r.expires_at &&
          new Date(r.expires_at).getTime() <= nowMs &&
          (!ownerId || r.owner_id === ownerId)
        ) {
          expiredRecords.push(r);
        }
      }
    }

    const rolledBack: any[] = [];
    for (const rec of expiredRecords) {
      const prefix = enableActiveContainment ? '[ACTIVE_CONTAINMENT_ADAPTER]' : '[SIMULATED]';
      const cmd = `${prefix} iptables -D INPUT -s ${rec.target} -j DROP`;
      let unblockStatus = 'SIMULATED';

      if (enableActiveContainment) {
        try {
          const defaultPyBin = process.platform === 'win32' ? 'python' : 'python3';
          const pythonBin = (process.env.PYTHON_EXECUTABLE || defaultPyBin).trim();
          const pyCmd = `import json; from backend.response.soar_adapters import NftablesFirewallAdapter; print(json.dumps(NftablesFirewallAdapter(active=True).unblock_ip(${JSON.stringify(String(rec.target))})))`;
          const removed = await new Promise<boolean>((resolve) => {
            const p = spawn(pythonBin, ['-c', pyCmd], { cwd: process.cwd(), timeout: 5000 });
            let out = '';
            p.stdout.on('data', (c: Buffer) => { out += c.toString('utf8'); });
            p.stderr.resume();
            p.on('close', (code) => resolve(code === 0 && /"status": "EXECUTED"/.test(out)));
            p.on('error', () => resolve(false));
          });
          if (!removed) {
            // Leave the block record as it is so the next sweep retries.
            console.error(`[TTL Sweeper] Firewall unblock failed for ${rec.target}; will retry.`);
            continue;
          }
          unblockStatus = 'EXECUTED';
        } catch {
          continue;
        }
      }

      const unblockRecord: Record<string, any> = {
        id: crypto.randomUUID(),
        ...(rec.owner_id ? { owner_id: rec.owner_id } : {}),
        requested_by: 'TTL Auto-Rollback Scheduler',
        approved_by: 'System TTL Expiry',
        action: 'UNBLOCK_IP',
        target: rec.target,
        reason: `Automatic TTL expiry rollback for BLOCK_IP (${rec.ttl_minutes || 60}m)`,
        timestamp: nowIso,
        status: unblockStatus,
        command_executed: cmd,
        incident_id: rec.incident_id || null,
      };

      if (supabaseServer) {
        let expUpd = supabaseServer
          .from('response_actions')
          .update({ status: 'EXPIRED' })
          .eq('id', rec.id)
          .in('status', ['SIMULATED', 'EXECUTED', 'APPROVED']);
        if (rec.owner_id) expUpd = expUpd.eq('owner_id', rec.owner_id);
        const { data: expRows, error: expErr } = await expUpd.select();
        if (expErr) {
          console.error(
            `[TTL Sweeper] Failed to mark response_actions ${rec.id} as EXPIRED:`,
            expErr.message || expErr
          );
          continue;
        }
        if (Array.isArray(expRows) && expRows.length === 0) {
          continue;
        }
        const { error: unblockErr } = await supabaseServer.from('response_actions').insert([unblockRecord]);
        if (unblockErr) {
          console.error(
            `[TTL Sweeper] Failed to record UNBLOCK_IP for expired action ${rec.id}:`,
            unblockErr.message || unblockErr
          );
        }
      } else {
        if (String(rec.status).toUpperCase() === 'EXPIRED') continue;
        rec.status = 'EXPIRED';
        memoryResponseActions.unshift(unblockRecord);
      }

      await persistAuditEntry({
        id: crypto.randomUUID(),
        ...(rec.owner_id ? { owner_id: rec.owner_id } : {}),
        user: 'System TTL Scheduler',
        action: 'RESPONSE_APPROVED',
        entity: unblockRecord.id,
        old_value: { expired_block_id: rec.id, status: rec.status },
        new_value: { action: 'UNBLOCK_IP', target: rec.target, status: unblockStatus },
        timestamp: nowIso,
      });

      await dispatchSoarWebhook({
        event: 'block_ip_ttl_expired',
        action: 'UNBLOCK_IP',
        target: rec.target,
        expired_action_id: rec.id,
        command_executed: cmd,
      });

      rolledBack.push(unblockRecord);
    }

    return rolledBack;
  };

  setInterval(() => {
    void sweepExpiredBlockIps();
  }, 30_000).unref();

  router.post('/response-actions/sweep-expired', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const rolledBack = await sweepExpiredBlockIps(req.actor?.userId ?? null);
    return res.json({ ok: true, rolled_back_count: rolledBack.length, rolled_back: rolledBack });
  });

  // Execute Direct Simulated Response Action Endpoint (BLOCK_IP, UNBLOCK_IP, ISOLATE_HOST, MONITOR_HOST, INVESTIGATE_HOST)
  router.post('/response-actions/execute-simulated', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (process.env.EMERGENCY_STOP === 'true') {
      return res.status(423).json({
        error: 'Emergency stop is active. Automated and manual response actions are locked.',
        code: 'EMERGENCY_STOP_ACTIVE',
      });
    }
    const { action, target, reason, incident_id } = req.body || {};
    const dbAction = normalizeDbResponseAction(action);
    const actionUpper = dbAction.toUpperCase();
    const targetStr = String(target || '').trim();
    if (!targetStr) return res.status(400).json({ error: 'Target is required.' });
    // Same protected-asset and approval rules as the recommend/decide flow.
    const blast = await computeBlastRadius({ target: targetStr, action: dbAction, ownerId: req.actor?.userId ?? null });
    const policy = decidePolicy(
      {
        kind: ['BLOCK_IP', 'RATE_LIMIT', 'ISOLATE_HOST', 'UNBLOCK_IP'].includes(actionUpper) ? actionUpper : 'MONITOR_HOST',
        target: targetStr,
        ttlMinutes: 60,
        collateralRisk: blast.collateral_risk,
      },
      {
        protectedTargets: await loadProtectedAssets(req.actor?.userId ?? null),
        autonomy: 'approve',
        actionsLastHour: await actionsLastHour(req.actor?.userId),
        rateCap: Number(process.env.POLICY_HOURLY_RATE_CAP || 25),
      }
    );
    if (!policy.allowed) {
      return res.status(403).json({ error: policy.reasons[0], policy_decision: policy });
    }
    if (policy.requiredApprovals === 2) {
      return res.status(409).json({
        error: 'This action needs two approvers. Create a recommendation and approve it instead.',
        policy_decision: policy,
      });
    }
    const prefix = enableActiveContainment ? '[ACTIVE_CONTAINMENT_ADAPTER]' : '[SIMULATED]';

    let cmd = `${prefix} iptables -A INPUT -s ${target} -j DROP`;
    let details = `Simulated blocking of IP ${target} via edge firewall.`;
    let incStatus = 'CONTAINED';

    if (actionUpper === 'UNBLOCK_IP') {
      cmd = `${prefix} iptables -D INPUT -s ${target} -j DROP`;
      details = `Simulated unblocking of IP ${target} from edge firewall rules.`;
      incStatus = 'ACKNOWLEDGED';
    } else if (actionUpper === 'ISOLATE_HOST') {
      cmd = `${prefix} network-cli host isolate --target=${target} --policy=quarantine-vlan`;
      details = `Simulated quarantining host ${target} into isolated VLAN segment.`;
      incStatus = 'CONTAINED';
    } else if (actionUpper === 'MONITOR_HOST' || actionUpper === 'MONITOR_TRAFFIC') {
      cmd = `${prefix} tcpdump -i any host ${target} -w /var/log/cyberorbit/monitor-${target}.pcap`;
      details = `Simulated deep packet capture stream initiated for host ${target}.`;
      incStatus = 'INVESTIGATING';
    } else if (actionUpper === 'INVESTIGATE_HOST') {
      cmd = `${prefix} soc-collector capture-dump --host=${target}`;
      details = `Simulated forensic artifact capture initiated for host ${target}.`;
      incStatus = 'INVESTIGATING';
    }

    const timestamp = new Date().toISOString();
    const actorName = req.actor?.email || 'SOC Lead';
    const actionRecord: Record<string, any> = {
      id: crypto.randomUUID(),
      ...(req.actor?.userId ? { owner_id: req.actor.userId } : {}),
      requested_by: actorName,
      approved_by: actorName,
      action: dbAction,
      action_type: dbAction,
      target: target || 'Unknown Target',
      reason: reason || `Analyst executed ${actionUpper}`,
      timestamp,
      status: 'SIMULATED',
      command_executed: cmd,
      incident_id: incident_id || null,
    };

    if (supabaseServer) {
      const { error } = await supabaseServer.from('response_actions').insert([actionRecord]);
      if (error) {
        return safeErrorResponse(res, 500, 'Database operation failed.', error);
      }
    } else {
      memoryResponseActions.unshift(actionRecord);
    }

    await updateIncidentStatusIfPresent(incident_id, incStatus, req.actor?.userId);
    const soarDispatched = await dispatchSoarWebhook({
      event: 'response_action_executed',
      action: dbAction,
      target: actionRecord.target,
      approved_by: actorName,
      incident_id: incident_id || null,
      command_executed: cmd,
    });

    const auditEntry: Record<string, any> = {
      id: crypto.randomUUID(),
      ...(req.actor?.userId ? { owner_id: req.actor.userId } : {}),
      user: actorName,
      action: 'RESPONSE_APPROVED',
      entity: actionRecord.id,
      old_value: { status: 'PENDING' },
      new_value: { status: 'SIMULATED', action: dbAction, target, command_executed: cmd, details },
      timestamp,
    };
    await persistAuditEntry(auditEntry);

    res.json({
      response_action: actionRecord,
      audit_log: auditEntry,
      soar_dispatched: soarDispatched,
      containment_mode: enableActiveContainment ? 'ACTIVE' : 'SIMULATED',
      incident_update: incident_id ? { incident_id, status: incStatus, updated_at: timestamp } : null,
      simulated_result: {
        action: actionUpper,
        target,
        status: 'SIMULATED',
        command_executed: cmd,
        details,
        timestamp,
      },
    });
  });


  return router;
}
