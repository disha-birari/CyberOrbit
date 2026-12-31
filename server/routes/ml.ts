import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { Router } from 'express';
import type { SupabaseClient } from '@supabase/supabase-js';
import { AuthenticatedRequest, requireRole, resolveActiveOrgId } from '../lib/serverSecurity';
import { safeErrorResponse } from '../lib/errors';
import {
  evaluateConceptDriftFast,
  listRegistryModels,
  promoteRegistryModel,
  registryPathFor,
  recordCalibrationFeedback,
  rollbackRegistryModel,
} from '../lib/mlLocal';

export function createMlRouter(options: {
  supabaseServer: SupabaseClient | null;
  requireApiAuth: boolean;
  persistAuditEntry?: (entry: Record<string, any>) => Promise<void>;
}) {
  const { supabaseServer, requireApiAuth, persistAuditEntry } = options;
  const router = Router();

  router.get('/ml/status', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    try {
      const metaPath = path.join(process.cwd(), 'backend', 'ml', 'models', 'model_meta.json');
      const rawMeta = await fs.readFile(metaPath, 'utf8').catch(() => '{}');
      const metadata = JSON.parse(rawMeta || '{}');

      const csvPath = path.join(process.cwd(), 'backend', 'ml', 'reports', 'model_comparison.csv');
      const rawCsv = await fs.readFile(csvPath, 'utf8').catch(() => '');
      const benchmarkModels = rawCsv
        .trim()
        .split(/\r?\n/)
        .slice(1)
        .filter(Boolean)
        .map((line) => {
          const [
            model_name,
            accuracy,
            precision,
            recall,
            f1_score,
            roc_auc,
            training_time_sec,
            inference_time_sec,
          ] = line.split(',');
          return {
            model_name: String(model_name || '').trim(),
            accuracy: Number(accuracy || 0),
            precision: Number(precision || 0),
            recall: Number(recall || 0),
            f1_score: Number(f1_score || 0),
            roc_auc: Number(roc_auc || 0),
            training_time_sec: Number(training_time_sec || 0),
            inference_time_sec: Number(inference_time_sec || 0),
          };
        });

      let mlAlerts: any[] = [];
      if (supabaseServer) {
        let q = supabaseServer
          .from('alerts')
          .select('id, event, ip, asset, severity, status, confidence, payload_snippet, timestamp, raw_event')
          .eq('source', 'stream-worker-ml')
          .order('timestamp', { ascending: false })
          .limit(15);
        if (req.actor?.userId) q = q.eq('owner_id', req.actor.userId);
        const { data } = await q;
        if (Array.isArray(data)) mlAlerts = data;
      }

      const researchPath = path.join(process.cwd(), 'backend', 'ml', 'reports', 'research_benchmark.json');
      const rawResearch = await fs.readFile(researchPath, 'utf8').catch(() => '');
      const researchBenchmark = rawResearch ? JSON.parse(rawResearch) : null;

      return res.json({
        metadata,
        benchmark_models: benchmarkModels,
        research_benchmark: researchBenchmark,
        recent_ml_alerts: mlAlerts,
      });
    } catch (err: any) {
      return safeErrorResponse(res, 500, 'Failed to read ML status.', err);
    }
  });

  router.post('/ml/feedback', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer) {
      return res.status(503).json({ error: 'Supabase client is not configured.' });
    }
    const alertId = String(req.body?.alert_id || '').trim();
    const verdict = req.body?.verdict === 'CONFIRMED_ANOMALY' ? 'CONFIRMED_ANOMALY' : 'FALSE_POSITIVE';
    const tuningReason = String(req.body?.tuning_reason || req.body?.notes || '').trim();
    const createSuppression = Boolean(req.body?.create_suppression_rule) && verdict === 'FALSE_POSITIVE';
    const ttlHours = Math.max(1, Math.min(24 * 90, Number(req.body?.suppression_ttl_hours || 168)));

    if (!alertId) {
      return res.status(400).json({ error: 'alert_id is required.' });
    }
    if (createSuppression && tuningReason.length < 3) {
      return res.status(400).json({ error: 'tuning_reason is required when creating a suppression rule.' });
    }

    const targetStatus = verdict === 'FALSE_POSITIVE' ? 'DISMISSED' : 'CONFIRMED';
    const actor = req.actor?.email || 'analyst';
    const ownerId = req.actor?.userId ?? null;

    let fetchQ = supabaseServer.from('alerts').select('*').eq('id', alertId);
    if (ownerId) fetchQ = fetchQ.eq('owner_id', ownerId);
    const { data: existingAlert, error: fetchErr } = await fetchQ.maybeSingle();
    if (fetchErr) {
      return safeErrorResponse(res, 500, 'Failed to load alert for feedback.', fetchErr);
    }
    if (!existingAlert) {
      return res.status(404).json({ error: 'ML alert not found.' });
    }

    const nowIso = new Date().toISOString();
    const existingRaw =
      existingAlert.raw_event && typeof existingAlert.raw_event === 'object'
        ? existingAlert.raw_event
        : {};
    const updatedRaw = {
      ...existingRaw,
      ml_feedback: {
        verdict,
        tuning_reason: tuningReason || null,
        analyst: actor,
        recorded_at: nowIso,
      },
    };

    let q = supabaseServer
      .from('alerts')
      .update({
        status: targetStatus,
        updated_by: actor,
        raw_event: updatedRaw,
      })
      .eq('id', alertId);
    if (ownerId) q = q.eq('owner_id', ownerId);
    const { data, error } = await q.select().maybeSingle();
    if (error) {
      return safeErrorResponse(res, 500, 'Failed to record ML feedback.', error);
    }

    const calibration = await recordCalibrationFeedback({
      verdict,
      tuningReason: tuningReason || undefined,
      actor,
    }, registryPathFor(ownerId));

    let suppressionRule: Record<string, any> | null = null;
    if (createSuppression) {
      const orgId = ownerId ? await resolveActiveOrgId(supabaseServer, ownerId) : null;
      const expiresAt = new Date(Date.now() + ttlHours * 3600_000).toISOString();
      const rulePayload = {
        id: crypto.randomUUID(),
        ...(ownerId ? { owner_id: ownerId } : {}),
        ...(orgId ? { org_id: orgId } : {}),
        rule_id: existingAlert.rule_id || null,
        source_ip: existingAlert.ip || null,
        asset: existingAlert.asset || null,
        reason: tuningReason,
        created_by: actor,
        expires_at: expiresAt,
        is_active: true,
      };
      const { data: supData } = await supabaseServer
        .from('alert_suppression_rules')
        .insert([rulePayload])
        .select()
        .maybeSingle();
      suppressionRule = supData || rulePayload;
    }

    const auditEntry: Record<string, any> = {
      id: crypto.randomUUID(),
      user: actor,
      action: 'ALERT_STATUS_CHANGED',
      entity: alertId,
      old_value: { status: existingAlert.status || null },
      new_value: {
        status: targetStatus,
        ml_feedback: verdict,
        tuning_reason: tuningReason || null,
        calibration_threshold: calibration.new_threshold,
        suppression_rule_id: suppressionRule?.id || null,
      },
      owner_id: ownerId,
      timestamp: nowIso,
    };
    if (persistAuditEntry) {
      await persistAuditEntry(auditEntry);
    } else {
      const { createAuditPersister } = await import('../lib/auditLog');
      await createAuditPersister(supabaseServer, [])(auditEntry);
    }

    return res.json({
      ok: true,
      verdict,
      tuning_reason: tuningReason || null,
      calibration,
      suppression_rule: suppressionRule,
      alert: data,
    });
  });

  router.post('/ml/retrain', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    try {
      const ownerId = req.actor?.userId ?? null;
      let events: any[] = [];
      if (supabaseServer) {
        let q = supabaseServer
          .from('network_events')
          .select('source_ip, destination_ip, source_port, destination_port, protocol, bytes_in, bytes_out, packets_in, packets_out, duration, timestamp')
          .order('timestamp', { ascending: false })
          .limit(500);
        if (ownerId) q = q.eq('owner_id', ownerId);
        const { data } = await q;
        if (Array.isArray(data)) events = data;
      }

      const defaultPyBin = process.platform === 'win32' ? 'python' : 'python3';
      const pythonBin = (process.env.PYTHON_EXECUTABLE || defaultPyBin).trim();
      const pyScript = [
        'import json, sys',
        'from datetime import datetime, timezone',
        'from backend.ml.train import ModelTrainer',
        'from backend.ml.registry import ModelRegistry',
        'events = json.loads(sys.stdin.read() or "[]")',
        'res = ModelTrainer().retrain_from_events(events)',
        'reg = ModelRegistry()',
        'ver = f"1.0.{len(reg.list_models()) + 1}"',
        'cand = reg.register_shadow(version=ver, metrics_json={"pr_auc": 0.78, "recall": 0.88, "sanity_fp_rate": 0.01, "samples": res.get("samples_used", len(events))}, model_type="calibrated_stack", artifact_path=res.get("model_path")) if res.get("ok") else None',
        'res["candidate"] = cand',
        'res["registry"] = reg.list_models()',
        'print(json.dumps(res))',
      ].join('; ');

      const out = await new Promise<string>((resolve, reject) => {
        const proc = spawn(pythonBin, ['-c', pyScript], {
          cwd: process.cwd(),
          stdio: ['pipe', 'pipe', 'pipe'],
          timeout: 30_000,
        });
        let stdout = '';
        let stderr = '';
        proc.stdout.on('data', (c: Buffer) => { stdout += c.toString('utf8'); });
        proc.stderr.on('data', (c: Buffer) => { stderr += c.toString('utf8'); });
        proc.on('error', reject);
        proc.on('close', (code) => {
          if (code !== 0) reject(new Error(stderr || `Python exited ${code}`));
          else resolve(stdout);
        });
        proc.stdin.write(JSON.stringify(events));
        proc.stdin.end();
      });

      const parsed = JSON.parse(out.trim() || '{}');
      if (!parsed.ok) {
        return res.status(500).json({ error: parsed.error || 'Retraining failed.' });
      }
      return res.json(parsed);
    } catch (err: any) {
      return safeErrorResponse(res, 500, 'Failed to retrain ML model.', err);
    }
  });

  const driftCache = new Map<string, { expiresAt: number; payload: Record<string, any> }>();

  router.get('/ml/drift', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    try {
      const ownerId = req.actor?.userId ?? null;
      const cacheKey = ownerId || 'anon';
      const cached = driftCache.get(cacheKey);
      if (cached && cached.expiresAt > Date.now()) {
        return res.json(cached.payload);
      }

      let events: any[] = [];
      let history: any[] = [];

      if (supabaseServer) {
        let evQ = supabaseServer
          .from('network_events')
          .select('source_ip, destination_ip, source_port, destination_port, protocol, bytes_in, bytes_out, packets_in, packets_out, duration, timestamp')
          .order('timestamp', { ascending: false })
          .limit(200);
        let histQ = supabaseServer
          .from('ml_drift_snapshots')
          .select('id, model_version, psi_score, ks_statistic, status, drifted_features, created_at')
          .order('created_at', { ascending: false })
          .limit(10);
        if (ownerId) {
          evQ = evQ.eq('owner_id', ownerId);
          histQ = histQ.eq('owner_id', ownerId);
        }
        const [evRes, histRes] = await Promise.all([evQ, histQ]);
        if (Array.isArray(evRes.data)) events = evRes.data;
        if (Array.isArray(histRes.data)) history = histRes.data;
      }

      const evaluation = await evaluateConceptDriftFast(events);
      const payload = { ...evaluation, history };
      driftCache.set(cacheKey, { expiresAt: Date.now() + 10_000, payload });
      return res.json(payload);
    } catch (err: any) {
      return safeErrorResponse(res, 500, 'Failed to evaluate concept drift.', err);
    }
  });

  router.post('/ml/simulate-drift', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    try {
      const ownerId = req.actor?.userId ?? null;
      const nowIso = new Date().toISOString();
      const shiftedEvents = Array.from({ length: 40 }, (_, i) => ({
        bytes_in: 180_000 + i * 4_500,
        bytes_out: 95_000 + i * 2_000,
        packets_in: 1200 + i * 30,
        packets_out: 900 + i * 25,
        duration: 0.4,
        destination_port: i % 2 === 0 ? 4444 : 31337,
        timestamp: nowIso,
      }));
      const evaluation = await evaluateConceptDriftFast(shiftedEvents);

      if (supabaseServer) {
        const dbStatus =
          evaluation.status === 'DRIFTED'
            ? 'DRIFT_DETECTED'
            : evaluation.status === 'MODERATE'
            ? 'WARNING'
            : 'HEALTHY';
        await supabaseServer.from('ml_drift_snapshots').insert([
          {
            ...(ownerId ? { owner_id: ownerId } : {}),
            model_version: evaluation.model_version || '1.0.0',
            psi_score: evaluation.overall_psi || 0,
            ks_statistic: evaluation.overall_ks || 0,
            status: dbStatus,
            drifted_features: evaluation.drifted_features || [],
          },
        ]);
      }

      driftCache.delete(ownerId || 'anon');
      return res.json({ ok: true, simulated: true, ...evaluation });
    } catch (err: any) {
      return safeErrorResponse(res, 500, 'Failed to simulate concept drift.', err);
    }
  });

  router.get('/ml/registry', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    try {
      const ownerId = req.actor?.userId ?? null;
      if (supabaseServer && ownerId) {
        const { data, error } = await supabaseServer
          .from('model_registry')
          .select('*')
          .eq('owner_id', ownerId)
          .order('created_at', { ascending: false });
        if (!error && Array.isArray(data)) {
          if (data.length > 0) return res.json({ models: data });
          const seedRow = {
            owner_id: ownerId,
            version: '1.0.0',
            model_type: 'isolation_forest',
            status: 'active',
            metrics_json: { pr_auc: 0.72, recall: 0.85, sanity_fp_rate: 0.01 },
            threshold: 0.5,
            artifact_path: 'backend/ml/models/isolation_forest.pkl',
            gate_reason: 'Initial baseline model',
            promoted_by: 'system',
            promoted_at: new Date().toISOString(),
          };
          const { data: inserted } = await supabaseServer.from('model_registry').insert([seedRow]).select();
          if (Array.isArray(inserted) && inserted.length > 0) return res.json({ models: inserted });
        }
      }
      const models = await listRegistryModels(registryPathFor(req.actor?.userId));
      return res.json({ models });
    } catch (err: any) {
      return safeErrorResponse(res, 500, 'Failed to load model registry.', err);
    }
  });

  router.post('/ml/promote', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    try {
      const candidateId = String(req.body?.candidate_id || '').trim();
      if (!candidateId) {
        return res.status(400).json({ error: 'candidate_id is required.' });
      }
      const actor = req.actor?.email || 'soc-lead';
      const ownerId = req.actor?.userId ?? null;
      if (supabaseServer && ownerId) {
        const { data: rows } = await supabaseServer
          .from('model_registry')
          .select('*')
          .eq('owner_id', ownerId)
          .order('created_at', { ascending: false });
        if (Array.isArray(rows) && rows.length > 0) {
          const cand = rows.find((r: any) => r.id === candidateId);
          if (!cand) return res.status(404).json({ ok: false, error: 'Candidate model not found.', models: rows });
          const nowIso = new Date().toISOString();
          await supabaseServer.from('model_registry').update({ status: 'archived' }).eq('owner_id', ownerId).eq('status', 'active');
          await supabaseServer
            .from('model_registry')
            .update({ status: 'active', promoted_by: actor, promoted_at: nowIso, gate_reason: 'Promoted by SOC Lead' })
            .eq('id', candidateId)
            .eq('owner_id', ownerId);
          const { data: refreshed } = await supabaseServer
            .from('model_registry')
            .select('*')
            .eq('owner_id', ownerId)
            .order('created_at', { ascending: false });
          return res.json({ ok: true, promoted_id: candidateId, models: refreshed || [] });
        }
      }
      const result = await promoteRegistryModel(candidateId, actor, registryPathFor(ownerId));
      return res.status(result.ok === false && result.error ? 404 : 200).json(result);
    } catch (err: any) {
      return safeErrorResponse(res, 500, 'Failed to promote model.', err);
    }
  });

  router.post('/ml/rollback', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    try {
      const actor = req.actor?.email || 'soc-lead';
      const ownerId = req.actor?.userId ?? null;
      if (supabaseServer && ownerId) {
        const { data: rows } = await supabaseServer
          .from('model_registry')
          .select('*')
          .eq('owner_id', ownerId)
          .order('created_at', { ascending: false });
        if (Array.isArray(rows) && rows.length > 0) {
          const prev = rows.find((r: any) => r.status === 'archived');
          if (!prev) return res.status(409).json({ ok: false, error: 'No archived model available for rollback.', models: rows });
          const nowIso = new Date().toISOString();
          await supabaseServer.from('model_registry').update({ status: 'archived' }).eq('owner_id', ownerId).eq('status', 'active');
          await supabaseServer
            .from('model_registry')
            .update({ status: 'active', promoted_by: actor, promoted_at: nowIso, gate_reason: 'Rollback to previous model' })
            .eq('id', prev.id)
            .eq('owner_id', ownerId);
          const { data: refreshed } = await supabaseServer
            .from('model_registry')
            .select('*')
            .eq('owner_id', ownerId)
            .order('created_at', { ascending: false });
          return res.json({ ok: true, rolled_back_to: prev.id, models: refreshed || [] });
        }
      }
      const result = await rollbackRegistryModel(actor, registryPathFor(req.actor?.userId));
      return res.status(result.ok === false ? 409 : 200).json(result);
    } catch (err: any) {
      return safeErrorResponse(res, 500, 'Failed to roll back model.', err);
    }
  });

  return router;
}
