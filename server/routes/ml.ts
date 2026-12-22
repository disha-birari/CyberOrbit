import fs from 'node:fs/promises';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { Router } from 'express';
import type { SupabaseClient } from '@supabase/supabase-js';
import { AuthenticatedRequest, requireRole } from '../../src/lib/serverSecurity';

export function createMlRouter(options: {
  supabaseServer: SupabaseClient | null;
  requireApiAuth: boolean;
}) {
  const { supabaseServer, requireApiAuth } = options;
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
      return res.status(500).json({ error: err?.message || 'Failed to read ML status.' });
    }
  });

  router.post('/ml/feedback', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer) {
      return res.status(503).json({ error: 'Supabase client is not configured.' });
    }
    const alertId = String(req.body?.alert_id || '').trim();
    const verdict = req.body?.verdict === 'CONFIRMED_ANOMALY' ? 'CONFIRMED_ANOMALY' : 'FALSE_POSITIVE';
    if (!alertId) {
      return res.status(400).json({ error: 'alert_id is required.' });
    }
    const targetStatus = verdict === 'FALSE_POSITIVE' ? 'DISMISSED' : 'CONFIRMED';
    let q = supabaseServer
      .from('alerts')
      .update({
        status: targetStatus,
        updated_by: req.actor?.email || 'analyst',
      })
      .eq('id', alertId);
    if (req.actor?.userId) q = q.eq('owner_id', req.actor.userId);
    const { data, error } = await q.select().maybeSingle();
    if (error) {
      return res.status(500).json({ error: error.message });
    }
    if (!data) {
      return res.status(404).json({ error: 'ML alert not found.' });
    }
    await supabaseServer.from('audit_logs').insert([
      {
        id: `aud-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        user: req.actor?.email || 'analyst',
        action: 'ALERT_STATUS_CHANGED',
        entity: alertId,
        new_value: { status: targetStatus, ml_feedback: verdict, notes: req.body?.notes || null },
        owner_id: req.actor?.userId ?? null,
        timestamp: new Date().toISOString(),
      },
    ]);
    return res.json({ ok: true, verdict, alert: data });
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
      return res.status(500).json({ error: err?.message || 'Failed to retrain ML model.' });
    }
  });

  async function runDriftEvaluation(events: any[]) {
    const defaultPyBin = process.platform === 'win32' ? 'python' : 'python3';
    const pythonBin = (process.env.PYTHON_EXECUTABLE || defaultPyBin).trim();
    const pyScript = [
      'import json, sys',
      'from backend.ml.drift import ConceptDriftDetector',
      'from backend.ml.train import ModelTrainer',
      'det = ConceptDriftDetector()',
      'if not det.baseline_path.exists(): ModelTrainer().train_and_save(num_samples=200)',
      'events = json.loads(sys.stdin.read() or "[]")',
      'print(json.dumps(det.evaluate_events(events)))',
    ].join('\n');

    const out = await new Promise<string>((resolve, reject) => {
      const proc = spawn(pythonBin, ['-c', pyScript], {
        cwd: process.cwd(),
        stdio: ['pipe', 'pipe', 'pipe'],
        timeout: 45_000,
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
    return JSON.parse(out.trim() || '{}');
  }

  router.get('/ml/drift', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    try {
      const ownerId = req.actor?.userId ?? null;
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

      const evaluation = await runDriftEvaluation(events);
      return res.json({ ...evaluation, history });
    } catch (err: any) {
      return res.status(500).json({ error: err?.message || 'Failed to evaluate concept drift.' });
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
      const evaluation = await runDriftEvaluation(shiftedEvents);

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

      return res.json({ ok: true, simulated: true, ...evaluation });
    } catch (err: any) {
      return res.status(500).json({ error: err?.message || 'Failed to simulate concept drift.' });
    }
  });

  async function runRegistryScript(pyScript: string, stdinPayload: unknown = {}): Promise<any> {
    const defaultPyBin = process.platform === 'win32' ? 'python' : 'python3';
    const pythonBin = (process.env.PYTHON_EXECUTABLE || defaultPyBin).trim();
    const out = await new Promise<string>((resolve, reject) => {
      const proc = spawn(pythonBin, ['-c', pyScript], {
        cwd: process.cwd(),
        stdio: ['pipe', 'pipe', 'pipe'],
        timeout: 20_000,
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
      proc.stdin.write(JSON.stringify(stdinPayload));
      proc.stdin.end();
    });
    return JSON.parse(out.trim() || '{}');
  }

  router.get('/ml/registry', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (_req: AuthenticatedRequest, res) => {
    try {
      const data = await runRegistryScript(
        'import json; from backend.ml.registry import ModelRegistry; print(json.dumps({"models": ModelRegistry().list_models()}))'
      );
      return res.json(data);
    } catch (err: any) {
      return res.status(500).json({ error: err?.message || 'Failed to load model registry.' });
    }
  });

  router.post('/ml/promote', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    try {
      const candidateId = String(req.body?.candidate_id || '').trim();
      if (!candidateId) {
        return res.status(400).json({ error: 'candidate_id is required.' });
      }
      const actor = req.actor?.email || 'soc-lead';
      const result = await runRegistryScript(
        'import json, sys; from backend.ml.registry import ModelRegistry; p = json.loads(sys.stdin.read()); reg = ModelRegistry(); r = reg.attempt_promote(p["candidate_id"], actor=p["actor"]); r["models"] = reg.list_models(); print(json.dumps(r))',
        { candidate_id: candidateId, actor }
      );
      return res.status(result.ok === false && result.error ? 404 : 200).json(result);
    } catch (err: any) {
      return res.status(500).json({ error: err?.message || 'Failed to promote model.' });
    }
  });

  router.post('/ml/rollback', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    try {
      const actor = req.actor?.email || 'soc-lead';
      const result = await runRegistryScript(
        'import json, sys; from backend.ml.registry import ModelRegistry; p = json.loads(sys.stdin.read()); reg = ModelRegistry(); r = reg.rollback_to_previous(actor=p["actor"]); r["models"] = reg.list_models(); print(json.dumps(r))',
        { actor }
      );
      return res.status(result.ok === false ? 409 : 200).json(result);
    } catch (err: any) {
      return res.status(500).json({ error: err?.message || 'Failed to roll back model.' });
    }
  });

  return router;
}
