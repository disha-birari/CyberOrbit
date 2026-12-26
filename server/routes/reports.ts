import fs from 'node:fs/promises';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { Router } from 'express';
import type { GoogleGenAI } from '@google/genai';
import type { SupabaseClient } from '@supabase/supabase-js';
import {
  AuthenticatedRequest,
  applyTenantOrOrgFilter,
  isOrgMember,
  requireRole,
  resolveActiveOrgId,
} from '../../src/lib/serverSecurity';
import { safeErrorResponse } from '../lib/errors';
import { ApiSchemas, validateRequest } from '../middleware/validate';

export function createReportsRouter(options: {
  supabaseServer: SupabaseClient | null;
  requireApiAuth: boolean;
  ai: GoogleGenAI | null;
  geminiModel: string;
  dispatchSoarWebhook: (eventPayload: Record<string, any>) => Promise<boolean>;
}) {
  const { supabaseServer, requireApiAuth, ai, geminiModel, dispatchSoarWebhook } = options;
  const router = Router();
  const memoryReportSchedules = new Map<string, { enabled: boolean; cadence: 'daily' | 'weekly'; last_run_at: string | null }>();
  const reportScheduleTimers = new Map<string, ReturnType<typeof setInterval>>();

  // Live Tenant PDF Report Export backed by backend/reports/generator.py
  router.post('/reports/export-pdf', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    try {
      const ownerId = req.actor?.userId ?? null;
      const aiAnalysisOverride =
        typeof req.body?.ai_analysis === 'string' && req.body.ai_analysis.trim()
          ? req.body.ai_analysis.trim()
          : undefined;

      let totalEvents = 0;
      let alerts: any[] = [];
      let incidents: any[] = [];
      let responseActions: any[] = [];

      if (supabaseServer && ownerId) {
        const orgId = await resolveActiveOrgId(supabaseServer, ownerId);
        let evQ = supabaseServer.from('network_events').select('id', { count: 'exact', head: true });
        let alQ = supabaseServer.from('alerts').select('id, event, severity, ip, asset, status, timestamp, payload_snippet').order('timestamp', { ascending: false }).limit(200);
        let incQ = supabaseServer.from('incidents').select('id, title, severity, status, source_ip, created_at').order('created_at', { ascending: false }).limit(50);
        let actQ = supabaseServer.from('response_actions').select('action, target, status, timestamp').order('timestamp', { ascending: false }).limit(25);

        evQ = applyTenantOrOrgFilter(evQ, ownerId, orgId);
        alQ = applyTenantOrOrgFilter(alQ, ownerId, orgId);
        incQ = applyTenantOrOrgFilter(incQ, ownerId, orgId);
        actQ = applyTenantOrOrgFilter(actQ, ownerId, orgId);

        const [evRes, alRes, incRes, actRes] = await Promise.all([evQ, alQ, incQ, actQ]);
        totalEvents = evRes.count ?? 0;
        alerts = Array.isArray(alRes.data) ? alRes.data : [];
        incidents = Array.isArray(incRes.data) ? incRes.data : [];
        responseActions = Array.isArray(actRes.data) ? actRes.data : [];
      }

      const criticalAlerts = alerts.filter((a) => String(a.severity).toUpperCase() === 'CRITICAL').length;
      const highAlerts = alerts.filter((a) => String(a.severity).toUpperCase() === 'HIGH').length;

      const attackCounts = new Map<string, number>();
      const ipCounts = new Map<string, number>();
      for (const a of alerts) {
        const atk = String(a.event || 'Unknown');
        attackCounts.set(atk, (attackCounts.get(atk) || 0) + 1);
        if (a.ip) {
          const ip = String(a.ip);
          ipCounts.set(ip, (ipCounts.get(ip) || 0) + 1);
        }
      }

      const topAttackTypes = Array.from(attackCounts.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5)
        .map(([attack_type, count]) => ({ attack_type, count }));

      const topSourceIps = Array.from(ipCounts.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5)
        .map(([ip, count]) => ({ ip, count }));

      const reportPayload: Record<string, any> = {
        date: new Date().toISOString().slice(0, 16).replace('T', ' ') + ' UTC',
        executive_summary:
          alerts.length === 0 && totalEvents === 0
            ? 'No persisted alerts or network telemetry recorded for this tenant workspace yet.'
            : `Live tenant SOC snapshot: ${totalEvents} network events, ${alerts.length} alerts (${criticalAlerts} critical, ${highAlerts} high), and ${incidents.length} correlated incidents.`,
        total_events: totalEvents,
        total_alerts: alerts.length,
        critical_alerts: criticalAlerts,
        high_alerts: highAlerts,
        incidents_count: incidents.length,
        top_attack_types: topAttackTypes,
        top_source_ips: topSourceIps,
        incident_timeline: incidents.slice(0, 10).map((inc) => ({
          timestamp: inc.created_at,
          event: `${inc.title} [${inc.status}]`,
          ip: inc.source_ip || 'N/A',
        })),
        detection_evidence:
          alerts.slice(0, 5).map((a) => `[${a.severity}] ${a.event} (${a.ip} -> ${a.asset})`).join('\n') ||
          'No persisted alert evidence recorded.',
        ...(aiAnalysisOverride ? { ai_analysis: aiAnalysisOverride } : {}),
        response_actions: responseActions.map((r) => `${r.action} on ${r.target} (${r.status})`),
        resolution:
          incidents.filter((i) => String(i.status).toUpperCase() === 'RESOLVED').length > 0
            ? `${incidents.filter((i) => String(i.status).toUpperCase() === 'RESOLVED').length} incident(s) marked RESOLVED.`
            : 'No resolved incidents recorded in this reporting window.',
      };

      const defaultPyBin = process.platform === 'win32' ? 'python' : 'python3';
      const pythonBin = (process.env.PYTHON_EXECUTABLE || defaultPyBin).trim();
      const pyScript = [
        'import json, sys',
        'from backend.reports.generator import generate_daily_soc_report',
        'payload = json.loads(sys.stdin.read() or "{}")',
        'pdf_bytes = generate_daily_soc_report(data=payload)',
        'sys.stdout.buffer.write(pdf_bytes)',
      ].join('; ');

      const runPythonPdf = (bin: string) =>
        new Promise<Buffer>((resolve, reject) => {
          const proc = spawn(bin, ['-c', pyScript], {
            cwd: process.cwd(),
            stdio: ['pipe', 'pipe', 'pipe'],
            timeout: 15_000,
          });
          const stdoutChunks: Buffer[] = [];
          const stderrChunks: Buffer[] = [];
          proc.stdout.on('data', (chunk: Buffer) => stdoutChunks.push(chunk));
          proc.stderr.on('data', (chunk: Buffer) => stderrChunks.push(chunk));
          proc.on('error', reject);
          proc.on('close', (code) => {
            if (code !== 0) {
              reject(new Error(Buffer.concat(stderrChunks).toString('utf8') || `Python exited with ${code}`));
              return;
            }
            resolve(Buffer.concat(stdoutChunks));
          });
          proc.stdin.write(JSON.stringify(reportPayload));
          proc.stdin.end();
        });

      let pdfBytes: Buffer;
      try {
        pdfBytes = await runPythonPdf(pythonBin);
      } catch (spawnErr: any) {
        if (spawnErr?.code === 'ENOENT' && pythonBin === 'python3') {
          pdfBytes = await runPythonPdf('python');
        } else {
          throw spawnErr;
        }
      }

      const dateSlug = new Date().toISOString().slice(0, 10);
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="cyberorbit-soc-report-${dateSlug}.pdf"`);
      return res.send(pdfBytes);
    } catch (err: any) {
      return safeErrorResponse(res, 500, 'Failed to generate PDF report.', err);
    }
  });

  // Multi-channel SOAR Notification Dispatch (Slack, Discord, Teams, PagerDuty, SMTP)
  router.post('/integrations/notify', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const { title, severity = 'CRITICAL', details = {} } = req.body || {};
    if (!title || typeof title !== 'string') {
      return res.status(400).json({ error: 'title string is required.' });
    }
    const defaultPyBin = process.platform === 'win32' ? 'python' : 'python3';
    const pythonBin = (process.env.PYTHON_EXECUTABLE || defaultPyBin).trim();
    const pyScript = [
      'import json, sys',
      'from backend.response.soar_adapters import WebhookNotifierAdapter',
      'p = json.loads(sys.stdin.read() or "{}")',
      'print(json.dumps(WebhookNotifierAdapter().notify(p.get("title","Alert"), p.get("severity","CRITICAL"), p.get("details",{}))))',
    ].join('; ');
    try {
      const out = await new Promise<string>((resolve, reject) => {
        const proc = spawn(pythonBin, ['-c', pyScript], { cwd: process.cwd(), stdio: ['pipe', 'pipe', 'pipe'], timeout: 8000 });
        let stdout = '';
        let stderr = '';
        proc.stdout.on('data', (c: Buffer) => { stdout += c.toString('utf8'); });
        proc.stderr.on('data', (c: Buffer) => { stderr += c.toString('utf8'); });
        proc.on('error', reject);
        proc.on('close', (code) => (code === 0 ? resolve(stdout) : reject(new Error(stderr || `Exit ${code}`))));
        proc.stdin.write(JSON.stringify({ title, severity, details }));
        proc.stdin.end();
      });
      return res.json(JSON.parse(out.trim() || '{}'));
    } catch (err: any) {
      return safeErrorResponse(res, 500, 'Notification dispatch failed.', err);
    }
  });



  async function runScheduledDigestForOwner(ownerId: string | null, cadence: 'daily' | 'weekly') {
    const nowIso = new Date().toISOString();
    let totalEvents = 0;
    let totalAlerts = 0;
    let criticalAlerts = 0;
    let incidentsCount = 0;

    if (supabaseServer) {
      let evQ = supabaseServer.from('network_events').select('id', { count: 'exact', head: true });
      let alQ = supabaseServer.from('alerts').select('severity').limit(200);
      let incQ = supabaseServer.from('incidents').select('id', { count: 'exact', head: true });
      if (ownerId) {
        evQ = evQ.eq('owner_id', ownerId);
        alQ = alQ.eq('owner_id', ownerId);
        incQ = incQ.eq('owner_id', ownerId);
      }
      const [evRes, alRes, incRes] = await Promise.all([evQ, alQ, incQ]);
      totalEvents = evRes.count ?? 0;
      const alRows = Array.isArray(alRes.data) ? alRes.data : [];
      totalAlerts = alRows.length;
      criticalAlerts = alRows.filter((a: any) => String(a.severity).toUpperCase() === 'CRITICAL').length;
      incidentsCount = incRes.count ?? 0;
    }

    const summary = `Scheduled ${cadence} SOC digest (${nowIso.slice(0, 10)}): ${totalEvents} events, ${totalAlerts} alerts (${criticalAlerts} critical), ${incidentsCount} incidents.`;
    let pdfSizeBytes = 0;
    try {
      const defaultPyBin = process.platform === 'win32' ? 'python' : 'python3';
      const pythonBin = (process.env.PYTHON_EXECUTABLE || defaultPyBin).trim();
      const pyScript = [
        'import json, sys',
        'from backend.reports.generator import generate_daily_soc_report',
        'p = json.loads(sys.stdin.read() or "{}")',
        'print(len(generate_daily_soc_report(data=p)))',
      ].join('; ');
      const out = await new Promise<string>((resolve, reject) => {
        const proc = spawn(pythonBin, ['-c', pyScript], { cwd: process.cwd(), stdio: ['pipe', 'pipe', 'pipe'], timeout: 15_000 });
        let stdout = '';
        proc.stdout.on('data', (c: Buffer) => { stdout += c.toString('utf8'); });
        proc.on('error', reject);
        proc.on('close', (code) => (code === 0 ? resolve(stdout) : reject(new Error(`Exit ${code}`))));
        proc.stdin.write(JSON.stringify({
          date: nowIso,
          executive_summary: summary,
          total_events: totalEvents,
          total_alerts: totalAlerts,
          critical_alerts: criticalAlerts,
          incidents_count: incidentsCount,
        }));
        proc.stdin.end();
      });
      pdfSizeBytes = Number(out.trim()) || 0;
    } catch { /* non-fatal */ }

    if (supabaseServer && ownerId) {
      await supabaseServer
        .from('report_schedules')
        .update({ last_run_at: nowIso, updated_at: nowIso })
        .eq('owner_id', ownerId);
    } else {
      const key = ownerId || 'default';
      const cur = memoryReportSchedules.get(key) || { enabled: true, cadence, last_run_at: null };
      memoryReportSchedules.set(key, { ...cur, last_run_at: nowIso });
    }

    await dispatchSoarWebhook({
      event: 'scheduled_soc_report_digest',
      cadence,
      owner_id: ownerId,
      generated_at: nowIso,
      summary,
      pdf_size_bytes: pdfSizeBytes,
      export_endpoint: '/api/reports/export-pdf',
    });
  }

  router.get('/reports/summary', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const ownerId = req.actor?.userId ?? null;
    let storedIncidents: any[] = [];
    if (supabaseServer && ownerId) {
      try {
        const orgId = await resolveActiveOrgId(supabaseServer, ownerId);
        let incQ = supabaseServer
          .from('incidents')
          .select('id, title, severity, status, source_ip, target_asset, attack_vector, alert_count, first_seen_at, created_at, updated_at')
          .order('created_at', { ascending: false })
          .limit(25);
        incQ = applyTenantOrOrgFilter(incQ, ownerId, orgId);
        const { data } = await incQ;
        if (Array.isArray(data)) storedIncidents = data;
      } catch {
        // Non-fatal
      }
    }

    const evalDir = path.join(process.cwd(), 'backend', 'eval', 'results');
    const readEval = async (filename: string) => {
      try {
        const raw = await fs.readFile(path.join(evalDir, filename), 'utf8');
        return JSON.parse(raw);
      } catch {
        return null;
      }
    };
    const [zeekEval, injectionBenchmark, triageExperiment, throughputBenchmark, chaosBenchmark] =
      await Promise.all([
        readEval('latest_zeek_eval.json'),
        readEval('injection_benchmark.json'),
        readEval('triage_experiment.json'),
        readEval('throughput_benchmark.json'),
        readEval('chaos_benchmark.json'),
      ]);

    return res.json({
      generated_at: new Date().toISOString(),
      incidents: storedIncidents,
      measured_results: {
        zeek_eval: zeekEval,
        injection_benchmark: injectionBenchmark,
        triage_experiment: triageExperiment,
        throughput_benchmark: throughputBenchmark,
        chaos_benchmark: chaosBenchmark,
      },
    });
  });

  router.get('/reports/schedule', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const ownerId = req.actor?.userId ?? null;
    if (supabaseServer && ownerId) {
      const { data } = await supabaseServer
        .from('report_schedules')
        .select('enabled, cadence, last_run_at, org_id')
        .eq('owner_id', ownerId)
        .maybeSingle();
      if (data) return res.json(data);
    }
    return res.json(
      memoryReportSchedules.get(ownerId || 'default') || {
        enabled: false,
        cadence: 'daily',
        last_run_at: null,
      }
    );
  });

  router.post('/reports/schedule', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), validateRequest({ body: ApiSchemas.reportSchedule }), async (req: AuthenticatedRequest, res) => {
    const ownerId = req.actor?.userId ?? null;
    const key = ownerId || 'default';
    const enabled = Boolean(req.body?.enabled);
    const cadence: 'daily' | 'weekly' = req.body?.cadence === 'weekly' ? 'weekly' : 'daily';
    const orgId = typeof req.body?.org_id === 'string' && req.body.org_id ? req.body.org_id : null;
    const nowIso = new Date().toISOString();

    if (supabaseServer && ownerId && orgId) {
      const member = await isOrgMember(supabaseServer, ownerId, orgId);
      if (!member) {
        return res.status(403).json({ error: 'Forbidden: not a member of the requested organization.' });
      }
    }

    let saved = {
      enabled,
      cadence,
      last_run_at: memoryReportSchedules.get(key)?.last_run_at ?? null,
    };

    if (supabaseServer && ownerId) {
      const { data, error } = await supabaseServer
        .from('report_schedules')
        .upsert(
          [{ owner_id: ownerId, org_id: orgId, enabled, cadence, updated_at: nowIso }],
          { onConflict: 'owner_id' }
        )
        .select('enabled, cadence, last_run_at, org_id')
        .single();
      if (error) {
        return safeErrorResponse(res, 500, 'Database operation failed.', error);
      }
      if (data) saved = data;
    } else {
      memoryReportSchedules.set(key, saved);
    }

    const existingTimer = reportScheduleTimers.get(key);
    if (existingTimer) {
      clearInterval(existingTimer);
      reportScheduleTimers.delete(key);
    }
    if (enabled) {
      const intervalMs = cadence === 'weekly' ? 7 * 24 * 60 * 60_000 : 24 * 60 * 60_000;
      const timer = setInterval(() => {
        void runScheduledDigestForOwner(ownerId, cadence);
      }, intervalMs);
      reportScheduleTimers.set(key, timer);
    }
    return res.json(saved);
  });


  return router;
}
