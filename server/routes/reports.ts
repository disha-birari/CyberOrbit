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
} from '../lib/serverSecurity';
import { safeErrorResponse } from '../lib/errors';
import { verifyAuditHashChain } from '../policy/engine';
import { ApiSchemas, validateRequest } from '../middleware/validate';

const SLA_TARGET_MINUTES: Record<string, number> = {
  CRITICAL: 15,
  HIGH: 60,
  MEDIUM: 240,
  LOW: 1440,
};

export function computeSlaMetrics(incidents: Array<Record<string, any>>) {
  const perSeverity: Record<string, { target_minutes: number; total: number; within_sla: number; breached: number }> = {
    CRITICAL: { target_minutes: 15, total: 0, within_sla: 0, breached: 0 },
    HIGH: { target_minutes: 60, total: 0, within_sla: 0, breached: 0 },
    MEDIUM: { target_minutes: 240, total: 0, within_sla: 0, breached: 0 },
    LOW: { target_minutes: 1440, total: 0, within_sla: 0, breached: 0 },
  };

  let withinSla = 0;
  let breachedSla = 0;
  const mttrSamples: number[] = [];
  const agingOpen: Array<Record<string, any>> = [];
  const nowMs = Date.now();

  for (const inc of incidents) {
    const sev = String(inc.severity || 'MEDIUM').toUpperCase();
    const bucket = perSeverity[sev] || perSeverity.MEDIUM;
    const targetMin = SLA_TARGET_MINUTES[sev] || 240;
    bucket.total += 1;

    const createdMs = Date.parse(String(inc.created_at || inc.first_seen_at || '')) || nowMs;
    const status = String(inc.status || 'OPEN').toUpperCase();
    const isClosed = status === 'RESOLVED' || status === 'CONTAINED' || status === 'MITIGATED' || status === 'CLOSED';
    const endMs = isClosed
      ? (Date.parse(String(inc.updated_at || inc.last_seen_at || '')) || nowMs)
      : nowMs;
    const elapsedMin = Math.max(0, (endMs - createdMs) / 60_000);

    if (isClosed) mttrSamples.push(elapsedMin);
    if (elapsedMin <= targetMin) {
      withinSla += 1;
      bucket.within_sla += 1;
    } else {
      breachedSla += 1;
      bucket.breached += 1;
      if (!isClosed) {
        agingOpen.push({
          id: inc.id,
          title: inc.title,
          severity: sev,
          elapsed_minutes: Math.round(elapsedMin),
          target_minutes: targetMin,
        });
      }
    }
  }

  const total = withinSla + breachedSla;
  const avgMttr = mttrSamples.length > 0
    ? Number((mttrSamples.reduce((a, b) => a + b, 0) / mttrSamples.length).toFixed(1))
    : 0;

  return {
    total_incidents: total,
    within_sla_count: withinSla,
    breached_sla_count: breachedSla,
    sla_compliance_pct: total > 0 ? Number(((withinSla / total) * 100).toFixed(1)) : 100,
    mttr_minutes: avgMttr,
    per_severity: perSeverity,
    aging_open_breaches: agingOpen.slice(0, 10),
  };
}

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
  const memoryReportHistory = new Map<string, Array<Record<string, any>>>();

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
    let incidentRows: any[] = [];

    if (supabaseServer && ownerId) {
      const orgId = await resolveActiveOrgId(supabaseServer, ownerId);
      let evQ = supabaseServer.from('network_events').select('id', { count: 'exact', head: true });
      let alQ = supabaseServer.from('alerts').select('severity').limit(200);
      let incQ = supabaseServer
        .from('incidents')
        .select('id, title, severity, status, created_at, updated_at, first_seen_at, last_seen_at')
        .limit(100);
      evQ = applyTenantOrOrgFilter(evQ, ownerId, orgId);
      alQ = applyTenantOrOrgFilter(alQ, ownerId, orgId);
      incQ = applyTenantOrOrgFilter(incQ, ownerId, orgId);
      const [evRes, alRes, incRes] = await Promise.all([evQ, alQ, incQ]);
      totalEvents = evRes.count ?? 0;
      const alRows = Array.isArray(alRes.data) ? alRes.data : [];
      totalAlerts = alRows.length;
      criticalAlerts = alRows.filter((a: any) => String(a.severity).toUpperCase() === 'CRITICAL').length;
      incidentRows = Array.isArray(incRes.data) ? incRes.data : [];
      incidentsCount = incidentRows.length;
    }

    const slaSummary = computeSlaMetrics(incidentRows);
    const summary = `Scheduled ${cadence} SOC digest (${nowIso.slice(0, 10)}): ${totalEvents} events, ${totalAlerts} alerts (${criticalAlerts} critical), ${incidentsCount} incidents, SLA compliance ${slaSummary.sla_compliance_pct}%.`;
    const digestRecord = {
      id: `digest-${Date.now()}`,
      cadence,
      generated_at: nowIso,
      summary,
      totals: { events: totalEvents, alerts: totalAlerts, critical_alerts: criticalAlerts, incidents: incidentsCount },
      sla: slaSummary,
    };
    const histKey = ownerId || 'default';
    const existingHist = memoryReportHistory.get(histKey) || [];
    memoryReportHistory.set(histKey, [digestRecord, ...existingHist].slice(0, 25));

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
      sla_compliance_pct: slaSummary.sla_compliance_pct,
      export_endpoint: '/api/reports/export-pdf',
    });
    return digestRecord;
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

  router.post('/reports/run-now', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const ownerId = req.actor?.userId ?? null;
    const cadence: 'daily' | 'weekly' = req.body?.cadence === 'weekly' ? 'weekly' : 'daily';
    const digest = await runScheduledDigestForOwner(ownerId, cadence);
    return res.json({ ok: true, digest });
  });

  router.get('/reports/history', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), (req: AuthenticatedRequest, res) => {
    const ownerId = req.actor?.userId ?? null;
    const history = memoryReportHistory.get(ownerId || 'default') || [];
    return res.json({ history });
  });

  router.get('/reports/sla', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const ownerId = req.actor?.userId ?? null;
    let incidents: any[] = [];
    if (supabaseServer && ownerId) {
      try {
        const orgId = await resolveActiveOrgId(supabaseServer, ownerId);
        let incQ = supabaseServer
          .from('incidents')
          .select('id, title, severity, status, created_at, updated_at, first_seen_at, last_seen_at')
          .order('created_at', { ascending: false })
          .limit(200);
        incQ = applyTenantOrOrgFilter(incQ, ownerId, orgId);
        const { data } = await incQ;
        if (Array.isArray(data)) incidents = data;
      } catch {
        // Non-fatal
      }
    }
    return res.json({
      generated_at: new Date().toISOString(),
      ...computeSlaMetrics(incidents),
    });
  });

  router.get('/reports/compliance-export', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const ownerId = req.actor?.userId ?? null;
    const format = req.query.format === 'csv' ? 'csv' : 'json';
    let incidents: any[] = [];
    let responseActions: any[] = [];
    let auditRows: any[] = [];
    let suppressionRules: any[] = [];

    if (supabaseServer && ownerId) {
      try {
        const orgId = await resolveActiveOrgId(supabaseServer, ownerId);
        let incQ = supabaseServer.from('incidents').select('id, title, severity, status, source_ip, created_at, updated_at').limit(200);
        let actQ = supabaseServer.from('response_actions').select('id, action, target, status, requested_by, approved_by, timestamp').limit(200);
        let audQ = supabaseServer.from('audit_logs').select('*').order('timestamp', { ascending: true }).limit(500);
        let supQ = supabaseServer.from('alert_suppression_rules').select('id, rule_id, source_ip, reason, expires_at, is_active').limit(100);
        incQ = applyTenantOrOrgFilter(incQ, ownerId, orgId);
        actQ = applyTenantOrOrgFilter(actQ, ownerId, orgId);
        audQ = applyTenantOrOrgFilter(audQ, ownerId, orgId);
        supQ = applyTenantOrOrgFilter(supQ, ownerId, orgId);
        const [incRes, actRes, audRes, supRes] = await Promise.all([incQ, actQ, audQ, supQ]);
        if (Array.isArray(incRes.data)) incidents = incRes.data;
        if (Array.isArray(actRes.data)) responseActions = actRes.data;
        if (Array.isArray(audRes.data)) auditRows = audRes.data;
        if (Array.isArray(supRes.data)) suppressionRules = supRes.data;
      } catch {
        // Non-fatal
      }
    }

    const auditVerification = verifyAuditHashChain(auditRows);
    const sla = computeSlaMetrics(incidents);
    const evidencePackage = {
      generated_at: new Date().toISOString(),
      tenant_id: ownerId || 'local-demo',
      audit_chain_verification: auditVerification,
      sla_compliance: sla,
      incident_count: incidents.length,
      response_action_count: responseActions.length,
      suppression_rule_count: suppressionRules.length,
      incidents,
      response_actions: responseActions,
      suppression_rules: suppressionRules,
    };

    if (format === 'csv') {
      const esc = (v: unknown) => {
        const s = String(v ?? '');
        const neutralized = /^[=+\-@\t\r]/.test(s) ? `'${s}` : s;
        return `"${neutralized.replace(/"/g, '""')}"`;
      };
      const lines = [
        'record_type,id,title_or_action,severity_or_status,target_or_ip,timestamp',
        ...incidents.map((i) => ['INCIDENT', i.id, i.title, `${i.severity}/${i.status}`, i.source_ip, i.created_at].map(esc).join(',')),
        ...responseActions.map((a) => ['RESPONSE_ACTION', a.id, a.action, a.status, a.target, a.timestamp].map(esc).join(',')),
        ...auditRows.map((l) => ['AUDIT_LOG', l.id, l.action, l.user, l.entity || '', l.timestamp].map(esc).join(',')),
      ];
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="cyberorbit-compliance-evidence.csv"');
      return res.send(lines.join('\n'));
    }

    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="cyberorbit-compliance-evidence.json"');
    return res.json(evidencePackage);
  });

  return router;
}
