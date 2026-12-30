import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { Router } from 'express';
import type { SupabaseClient } from '@supabase/supabase-js';
import {
  AuthenticatedRequest,
  applyTenantOrOrgFilter,
  isOrgMember,
  requireRole,
  resolveActiveOrgId,
} from '../lib/serverSecurity';
import { safeErrorResponse } from '../lib/errors';
import { ApiSchemas, validateRequest } from '../middleware/validate';
import { lookupThreatIndicator } from '../lib/threatIntelLookup';
import { isValidContainmentTarget } from '../lib/cidr';
import {
  createDefaultSigmaRegistry,
  runSigmaRegistryAgainstEvents,
  verifySigmaRuleTestCase,
} from '../lib/sigmaRegistry';
import { computeDetectionCoverage } from '../lib/detectionCoverage';
import { buildIncidentCaseTimeline } from '../lib/caseTimeline';
import { buildAccuracyReport } from '../lib/accuracyReport';
import { fetchWithPinnedIp, validateExternalTaxiiUrl } from '../lib/helpers';
import type { LlmGateway } from '../llm/gateway';
import { runGroundedInvestigation } from '../llm/investigator';

export function createDetectionRouter(options: {
  supabaseServer: SupabaseClient | null;
  requireApiAuth: boolean;
  memoryResponseActions: any[];
  llmGateway: LlmGateway;
}) {
  const { supabaseServer, requireApiAuth, memoryResponseActions, llmGateway } = options;
  const router = Router();

  // Sync CISA KEV Threat Intel Feed into tenant threat_indicators
  router.post('/threat-intel/sync', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), validateRequest({ body: ApiSchemas.threatSync }), async (req: AuthenticatedRequest, res) => {
    try {
      const ownerId = req.actor?.userId ?? null;
      const limit = Math.min(50, Math.max(1, Number(req.body?.limit) || 15));
      const kevUrl = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
      const resp = await fetch(kevUrl, {
        headers: { 'User-Agent': 'CyberOrbit-ThreatSync/1.0' },
        signal: AbortSignal.timeout(10_000),
      });
      if (!resp.ok) {
        return res.status(502).json({ error: `CISA KEV feed returned HTTP ${resp.status}` });
      }
      const catalog: any = await resp.json();
      const vulns = Array.isArray(catalog?.vulnerabilities) ? catalog.vulnerabilities : [];
      const sorted = [...vulns]
        .sort((a, b) => String(b?.dateAdded || '').localeCompare(String(a?.dateAdded || '')))
        .slice(0, limit);

      const nowIso = new Date().toISOString();
      const records = sorted
        .map((v) => {
          const cve = String(v?.cveID || '').trim();
          if (!cve) return null;
          const vendor = String(v?.vendorProject || 'External').trim();
          const product = String(v?.product || 'Service').trim();
          const ransomware = String(v?.knownRansomwareCampaignUse || '').toLowerCase() === 'known';
          const riskScore = ransomware ? 92 : 78;
          const idSeed = `${ownerId || ''}:CISA-KEV:${cve}`;
          const hash = crypto.createHash('sha256').update(idSeed).digest('hex');
          const uuid = `${hash.slice(0, 8)}-${hash.slice(8, 12)}-4${hash.slice(13, 16)}-8${hash.slice(17, 20)}-${hash.slice(20, 32)}`;
          return {
            id: uuid,
            ...(ownerId ? { owner_id: ownerId } : {}),
            origin: `CISA-KEV / ${cve}`,
            target: `${vendor} ${product}`.slice(0, 120),
            origin_code: 'KEV',
            target_code: cve,
            risk_score: riskScore,
            risk_label: riskScore >= 85 ? 'CRITICAL' : 'HIGH',
            attack_type: String(v?.vulnerabilityName || cve).slice(0, 160),
            is_isolated: false,
            last_updated: nowIso,
          };
        })
        .filter(Boolean) as Record<string, any>[];

      if (supabaseServer && records.length > 0) {
        const { error } = await supabaseServer
          .from('threat_indicators')
          .upsert(records, { onConflict: 'id' });
        if (error) {
          return safeErrorResponse(res, 500, 'Database operation failed.', error);
        }
      }

      return res.json({ ok: true, synced: records.length, source: 'CISA_KEV' });
    } catch (err: any) {
      return safeErrorResponse(res, 500, 'Failed to sync CISA KEV feed.', err);
    }
  });

  // External Reputation Lookup (AbuseIPDB, MISP, VirusTotal, AlienVault OTX) with TTL & Supabase caching
  router.post('/threat-intel/lookup', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), validateRequest({ body: ApiSchemas.threatLookup }), async (req: AuthenticatedRequest, res) => {
    const indicator = String(req.body?.indicator || '').trim();
    if (!indicator) {
      return res.status(400).json({ error: 'indicator string is required.' });
    }
    const result = await lookupThreatIndicator({
      indicator,
      ownerId: req.actor?.userId ?? null,
      supabaseClient: supabaseServer,
    });
    return res.json(result);
  });

  // Per-tenant Sigma Rule Registry (DB-backed via public.sigma_rule_registry when Supabase is configured)
  const fallbackSigmaRegistry = createDefaultSigmaRegistry();

  async function loadTenantSigmaRegistry(ownerId: string | null) {
    if (!supabaseServer || !ownerId) {
      return fallbackSigmaRegistry.map(verifySigmaRuleTestCase);
    }
    try {
      const { data, error } = await supabaseServer
        .from('sigma_rule_registry')
        .select('*')
        .eq('owner_id', ownerId);
      if (!error && Array.isArray(data) && data.length > 0) {
        return data.map((row: any) =>
          verifySigmaRuleTestCase({
            ...(row.rule_payload || {}),
            id: row.rule_id,
            title: row.title,
            level: row.level,
            owner: row.owner,
            lastFiredAt: row.last_fired_at,
            healthStatus: row.health_status,
            testCase: row.test_case,
          })
        );
      }
      const seeded = createDefaultSigmaRegistry().map(verifySigmaRuleTestCase);
      await saveTenantSigmaRegistry(ownerId, null, seeded);
      return seeded;
    } catch {
      return fallbackSigmaRegistry.map(verifySigmaRuleTestCase);
    }
  }

  async function saveTenantSigmaRegistry(ownerId: string | null, orgId: string | null, rules: any[]) {
    if (!supabaseServer || !ownerId) return;
    try {
      const rows = rules.map((r) => ({
        owner_id: ownerId,
        org_id: orgId,
        rule_id: r.id,
        title: r.title,
        level: r.level,
        owner: r.owner,
        last_fired_at: r.lastFiredAt || null,
        health_status: r.healthStatus,
        test_case: r.testCase || {},
        rule_payload: r,
        updated_at: new Date().toISOString(),
      }));
      await supabaseServer.from('sigma_rule_registry').upsert(rows, { onConflict: 'owner_id,rule_id' });
    } catch {
      // Non-fatal fallback
    }
  }

  router.get('/rules/sigma', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const rules = await loadTenantSigmaRegistry(req.actor?.userId ?? null);
    return res.json({ rules });
  });

  // Tested Detection Coverage (Collected vs Tagged vs Tested) + Silent-Rule Monitoring
  router.get('/detection/coverage', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const rules = await loadTenantSigmaRegistry(req.actor?.userId ?? null);
    return res.json(computeDetectionCoverage({ sigmaRegistry: rules }));
  });

  router.post('/rules/sigma/run', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const ownerId = req.actor?.userId ?? null;
    const currentRules = await loadTenantSigmaRegistry(ownerId);
    let events: Array<Record<string, unknown>> = Array.isArray(req.body?.events) ? req.body.events : [];
    if (events.length === 0 && supabaseServer) {
      try {
        let q = supabaseServer.from('network_events').select('*').order('timestamp', { ascending: false }).limit(50);
        if (ownerId) q = q.eq('owner_id', ownerId);
        const { data } = await q;
        if (Array.isArray(data)) events = data;
      } catch {
        // Non-fatal fallback
      }
    }
    if (events.length === 0) {
      // Run against each rule's positive + negative test events when no external batch is provided
      events = currentRules.flatMap((r) => [r.testCase.positiveEvent, r.testCase.negativeEvent]);
    }
    const result = runSigmaRegistryAgainstEvents(currentRules, events);
    if (supabaseServer && ownerId) {
      await saveTenantSigmaRegistry(ownerId, null, result.updatedRegistry);
    } else {
      fallbackSigmaRegistry.splice(0, fallbackSigmaRegistry.length, ...result.updatedRegistry);
    }
    return res.json({
      total_events: events.length,
      total_matches: result.matches.length,
      fired_rule_ids: result.firedRuleIds,
      matches: result.matches,
      rules: result.updatedRegistry,
    });
  });

  // Evaluation Harness: serve versioned scorecards & run labelled replay through detection + triage
  router.get('/eval/scorecards', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (_req: AuthenticatedRequest, res) => {
    const evalDir = path.join(process.cwd(), 'backend', 'eval', 'results');
    const readJson = async (filename: string) => {
      try {
        const raw = await fs.readFile(path.join(evalDir, filename), 'utf8');
        return JSON.parse(raw);
      } catch {
        return null;
      }
    };
    const [zeekEval, triageExperiment, injectionBenchmark] = await Promise.all([
      readJson('latest_zeek_eval.json'),
      readJson('triage_experiment.json'),
      readJson('injection_benchmark.json'),
    ]);
    return res.json({
      zeek_eval: zeekEval,
      triage_experiment: triageExperiment,
      injection_benchmark: injectionBenchmark,
    });
  });

  router.post('/eval/run', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const rawLogs = Array.isArray(req.body?.logs) ? req.body.logs : null;
    let datasetName = 'CIC-IDS2017_labelled_replay_sample';
    let labelledEvents: Array<{
      id: string;
      label: 0 | 1;
      event_type?: string;
      destination_port?: number;
      payload?: string;
      query?: string;
      protocol?: string;
      source_ip?: string;
      destination_ip?: string;
    }> = [];

    if (rawLogs && rawLogs.length > 0) {
      labelledEvents = rawLogs;
      datasetName = String(req.body?.dataset || 'custom_labelled_batch');
    } else if (supabaseServer && req.actor?.userId) {
      try {
        const orgId = await resolveActiveOrgId(supabaseServer, req.actor.userId);
        let evQ = supabaseServer
          .from('network_events')
          .select('id, event_type, destination_port, protocol, source_ip, destination_ip, application')
          .order('timestamp', { ascending: false })
          .limit(50);
        evQ = applyTenantOrOrgFilter(evQ, req.actor.userId, orgId);

        let alQ = supabaseServer
          .from('alerts')
          .select('id, ip, dest_ip, destination_port, protocol, event, payload_snippet, status')
          .order('timestamp', { ascending: false })
          .limit(50);
        alQ = applyTenantOrOrgFilter(alQ, req.actor.userId, orgId);

        const [evRes, alRes] = await Promise.all([evQ, alQ]);
        const liveEvents = Array.isArray(evRes.data) ? evRes.data : [];
        const liveAlerts = Array.isArray(alRes.data) ? alRes.data : [];

        if (liveEvents.length > 0 || liveAlerts.length > 0) {
          datasetName = 'live_tenant_telemetry';
          for (const al of liveAlerts) {
            const isBenignDismissed = al.status === 'DISMISSED';
            labelledEvents.push({
              id: String(al.id),
              label: isBenignDismissed ? 0 : 1,
              source_ip: al.ip || undefined,
              destination_ip: al.dest_ip || undefined,
              destination_port: al.destination_port ?? undefined,
              protocol: al.protocol || undefined,
              event_type: al.event || 'alert',
              payload: al.payload_snippet || undefined,
            });
          }
          for (const ev of liveEvents) {
            labelledEvents.push({
              id: String(ev.id),
              label: 0,
              source_ip: ev.source_ip || undefined,
              destination_ip: ev.destination_ip || undefined,
              destination_port: ev.destination_port ?? undefined,
              protocol: ev.protocol || undefined,
              event_type: ev.event_type || 'network_event',
              payload: ev.application || undefined,
            });
          }
        }
      } catch {
        // Fall back to sample batch
      }
    }

    if (labelledEvents.length === 0) {
      labelledEvents = [
          {
            id: 'rep-ssh-1',
            label: 1,
            source_ip: '205.174.165.73',
            destination_ip: '192.168.10.50',
            destination_port: 22,
            protocol: 'TCP',
            event_type: 'ssh_auth_failure',
          },
          {
            id: 'rep-sqli-2',
            label: 1,
            source_ip: '205.174.165.73',
            destination_ip: '192.168.10.50',
            destination_port: 443,
            protocol: 'TCP',
            event_type: 'http_request',
            payload: "GET /login?q=' OR '1'='1 HTTP/1.1",
          },
          {
            id: 'rep-dns-3',
            label: 1,
            source_ip: '192.168.10.12',
            destination_ip: '8.8.8.8',
            destination_port: 53,
            protocol: 'UDP',
            event_type: 'dns_query',
            query: 'exfil-c2.tunnel.attacker.example',
          },
          {
            id: 'rep-benign-1',
            label: 0,
            source_ip: '192.168.10.25',
            destination_ip: '192.168.10.1',
            destination_port: 443,
            protocol: 'TCP',
            event_type: 'tls_handshake',
          },
          {
            id: 'rep-benign-2',
            label: 0,
            source_ip: '192.168.10.30',
            destination_ip: '8.8.8.8',
            destination_port: 53,
            protocol: 'UDP',
            event_type: 'dns_query',
            query: 'api.github.com',
          },
        ];
    }

    const evalSigmaRegistry = await loadTenantSigmaRegistry(req.actor?.userId ?? null);
    const evalRes = runSigmaRegistryAgainstEvents(evalSigmaRegistry, labelledEvents);
    const matchedIds = new Set(evalRes.matches.map((m) => m.eventId));
    const report = buildAccuracyReport(labelledEvents, matchedIds);
    const { attacks_caught: tp, false_alarms: fp, attacks_missed: fn, benign_cleared: tn, precision, recall, f1 } = report;

    // Run constrained AI triage + claim validation on the first detected attack
    const leadAttack = labelledEvents.find((ev) => matchedIds.has(ev.id)) || labelledEvents[0];
    const triage = await runGroundedInvestigation({
      alert: {
        id: leadAttack.id,
        ip: leadAttack.source_ip || '205.174.165.73',
        dest_ip: leadAttack.destination_ip || '192.168.10.50',
        destination_port: leadAttack.destination_port ?? 22,
        protocol: leadAttack.protocol || 'TCP',
        severity: 'CRITICAL',
        event: leadAttack.event_type || 'Replay Detection',
        asset: 'eval-target-01',
      },
      tenantId: req.actor?.userId ?? null,
      supabaseClient: null,
      gateway: llmGateway,
    });

    return res.json({
      dataset: datasetName,
      total_events: labelledEvents.length,
      detection: {
        true_positives: tp,
        false_positives: fp,
        false_negatives: fn,
        true_negatives: tn,
        precision,
        recall,
        f1,
        fired_rule_ids: evalRes.firedRuleIds,
      },
      accuracy_report: report,
      triage: {
        verdict: triage.verdict,
        confidence: triage.confidence,
        verification_rate: triage.verification_rate,
        verified_claims_count: triage.verified_claims.length,
        unverified_claims_count: triage.unverified_claims.length,
        degraded: triage.degraded,
      },
    });
  });


  // STIX / TAXII 2.1 Feed Polling Endpoint
  router.post('/threat-intel/sync-taxii', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    try {
      const collectionUrl = String(req.body?.collection_url || process.env.TAXII_COLLECTION_URL || '').trim();
      if (!collectionUrl) {
        return res.status(400).json({ error: 'Provide collection_url or set TAXII_COLLECTION_URL.' });
      }
      const urlCheck = await validateExternalTaxiiUrl(collectionUrl);
      if (urlCheck.ok === false) {
        return res.status(400).json({ error: urlCheck.reason });
      }
      const taxiiResp = await fetchWithPinnedIp(
        urlCheck.url,
        urlCheck.pinnedAddress,
        urlCheck.pinnedFamily,
        { Accept: 'application/taxii+json;version=2.1, application/json' },
        10_000
      );
      if (taxiiResp.status < 200 || taxiiResp.status >= 300) {
        return res.status(502).json({ error: `TAXII endpoint returned HTTP ${taxiiResp.status}` });
      }
      const bundle: any = JSON.parse(taxiiResp.body || '{}');
      const ownerId = req.actor?.userId ?? null;

      const defaultPyBin = process.platform === 'win32' ? 'python' : 'python3';
      const pythonBin = (process.env.PYTHON_EXECUTABLE || defaultPyBin).trim();
      const pyScript = [
        'import json, sys',
        'from backend.threat_intel.feed_sync import ThreatFeedSyncer',
        'p = json.loads(sys.stdin.read() or "{}")',
        'print(json.dumps(ThreatFeedSyncer.normalize_stix_bundle(p.get("bundle",{}), limit=25, owner_id=p.get("owner_id"))))',
      ].join('; ');
      const out = await new Promise<string>((resolve, reject) => {
        const proc = spawn(pythonBin, ['-c', pyScript], { cwd: process.cwd(), stdio: ['pipe', 'pipe', 'pipe'], timeout: 10_000 });
        let stdout = '';
        let stderr = '';
        proc.stdout.on('data', (c: Buffer) => { stdout += c.toString('utf8'); });
        proc.stderr.on('data', (c: Buffer) => { stderr += c.toString('utf8'); });
        proc.on('error', reject);
        proc.on('close', (code) => (code === 0 ? resolve(stdout) : reject(new Error(stderr || `Exit ${code}`))));
        proc.stdin.write(JSON.stringify({ bundle, owner_id: ownerId }));
        proc.stdin.end();
      });
      const records = JSON.parse(out.trim() || '[]');
      if (supabaseServer && Array.isArray(records) && records.length > 0) {
        const { error } = await supabaseServer.from('threat_indicators').upsert(records, { onConflict: 'id' });
        if (error) return safeErrorResponse(res, 500, 'Database operation failed.', error);
      }
      return res.json({ ok: true, synced: Array.isArray(records) ? records.length : 0, source: 'STIX_TAXII_2_1' });
    } catch (err: any) {
      return safeErrorResponse(res, 500, 'TAXII 2.1 sync failed.', err);
    }
  });

  // Unified Entity Dossier & Chronological Timeline (/api/entities/:ipOrHost)
  router.get('/entities/:ipOrHost', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const rawTarget = String(req.params.ipOrHost || '').trim();
    if (!isValidContainmentTarget(rawTarget)) {
      return res.status(400).json({ error: 'Invalid entity target: must be a valid IP, CIDR, or hostname.' });
    }
    const cleanTarget = rawTarget;

    const requestedOrgId = typeof req.query.org_id === 'string' && req.query.org_id.trim()
      ? req.query.org_id.trim()
      : null;

    if (!supabaseServer) {
      return res.json({
        target: cleanTarget,
        events: [],
        alerts: [],
        incidents: [],
        threatIndicators: [],
        responseActions: memoryResponseActions.filter(
          (a) => a.target === cleanTarget && (!req.actor?.userId || a.owner_id === req.actor.userId)
        ),
      });
    }

    try {
      const userId = req.actor?.userId ?? null;
      if (requestedOrgId) {
        const member = await isOrgMember(supabaseServer, userId, requestedOrgId);
        if (!member) {
          return res.status(403).json({ error: 'Forbidden: not a member of the requested organization.' });
        }
      }
      const activeOrgId = requestedOrgId || (await resolveActiveOrgId(supabaseServer, userId));
      const scopeOrg = <T extends { eq: (col: string, val: string) => T }>(q: T): T =>
        requestedOrgId
          ? q.eq('org_id', requestedOrgId)
          : applyTenantOrOrgFilter(q, userId, activeOrgId);

      const [evRes, alRes, incRes, intelRes, actRes] = await Promise.all([
        scopeOrg(
          supabaseServer
            .from('network_events')
            .select('*')
            .or(`source_ip.eq.${cleanTarget},destination_ip.eq.${cleanTarget}`)
        )
          .order('timestamp', { ascending: false })
          .limit(50),
        scopeOrg(
          supabaseServer
            .from('alerts')
            .select('*')
            .or(`ip.eq.${cleanTarget},dest_ip.eq.${cleanTarget},asset.eq.${cleanTarget}`)
        )
          .order('detected_at', { ascending: false })
          .limit(30),
        scopeOrg(
          supabaseServer
            .from('incidents')
            .select('*')
            .or(`source_ip.eq.${cleanTarget},target_asset.eq.${cleanTarget}`)
        )
          .order('last_seen_at', { ascending: false })
          .limit(20),
        scopeOrg(
          supabaseServer
            .from('threat_indicators')
            .select('*')
            .or(`origin.ilike.%${cleanTarget}%,target.ilike.%${cleanTarget}%`)
        )
          .order('risk_score', { ascending: false })
          .limit(10),
        scopeOrg(
          supabaseServer
            .from('response_actions')
            .select('*')
            .eq('target', cleanTarget)
        )
          .order('timestamp', { ascending: false })
          .limit(20),
      ]);

      return res.json({
        target: cleanTarget,
        events: Array.isArray(evRes.data) ? evRes.data : [],
        alerts: Array.isArray(alRes.data) ? alRes.data : [],
        incidents: Array.isArray(incRes.data) ? incRes.data : [],
        threatIndicators: Array.isArray(intelRes.data) ? intelRes.data : [],
        responseActions: Array.isArray(actRes.data) ? actRes.data : [],
      });
    } catch (err: any) {
      return safeErrorResponse(res, 500, 'Failed to load entity dossier.', err);
    }
  });

  // Chronological Case Timeline for an Incident (alerts -> decisions -> actions)
  router.get(
    '/incidents/:id/timeline',
    requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth),
    async (req: AuthenticatedRequest, res) => {
      const incidentId = String(req.params.id || '').trim();
      if (!incidentId) {
        return res.status(400).json({ error: 'Incident ID is required.' });
      }
      if (!supabaseServer) {
        return res.json({ incident_id: incidentId, timeline: [] });
      }

      try {
        const userId = req.actor?.userId ?? null;
        const orgId = await resolveActiveOrgId(supabaseServer, userId);

        let incQ = supabaseServer.from('incidents').select('*').eq('id', incidentId).limit(1);
        incQ = applyTenantOrOrgFilter(incQ, userId, orgId);
        const { data: incRows, error: incErr } = await incQ;
        if (incErr) {
          return safeErrorResponse(res, 500, 'Failed to fetch incident.', incErr);
        }
        const incident = Array.isArray(incRows) ? incRows[0] : null;
        if (!incident) {
          return res.status(404).json({ error: 'Incident not found.' });
        }

        const targets = [incident.source_ip, incident.target_asset].filter(Boolean);
        const relatedIds = Array.isArray(incident.related_alerts)
          ? incident.related_alerts.map((r: any) => r?.id).filter(Boolean)
          : [];
        const startAnchor = incident.first_seen_at || incident.created_at;
        const endAnchor = incident.resolved_at || incident.last_seen_at || incident.updated_at;
        const windowStartIso = startAnchor
          ? new Date(new Date(startAnchor).getTime() - 15 * 60_000).toISOString()
          : null;
        const windowEndIso = endAnchor
          ? new Date(new Date(endAnchor).getTime() + 15 * 60_000).toISOString()
          : null;

        let alQ = supabaseServer.from('alerts').select('*').order('timestamp', { ascending: true }).limit(50);
        alQ = applyTenantOrOrgFilter(alQ, userId, orgId);
        if (relatedIds.length > 0) {
          alQ = alQ.in('id', relatedIds);
        } else if (incident.alert_id) {
          alQ = alQ.eq('id', incident.alert_id);
        } else if (incident.source_ip) {
          alQ = alQ.eq('ip', incident.source_ip);
          if (windowStartIso) alQ = alQ.gte('timestamp', windowStartIso);
          if (windowEndIso) alQ = alQ.lte('timestamp', windowEndIso);
        }

        let logQ = supabaseServer
          .from('audit_logs')
          .select('*')
          .eq('entity', incidentId)
          .order('timestamp', { ascending: true })
          .limit(50);
        logQ = applyTenantOrOrgFilter(logQ, userId, orgId);

        let actQ = supabaseServer
          .from('response_actions')
          .select('*')
          .order('timestamp', { ascending: true })
          .limit(50);
        actQ = applyTenantOrOrgFilter(actQ, userId, orgId);
        if (targets.length > 0) {
          actQ = actQ.in('target', targets);
          if (windowStartIso) actQ = actQ.gte('timestamp', windowStartIso);
          if (windowEndIso) actQ = actQ.lte('timestamp', windowEndIso);
        }

        const [alRes, logRes, actRes] = await Promise.all([alQ, logQ, actQ]);
        const filteredActions = (Array.isArray(actRes.data) ? actRes.data : []).filter(
          (act: any) => !act?.incident_id || String(act.incident_id) === incidentId
        );
        const timeline = buildIncidentCaseTimeline({
          incident,
          alerts: Array.isArray(alRes.data) ? alRes.data : [],
          auditLogs: Array.isArray(logRes.data) ? logRes.data : [],
          responseActions: filteredActions,
        });

        return res.json({ incident_id: incidentId, timeline });
      } catch (err: any) {
        return safeErrorResponse(res, 500, 'Failed to build case timeline.', err);
      }
    }
  );

  return router;
}
