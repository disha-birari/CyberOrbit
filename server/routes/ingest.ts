import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { Router } from 'express';
import type { GoogleGenAI } from '@google/genai';
import type { SupabaseClient } from '@supabase/supabase-js';
import {
  AuthenticatedRequest,
  applyTenantOrOrgFilter,
  issueSseStreamTicket,
  requireRole,
  resolveActiveOrgId,
  resolveIngestOwnerId,
  stampTenantOwner,
} from '../lib/serverSecurity';
import { parsePcapBuffer } from '../lib/pcapParser';
import { safeErrorResponse } from '../lib/errors';
import { ApiSchemas, validateRequest } from '../middleware/validate';
import { MAX_PCAP_UPLOAD_BYTES, tenantScopedUuid } from '../lib/helpers';
import { applySuppressionRules, type SuppressionRule } from '../lib/suppression';
import { raiseForAsset, type AssetRecord } from '../lib/assetPriority';
import { RealtimeNetworkAnomalyDetector } from '../lib/networkAnomalyDetector';

/** Apply the same tenant scoping to alert references as to the alerts themselves. */
function scopeAlertRefs(ownerId: string | null | undefined, inc: Record<string, any>) {
  const scope = (id: unknown) => tenantScopedUuid(ownerId, id, String(id));
  return {
    ...(Array.isArray(inc.related_alerts)
      ? { related_alerts: inc.related_alerts.map((r: any) => (r?.id ? { ...r, id: scope(r.id) } : r)) }
      : {}),
    ...(inc.alert_id ? { alert_id: scope(inc.alert_id) } : {}),
  };
}

export function createIngestRouter(options: {
  supabaseServer: SupabaseClient | null;
  requireApiAuth: boolean;
  ai: GoogleGenAI | null;
  geminiModel: string;
  parseGeminiJson: (rawText: string) => any;
  publishStreamAlerts: (rows: any[]) => void;
  recentStreamAlerts: any[];
  alertStreamEmitter: EventEmitter;
  canStreamAlertToSubscriber: (alertRow: any, subscriberUserId: string | null, subscriberOrgId: string | null) => boolean;
  loadActiveSuppressionRules: (ownerId?: string | null, orgId?: string | null) => Promise<SuppressionRule[]>;
}) {
  const {
    supabaseServer,
    requireApiAuth,
    ai,
    geminiModel,
    parseGeminiJson,
    publishStreamAlerts,
    recentStreamAlerts,
    alertStreamEmitter,
    canStreamAlertToSubscriber,
    loadActiveSuppressionRules,
  } = options;
  const router = Router();
  const memoryNetworkEvents: any[] = [];
  const networkAnomalyDetector = new RealtimeNetworkAnomalyDetector();

  const loadTeamAssets = async (ownerId?: string | null, orgId?: string | null): Promise<AssetRecord[]> => {
    if (!supabaseServer) return [];
    try {
      let query = supabaseServer
        .from('assets')
        .select('id, org_id, owner_id, ip, hostname, owner, importance')
        .limit(500);
      query = applyTenantOrOrgFilter(query, ownerId ?? null, orgId ?? null);
      const { data, error } = await query;
      if (error || !Array.isArray(data)) return [];
      return data as AssetRecord[];
    } catch {
      return [];
    }
  };

  // Synthetic Attack Generator Endpoint (supports single alert or 4-stage kill-chain campaign)
  router.post('/simulate-attack', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), validateRequest({ body: ApiSchemas.simulateAttack }), async (req: AuthenticatedRequest, res) => {
    try {
      const ownerId = req.actor?.userId ?? null;
      const resolvedOrgId =
        supabaseServer && ownerId ? await resolveActiveOrgId(supabaseServer, ownerId) : null;
      const buildSimulatedAlert = (
        anomaly: Record<string, any>,
        idx: number,
        extra: { scenarioName?: string; mitreId?: string; tactic?: string; campaignId?: string } = {}
      ) => {
        const now = new Date().toISOString();
        const seed = `simulate|${ownerId || ''}|${extra.campaignId || now}|${idx}|${anomaly.event || ''}`;
        const row: Record<string, any> = {
          id: tenantScopedUuid(ownerId, undefined, seed),
          ...(resolvedOrgId ? { org_id: resolvedOrgId } : {}),
          severity: String(anomaly.severity || 'HIGH').toUpperCase(),
          event: String(anomaly.event || extra.scenarioName || 'Simulated Security Alert'),
          ip: String(anomaly.ip || '198.51.100.42'),
          asset: String(anomaly.asset || 'edge-api-01'),
          attack_vector: extra.mitreId
            ? `${extra.mitreId}${extra.tactic ? ` (${extra.tactic})` : ''}`
            : String(extra.scenarioName || 'Simulated Attack'),
          status: 'UNREVIEWED',
          confidence: Number(anomaly.confidence ?? 90),
          payload_snippet: String(anomaly.payloadSnippet || '').slice(0, 400),
          mitigation_rule: anomaly.mitigationRule ? String(anomaly.mitigationRule) : undefined,
          source: 'simulate-attack',
          timestamp: now,
          detected_at: now,
        };
        return ownerId ? stampTenantOwner([row], ownerId)[0] : row;
      };

      const mode = req.body?.mode === 'kill_chain' ? 'kill_chain' : 'single';
      if (mode === 'kill_chain') {
        const campaignId = `camp-${Date.now()}`;
        const attackerIp = '198.51.100.42'; // RFC 5737 TEST-NET-2 simulated address
        const stages = [
          {
            stage: 1,
            tactic: 'Reconnaissance',
            mitre_id: 'T1046',
            delayMs: 0,
            scenarioName: 'Stage 1: External Port Scan',
            vector: { origin: 'FRA / DE', target: 'BOM / IN', riskScore: 52 },
            anomaly: {
              severity: 'MEDIUM' as const,
              event: 'SYN Port Scan Across Edge Ports (22, 80, 443, 5432)',
              ip: attackerIp,
              asset: 'edge-api-01',
              payloadSnippet: `Nmap SYN Stealth Scan -> ${attackerIp} probing 10.0.1.10:22,80,443,5432`,
              confidence: 86,
              mitigationRule: 'Rate-limit SYN packets from scanner ASN',
            },
          },
          {
            stage: 2,
            tactic: 'Credential Access',
            mitre_id: 'T1110',
            delayMs: 1500,
            scenarioName: 'Stage 2: Credential Stuffing',
            vector: { origin: 'FRA / DE', target: 'BOM / IN', riskScore: 74 },
            anomaly: {
              severity: 'HIGH' as const,
              event: 'Automated Credential Stuffing Brute Force',
              ip: attackerIp,
              asset: 'auth-gateway-01',
              payloadSnippet: 'POST /v1/auth/login HTTP/2.0 (420 failed logins/min, rotating User-Agent)',
              confidence: 92,
              mitigationRule: 'Enforce adaptive MFA & temporary IP throttle on auth-gateway-01',
            },
          },
          {
            stage: 3,
            tactic: 'Initial Access',
            mitre_id: 'T1190',
            delayMs: 3000,
            scenarioName: 'Stage 3: SQLi Probe',
            vector: { origin: 'FRA / DE', target: 'BOM / IN', riskScore: 86 },
            anomaly: {
              severity: 'HIGH' as const,
              event: 'SQL Injection Union-Select Probe on API Gateway',
              ip: attackerIp,
              asset: 'edge-api-01',
              payloadSnippet: "GET /api/v2/users?id=1' UNION SELECT username,password_hash FROM users--",
              confidence: 95,
              mitigationRule: 'Block SQLi signature & isolate compromised session token',
            },
          },
          {
            stage: 4,
            tactic: 'Exfiltration',
            mitre_id: 'T1041',
            delayMs: 4500,
            scenarioName: 'Stage 4: Data Exfiltration',
            vector: { origin: 'FRA / DE', target: 'BOM / IN', riskScore: 96 },
            anomaly: {
              severity: 'CRITICAL' as const,
              event: 'Anomalous Outbound Bulk Transfer from Primary DB',
              ip: attackerIp,
              asset: 'db-cluster-primary',
              payloadSnippet: '184.6 MB outbound TLS stream db-cluster-primary:5432 -> external C2',
              confidence: 98,
              mitigationRule: 'BLOCK_IP external C2 & ISOLATE_HOST db-cluster-primary',
            },
          },
        ];
        publishStreamAlerts(
          stages.map((s, idx) =>
            buildSimulatedAlert(s.anomaly, idx, {
              scenarioName: s.scenarioName,
              mitreId: s.mitre_id,
              tactic: s.tactic,
              campaignId,
            })
          )
        );
        return res.json({
          mode: 'kill_chain',
          campaign_id: campaignId,
          attacker_ip: attackerIp,
          stages,
          scenarioName: '4-Stage Correlated Kill-Chain Campaign',
          vector: stages[3].vector,
          anomaly: stages[3].anomaly,
        });
      }

      if (!ai) {
        return safeErrorResponse(res, 503, 'Simulation generator unavailable.');
      }

      const prompt = `Generate a realistic synthetic cybersecurity attack scenario for a SOC Command dashboard simulation.
Return a JSON object with:
1. scenarioName (string, e.g. "Credential Stuffing Campaign on Auth Cluster")
2. vector: { origin: "CITY / CC", target: "CITY / CC", riskScore: number (50-98) }
3. anomaly: {
     severity: "CRITICAL" | "HIGH" | "MEDIUM",
     event: string,
     ip: string (IPv4),
     asset: string,
     payloadSnippet: string,
     confidence: number (80-99),
     mitigationRule: string
   }`;

      const response = await ai.models.generateContent({
        model: geminiModel,
        contents: prompt,
        config: {
          responseMimeType: 'application/json',
          temperature: 0.9,
        },
      });

      const text = response.text || '{}';
      const data = parseGeminiJson(text);
      if (data?.anomaly && typeof data.anomaly === 'object') {
        publishStreamAlerts([
          buildSimulatedAlert(data.anomaly, 0, { scenarioName: data.scenarioName }),
        ]);
      }
      res.json(data);
    } catch (err: any) {
      return safeErrorResponse(res, 503, 'Simulation generator unavailable.', err);
    }
  });

  // Per-User Telemetry Ingestion Endpoint (accepts Bearer JWT or X-Collector-Token)
  router.post('/ingest/telemetry', validateRequest({ body: ApiSchemas.ingestTelemetry }), async (req: AuthenticatedRequest, res) => {
    try {
      const tokenHeader = req.headers['x-collector-token'];
      const collectorToken = Array.isArray(tokenHeader) ? tokenHeader[0] : tokenHeader;

      const ownerCheck = await resolveIngestOwnerId({
        supabaseClient: supabaseServer,
        actor: req.actor,
        collectorToken,
      });

      if (ownerCheck.ok === false) {
        if (!supabaseServer && process.env.ALLOW_UNAUTH_LOCAL_DEV === 'true' && !collectorToken) {
          // Local dev SSE-only mode without Supabase
        } else {
          return res.status(ownerCheck.status).json({ error: ownerCheck.error });
        }
      }
      const resolvedOwnerId = ownerCheck.ok ? ownerCheck.ownerId : null;
      const resolvedOrgId =
        supabaseServer && resolvedOwnerId ? await resolveActiveOrgId(supabaseServer, resolvedOwnerId) : null;

      const { alerts = [], network_events = [], traffic_metrics = [], incidents = [] } = req.body || {};
      const counts = { alerts: 0, network_events: 0, traffic_metrics: 0, incidents: 0 };

      const ensureDeterministicAlert = (a: Record<string, any>) => {
        const { org_id: _spoofedOrgId, ...safeAlert } = a;
        const seed = `${resolvedOwnerId || ''}|${safeAlert.timestamp || ''}|${safeAlert.ip || ''}|${safeAlert.rule_id || ''}|${safeAlert.event || ''}|${safeAlert.payload_snippet || ''}`;
        const hash = crypto.createHash('sha256').update(seed).digest('hex').slice(0, 32);
        return {
          ...safeAlert,
          id: tenantScopedUuid(resolvedOwnerId, safeAlert.id, seed),
          event_hash: String(safeAlert.event_hash || hash),
          org_id: resolvedOrgId ?? null,
        };
      };

      const ensureDeterministicEvent = (ev: Record<string, any>) => {
        const { org_id: _spoofedOrgId, ...safeEvent } = ev;
        const seed = `${resolvedOwnerId || ''}|${safeEvent.timestamp || ''}|${safeEvent.source_ip || ''}|${safeEvent.destination_ip || ''}|${safeEvent.destination_port || ''}|${safeEvent.protocol || ''}|${safeEvent.event_type || ''}`;
        const hash = crypto.createHash('sha256').update(seed).digest('hex').slice(0, 32);
        return {
          ...safeEvent,
          id: tenantScopedUuid(resolvedOwnerId, safeEvent.id, seed),
          event_hash: String(safeEvent.event_hash || hash),
          org_id: resolvedOrgId ?? null,
        };
      };

      const ensureDeterministicMetric = (m: Record<string, any>, idx: number) => {
        const { org_id: _spoofedOrgId, ...safeMetric } = m;
        const seed = `${resolvedOwnerId || ''}|metric|${safeMetric.timestamp || ''}|${safeMetric.source || ''}|${idx}`;
        return {
          ...safeMetric,
          id: tenantScopedUuid(resolvedOwnerId, safeMetric.id, seed),
          org_id: resolvedOrgId ?? null,
        };
      };

      const ensureDeterministicIncident = (inc: Record<string, any>, idx: number) => {
        const { org_id: _spoofedOrgId, ...safeInc } = inc;
        const seed = `${resolvedOwnerId || ''}|incident|${safeInc.title || ''}|${safeInc.source_ip || ''}|${safeInc.created_at || ''}|${idx}`;
        return {
          ...safeInc,
          ...scopeAlertRefs(resolvedOwnerId, safeInc),
          id: tenantScopedUuid(resolvedOwnerId, safeInc.id, seed),
          org_id: resolvedOrgId ?? null,
        };
      };

      if (!supabaseServer) {
        if (process.env.ALLOW_UNAUTH_LOCAL_DEV === 'true') {
          let suppressedCount = 0;
          if (Array.isArray(alerts) && alerts.length > 0) {
            const rawRows = stampTenantOwner(alerts.slice(0, 200).map(ensureDeterministicAlert), resolvedOwnerId);
            const activeRules = await loadActiveSuppressionRules(resolvedOwnerId, resolvedOrgId);
            const { liveAlerts, suppressedCount: sc } = applySuppressionRules(rawRows, activeRules);
            suppressedCount = sc;
            publishStreamAlerts(liveAlerts);
            counts.alerts = rawRows.length;
          }
          if (Array.isArray(network_events) && network_events.length > 0) {
            const evRows = stampTenantOwner(
              network_events.slice(0, 500).map(ensureDeterministicEvent),
              resolvedOwnerId
            );
            memoryNetworkEvents.unshift(...evRows);
            if (memoryNetworkEvents.length > 500) memoryNetworkEvents.length = 500;
            counts.network_events = evRows.length;

            const anomalyAlerts = networkAnomalyDetector.detectBatch(evRows, resolvedOwnerId, resolvedOrgId);
            if (anomalyAlerts.length > 0) {
              const activeRules = await loadActiveSuppressionRules(resolvedOwnerId, resolvedOrgId);
              const { liveAlerts, suppressedCount: sc } = applySuppressionRules(anomalyAlerts, activeRules);
              suppressedCount += sc;
              publishStreamAlerts(liveAlerts);
              counts.alerts += anomalyAlerts.length;
            }
          }
          if (Array.isArray(traffic_metrics) && traffic_metrics.length > 0) {
            counts.traffic_metrics = traffic_metrics.slice(0, 200).map(ensureDeterministicMetric).length;
          }
          if (Array.isArray(incidents) && incidents.length > 0) {
            counts.incidents = incidents.slice(0, 100).map(ensureDeterministicIncident).length;
          }
          return res.json({ ok: true, owner_id: resolvedOwnerId, ingested: counts, suppressed: suppressedCount, sse_broadcast: true, idempotent: true });
        }
        return res.status(503).json({ error: 'Supabase server client not configured.' });
      }

      let suppressedCount = 0;
      if (Array.isArray(alerts) && alerts.length > 0) {
        const rawRows = stampTenantOwner(alerts.slice(0, 200).map(ensureDeterministicAlert), resolvedOwnerId);
        const teamAssets = await loadTeamAssets(resolvedOwnerId, resolvedOrgId);
        const boostedRows = rawRows.map((a) => raiseForAsset(a, teamAssets));
        const activeRules = await loadActiveSuppressionRules(resolvedOwnerId, resolvedOrgId);
        const { processed, liveAlerts, suppressedCount: sc } = applySuppressionRules(boostedRows, activeRules);
        suppressedCount = sc;
        const { error } = await supabaseServer.from('alerts').upsert(processed, { onConflict: 'id' });
        if (error) throw error;
        publishStreamAlerts(liveAlerts);
        counts.alerts = processed.length;
      }

      if (Array.isArray(network_events) && network_events.length > 0) {
        const rows = stampTenantOwner(network_events.slice(0, 500).map(ensureDeterministicEvent), resolvedOwnerId);
        const { error } = await supabaseServer.from('network_events').upsert(rows, { onConflict: 'id' });
        if (error) throw error;
        counts.network_events = rows.length;

        const anomalyAlerts = networkAnomalyDetector.detectBatch(rows, resolvedOwnerId, resolvedOrgId);
        if (anomalyAlerts.length > 0) {
          const teamAssets = await loadTeamAssets(resolvedOwnerId, resolvedOrgId);
          const boostedAnomalyAlerts = anomalyAlerts.map((a) => raiseForAsset(a, teamAssets));
          const activeRules = await loadActiveSuppressionRules(resolvedOwnerId, resolvedOrgId);
          const { processed, liveAlerts, suppressedCount: sc } = applySuppressionRules(boostedAnomalyAlerts, activeRules);
          suppressedCount += sc;
          const { error: alertErr } = await supabaseServer.from('alerts').upsert(processed, { onConflict: 'id' });
          if (alertErr) throw alertErr;
          publishStreamAlerts(liveAlerts);
          counts.alerts += processed.length;
        }
      }

      if (Array.isArray(traffic_metrics) && traffic_metrics.length > 0) {
        const rows = stampTenantOwner(traffic_metrics.slice(0, 200).map(ensureDeterministicMetric), resolvedOwnerId);
        const { error } = await supabaseServer.from('traffic_metrics').upsert(rows, { onConflict: 'id' });
        if (error) throw error;
        counts.traffic_metrics = rows.length;
      }

      if (Array.isArray(incidents) && incidents.length > 0) {
        const rows = stampTenantOwner(incidents.slice(0, 100).map(ensureDeterministicIncident), resolvedOwnerId);
        const { error } = await supabaseServer.from('incidents').upsert(rows, { onConflict: 'id' });
        if (error) throw error;
        counts.incidents = rows.length;
      }

      return res.json({ ok: true, owner_id: resolvedOwnerId, ingested: counts });
    } catch (err: any) {
      return safeErrorResponse(res, 500, 'Telemetry ingestion failed.', err);
    }
  });

  // On-Demand PCAP Upload & StreamTelemetryWorker Evaluation
  router.post('/ingest/pcap', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), validateRequest({ body: ApiSchemas.ingestPcap }), async (req: AuthenticatedRequest, res) => {
    try {
      const { filename = 'upload.pcap', contentBase64 } = req.body || {};
      if (!contentBase64 || typeof contentBase64 !== 'string') {
        return res.status(400).json({ error: 'contentBase64 string is required.' });
      }
      if (contentBase64.length > Math.ceil((MAX_PCAP_UPLOAD_BYTES * 4) / 3) + 16) {
        return res.status(413).json({ error: `PCAP exceeds maximum upload size of ${MAX_PCAP_UPLOAD_BYTES} bytes.` });
      }
      const buffer = Buffer.from(contentBase64, 'base64');
      if (buffer.length > MAX_PCAP_UPLOAD_BYTES) {
        return res.status(413).json({ error: `PCAP exceeds maximum upload size of ${MAX_PCAP_UPLOAD_BYTES} bytes.` });
      }
      const parsedEvents = parsePcapBuffer(buffer, String(filename), 200);
      if (parsedEvents.length === 0) {
        return res.status(400).json({ error: 'No IPv4 packets found in PCAP capture.' });
      }

      const ownerId = req.actor?.userId ?? null;
      const resolvedOrgId =
        supabaseServer && ownerId ? await resolveActiveOrgId(supabaseServer, ownerId) : null;
      const scopedEvents = parsedEvents.map((ev: Record<string, any>, idx: number) => ({
        ...ev,
        id: tenantScopedUuid(ownerId, ev.id, `${ownerId || ''}|pcap|${filename}|${idx}`),
        org_id: resolvedOrgId ?? null,
      }));
      const ownedEvents = ownerId ? stampTenantOwner(scopedEvents, ownerId) : scopedEvents;

      let generatedAlerts: any[] = [];
      let correlatedIncidents: any[] = [];
      let analysisError: string | null = null;

      // Evaluate parsed flows through Python StreamTelemetryWorker (Rules + MLDetector + ThreatIntel + IncidentCorrelator)
      const defaultPyBin = process.platform === 'win32' ? 'python' : 'python3';
      const pythonBin = (process.env.PYTHON_EXECUTABLE || defaultPyBin).trim();
      const pyAnalyze = [
        'import json, sys',
        'from backend.collector.stream_worker import StreamTelemetryWorker',
        'events = json.loads(sys.stdin.read() or "[]")',
        'worker = StreamTelemetryWorker()',
        'alerts, incs = [], {}',
        'for ev in events:',
        '    r = worker.process_record({"target_table": "network_events", "data": ev})',
        '    alerts.extend(r.get("generated_alerts", []))',
        '    for inc in r.get("correlated_incidents", []): incs[inc["id"]] = inc',
        'print(json.dumps({"alerts": alerts, "incidents": list(incs.values())}))',
      ].join('\n');

      try {
        const pyOut = await new Promise<string>((resolve, reject) => {
          const proc = spawn(pythonBin, ['-c', pyAnalyze], {
            cwd: process.cwd(),
            stdio: ['pipe', 'pipe', 'pipe'],
            timeout: 20_000,
          });
          let out = '';
          let err = '';
          proc.stdout.on('data', (c: Buffer) => { out += c.toString('utf8'); });
          proc.stderr.on('data', (c: Buffer) => { err += c.toString('utf8'); });
          proc.on('error', reject);
          proc.on('close', (code) => {
            if (code !== 0) reject(new Error(err || `Python exited ${code}`));
            else resolve(out);
          });
          proc.stdin.write(JSON.stringify(ownedEvents));
          proc.stdin.end();
        });
        const lastLine = pyOut
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean)
          .pop() || '{}';
        const parsedRes = JSON.parse(lastLine);
        if (Array.isArray(parsedRes.alerts)) generatedAlerts = parsedRes.alerts;
        if (Array.isArray(parsedRes.incidents)) correlatedIncidents = parsedRes.incidents;
      } catch (err: any) {
        // Events are still persisted, but tell the caller that no detection ran
        console.warn('[PCAP] Detection failed:', err?.message || err);
        analysisError = 'Detection did not run. Events were saved without alerts.';
      }

      if (supabaseServer) {
        try {
          const { error: evErr } = await supabaseServer
            .from('network_events')
            .upsert(ownedEvents, { onConflict: 'id' });
          if (evErr) throw evErr;

          if (generatedAlerts.length > 0) {
            const scopedAlerts = generatedAlerts.map((a: Record<string, any>, idx: number) => ({
              ...a,
              id: tenantScopedUuid(ownerId, a.id, `${ownerId || ''}|pcap-alert|${filename}|${idx}`),
              org_id: resolvedOrgId ?? null,
            }));
            const ownedAlerts = ownerId ? stampTenantOwner(scopedAlerts, ownerId) : scopedAlerts;
            const activeRules = await loadActiveSuppressionRules(ownerId, resolvedOrgId);
            const { processed, liveAlerts } = applySuppressionRules(ownedAlerts, activeRules);
            const { error: alertErr } = await supabaseServer
              .from('alerts')
              .upsert(processed, { onConflict: 'id' });
            if (alertErr) throw alertErr;
            publishStreamAlerts(liveAlerts);
          }
          if (correlatedIncidents.length > 0) {
            const scopedIncidents = correlatedIncidents.map((inc: Record<string, any>, idx: number) => ({
              ...inc,
              ...scopeAlertRefs(ownerId, inc),
              id: tenantScopedUuid(ownerId, inc.id, `${ownerId || ''}|pcap-inc|${filename}|${idx}`),
              org_id: resolvedOrgId ?? null,
            }));
            const ownedInc = ownerId ? stampTenantOwner(scopedIncidents, ownerId) : scopedIncidents;
            const { error: incErr } = await supabaseServer
              .from('incidents')
              .upsert(ownedInc, { onConflict: 'id' });
            if (incErr) throw incErr;
          }
        } catch (dbErr: any) {
          return safeErrorResponse(res, 500, 'Failed to save PCAP events, alerts, or incidents.', dbErr);
        }
      }

      return res.json({
        ok: true,
        filename: String(filename),
        packets_parsed: parsedEvents.length,
        events_ingested: ownedEvents.length,
        alerts_generated: generatedAlerts.length,
        incidents_correlated: correlatedIncidents.length,
        ...(analysisError ? { analysis_error: analysisError } : {}),
      });
    } catch (err: any) {
      console.warn('[PCAP] Parse failed:', err);
      return res.status(400).json({ error: 'Failed to parse PCAP capture.' });
    }
  });



  router.post('/alerts/stream-ticket', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), (req: AuthenticatedRequest, res) => {
    if (!req.actor) {
      return res.status(401).json({ error: 'Authentication required to issue SSE ticket.' });
    }
    const ticket = issueSseStreamTicket(req.actor, 30_000);
    return res.json({ ticket, expires_in_seconds: 30 });
  });

  router.get('/alerts/stream', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const subscriberUserId = req.actor?.userId ? String(req.actor.userId) : null;
    let subscriberOrgId =
      supabaseServer && subscriberUserId ? await resolveActiveOrgId(supabaseServer, subscriberUserId) : null;

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    const visibleBuffered = recentStreamAlerts.filter((item) =>
      canStreamAlertToSubscriber(item, subscriberUserId, subscriberOrgId)
    );
    res.write(`event: connected\ndata: ${JSON.stringify({ status: 'connected', buffered: visibleBuffered.length })}\n\n`);

    if (req.query.replay === '1') {
      for (const item of [...visibleBuffered].reverse()) {
        res.write(`id: ${String(item.id || '')}\nevent: alert\ndata: ${JSON.stringify(item)}\n\n`);
      }
    }

    const onAlert = (alertRow: any) => {
      if (!canStreamAlertToSubscriber(alertRow, subscriberUserId, subscriberOrgId)) {
        return;
      }
      try {
        res.write(`id: ${String(alertRow?.id || '')}\nevent: alert\ndata: ${JSON.stringify(alertRow)}\n\n`);
      } catch {
        // Ignore closed socket writes
      }
    };

    alertStreamEmitter.on('alert', onAlert);
    const keepalive = setInterval(async () => {
      // Re-check membership so removed or switched users stop receiving the old team's alerts.
      if (supabaseServer && subscriberUserId) {
        subscriberOrgId = await resolveActiveOrgId(supabaseServer, subscriberUserId);
      }
      try {
        res.write(': keepalive\n\n');
      } catch {
        // Ignore closed socket writes
      }
    }, 20_000);

    req.on('close', () => {
      clearInterval(keepalive);
      alertStreamEmitter.off('alert', onAlert);
    });
  });

  router.post('/wazuh/alerts', async (req: AuthenticatedRequest, res) => {
    try {
      const tokenHeader = req.headers['x-collector-token'];
      const collectorToken = Array.isArray(tokenHeader) ? tokenHeader[0] : tokenHeader;
      const ownerCheck = await resolveIngestOwnerId({
        supabaseClient: supabaseServer,
        actor: req.actor,
        collectorToken,
      });
      if (ownerCheck.ok === false) {
        if (!supabaseServer && process.env.ALLOW_UNAUTH_LOCAL_DEV === 'true' && !collectorToken) {
          // Local dev SSE-only mode without Supabase
        } else {
          return res.status(ownerCheck.status).json({ error: ownerCheck.error });
        }
      }
      const resolvedOwnerId = ownerCheck.ok ? ownerCheck.ownerId : null;
      const resolvedOrgId =
        supabaseServer && resolvedOwnerId ? await resolveActiveOrgId(supabaseServer, resolvedOwnerId) : null;

      const rawItems = Array.isArray(req.body) ? req.body : Array.isArray(req.body?.alerts) ? req.body.alerts : [req.body];
      const normalized = rawItems
        .filter((item: any) => item && typeof item === 'object')
        .slice(0, 100)
        .map((raw: any) => {
          const rule = raw.rule || {};
          const agent = raw.agent || {};
          const data = raw.data || {};
          const level = Number(rule.level ?? 5);
          const severity = level >= 12 ? 'CRITICAL' : level >= 8 ? 'HIGH' : level >= 5 ? 'MEDIUM' : 'LOW';
          const ts = typeof raw.timestamp === 'string' && raw.timestamp ? raw.timestamp : '1970-01-01T00:00:00.000Z';
          const srcIp = String(data.srcip || raw.srcip || agent.ip || '0.0.0.0');
          const dstIp = String(data.dstip || raw.dstip || agent.ip || '127.0.0.1');
          const seed = `${resolvedOwnerId || ''}|${raw.id || ''}|${ts}|${rule.id || ''}|${agent.id || agent.name || ''}|${srcIp}|${dstIp}|${String(raw.full_log || '').slice(0, 120)}`;
          const eventHash = crypto.createHash('sha256').update(seed).digest('hex').slice(0, 32);
          return {
            id: tenantScopedUuid(resolvedOwnerId, raw.id, seed),
            event_hash: eventHash,
            ...(resolvedOrgId ? { org_id: resolvedOrgId } : {}),
            severity,
            event: String(rule.description || raw.event || 'Wazuh Security Alert'),
            rule_id: String(rule.id || 'WAZUH-RULE'),
            rule_name: String(rule.description || 'Wazuh Alert'),
            ip: srcIp,
            dest_ip: dstIp,
            destination_port: data.dstport ? Number(data.dstport) : null,
            protocol: String(data.protocol || 'WAZUH').toUpperCase(),
            asset: String(agent.name || agent.ip || 'wazuh-agent'),
            attack_vector: Array.isArray(rule.mitre?.id) && rule.mitre.id.length > 0 ? rule.mitre.id.join(', ') : 'Wazuh Telemetry',
            status: 'UNREVIEWED',
            confidence: Math.min(99, Math.max(45, level * 6 + 30)),
            payload_snippet: String(raw.full_log || rule.description || '').slice(0, 400),
            source: 'wazuh',
            timestamp: ts,
            detected_at: ts,
            raw_event: raw,
          };
        });

      const owned = stampTenantOwner(normalized, resolvedOwnerId);
      const activeRules = await loadActiveSuppressionRules(resolvedOwnerId, resolvedOrgId);
      const { processed, liveAlerts, suppressedCount } = applySuppressionRules(owned, activeRules);
      if (supabaseServer && processed.length > 0) {
        const { error } = await supabaseServer.from('alerts').upsert(processed, { onConflict: 'id' });
        if (error) throw error;
      }
      publishStreamAlerts(liveAlerts);
      return res.json({
        ok: true,
        ingested: processed.length,
        suppressed: suppressedCount,
        ids: processed.map((o) => o.id),
        sse_broadcast: true,
        idempotent: true,
      });
    } catch (err: any) {
      return safeErrorResponse(res, 500, 'Wazuh alert ingestion failed.', err);
    }
  });

  return router;
}
