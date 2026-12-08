import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { spawn } from 'node:child_process';
import express from 'express';
import path from 'path';
import { createServer as createViteServer } from 'vite';
import { GoogleGenAI } from '@google/genai';
import { createClient } from '@supabase/supabase-js';
import dotenv from 'dotenv';
import {
  AuthenticatedRequest,
  createRateLimiter,
  createSupabaseAuthMiddleware,
  embedResolvedIncident,
  requireRole,
  resolveIngestOwnerId,
  retrieveSimilarSecurityCases,
  stampTenantOwner,
} from './src/lib/serverSecurity';
import { parsePcapBuffer } from './src/lib/pcapParser';

dotenv.config();

async function startServer() {
  const app = express();
  const PORT = Number(process.env.PORT) || 3000;
  const geminiModel = (process.env.GEMINI_MODEL || 'gemini-2.5-flash').trim();

  function parseGeminiJson(rawText: string) {
    const cleaned = rawText
      .replace(/^```(?:json)?\s*/i, '')
      .replace(/\s*```$/i, '')
      .trim();
    return JSON.parse(cleaned || '{}');
  }

  app.set('trust proxy', 1);
  app.use(express.json({ limit: '12mb' }));
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // Initialize Gemini AI client
  const apiKey = process.env.GEMINI_API_KEY;
  let ai: GoogleGenAI | null = null;
  if (apiKey) {
    ai = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    });
  }

  // Initialize Supabase server client for JWT verification & pgvector RAG
  const supabaseUrl = (process.env.SUPABASE_URL || process.env.VITE_SUPABASE_URL || '').trim();
  const supabaseKey = (
    process.env.SUPABASE_SERVICE_ROLE_KEY ||
    process.env.SUPABASE_ANON_KEY ||
    process.env.VITE_SUPABASE_ANON_KEY ||
    ''
  ).trim();
  const supabaseServer =
    supabaseUrl && supabaseKey ? createClient(supabaseUrl, supabaseKey) : null;

  const requireApiAuth = process.env.REQUIRE_API_AUTH === 'true';
  const apiRateLimiter = createRateLimiter({ windowMs: 60_000, maxRequests: 120 });
  const verifySupabaseJwt = createSupabaseAuthMiddleware({
    supabaseClient: supabaseServer,
    requireAuth: requireApiAuth,
  });

  let totalHttpRequests = 0;
  let totalApiErrors = 0;
  app.use((req, res, next) => {
    totalHttpRequests += 1;
    res.on('finish', () => {
      if (req.path.startsWith('/api') && res.statusCode >= 500) {
        totalApiErrors += 1;
      }
    });
    next();
  });

  app.get('/healthz', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'cyberorbit-web',
      uptime_seconds: Math.round(process.uptime()),
      timestamp: new Date().toISOString(),
    });
  });

  app.get('/readyz', async (_req, res) => {
    if (!supabaseServer) {
      return res.status(200).json({ status: 'ready', supabase: 'unconfigured' });
    }
    try {
      const { error } = await supabaseServer.from('alerts').select('id', { count: 'exact', head: true });
      if (error) {
        return res.status(503).json({ status: 'degraded', supabase: error.message });
      }
      return res.json({ status: 'ready', supabase: 'connected' });
    } catch (err: any) {
      return res.status(503).json({ status: 'degraded', supabase: err?.message || 'error' });
    }
  });

  app.get('/metrics', (_req, res) => {
    const mem = process.memoryUsage();
    const lines = [
      '# HELP cyberorbit_uptime_seconds Express server uptime in seconds.',
      '# TYPE cyberorbit_uptime_seconds gauge',
      `cyberorbit_uptime_seconds ${Math.round(process.uptime())}`,
      '# HELP cyberorbit_http_requests_total Total HTTP requests handled.',
      '# TYPE cyberorbit_http_requests_total counter',
      `cyberorbit_http_requests_total ${totalHttpRequests}`,
      '# HELP cyberorbit_api_errors_total Total HTTP 5xx responses on /api/*.',
      '# TYPE cyberorbit_api_errors_total counter',
      `cyberorbit_api_errors_total ${totalApiErrors}`,
      '# HELP cyberorbit_memory_rss_bytes Resident set size in bytes.',
      '# TYPE cyberorbit_memory_rss_bytes gauge',
      `cyberorbit_memory_rss_bytes ${mem.rss}`,
      '# HELP cyberorbit_process_heap_bytes V8 heap used in bytes.',
      '# TYPE cyberorbit_process_heap_bytes gauge',
      `cyberorbit_process_heap_bytes ${mem.heapUsed}`,
      '',
    ];
    res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.send(lines.join('\n'));
  });

  app.use('/api', apiRateLimiter, verifySupabaseJwt);

  // --- API Routes ---

  // Orbit AI Copilot Chat Endpoint
  app.post('/api/copilot', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req, res) => {
    try {
      const { message, context, history } = req.body || {};
      if (!message || typeof message !== 'string' || !message.trim()) {
        return res.status(400).json({ error: 'message string is required.' });
      }
      const safeHistory = Array.isArray(history) ? history : [];

      const extractCopilotAction = (textToScan: string) => {
        const ipMatch = textToScan.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
        const hostMatch = textToScan.match(/\b[a-zA-Z0-9-]+-(?:0\d|gateway|server|db|node|proxy)[a-zA-Z0-9-]*\b/i);
        const lower = textToScan.toLowerCase();
        if (!ipMatch && !hostMatch) return undefined;
        const target = ipMatch ? ipMatch[0] : (hostMatch ? hostMatch[0] : 'gateway-01');
        const action = lower.includes('block') && ipMatch
          ? 'BLOCK_IP'
          : lower.includes('isolate') || lower.includes('quarantine')
            ? 'ISOLATE_HOST'
            : 'MONITOR_HOST';
        return {
          action,
          target,
          reason: `Orbit AI Copilot recommendation from prompt: "${message.slice(0, 120)}"`,
        };
      };

      if (!ai) {
        const reply = `[Demo Mode - No API Key Set] Processed inquiry: "${message}". All edge proxies report normal operations. Recommendation: Monitor SYN threshold on gateway-01.`;
        return res.json({
          reply,
          recommendedAction: extractCopilotAction(`${message} ${reply}`),
        });
      }

      const systemInstruction = `You are Orbit AI, an expert Senior SOC (Security Operations Center) Security Copilot embedded in CyberOrbit Command Center.
Your duty is to provide clear, actionable, precise security intelligence, threat analysis, incident response steps, and firewall rule recommendations.
Be professional, concise, authoritative yet helpful. Use technical security terminology (CVEs, TCP flags, WAF, BGP Flowspec, Rate Limiting, GeoIP isolation) naturally.
Context about current dashboard state: ${JSON.stringify(context || {})}`;

      const contents = [
        ...safeHistory.map((h: { sender: string; text: string }) => ({
          role: h.sender === 'user' ? 'user' : 'model',
          parts: [{ text: String(h.text || '') }],
        })),
        {
          role: 'user',
          parts: [{ text: message }],
        },
      ];

      const response = await ai.models.generateContent({
        model: geminiModel,
        contents,
        config: {
          systemInstruction,
          temperature: 0.7,
        },
      });

      const reply = response.text || 'No response generated from Orbit AI.';
      res.json({
        reply,
        recommendedAction: extractCopilotAction(`${message} ${reply}`),
      });
    } catch (err: any) {
      console.error('Error in /api/copilot:', err);
      res.status(500).json({
        error: err.message || 'Failed to query Orbit AI Copilot.',
        reply: 'Apologies, an anomaly occurred while correlating telemetry logs with Orbit AI. Proceeding with local heuristics.',
      });
    }
  });

  // Synthetic Attack Generator Endpoint (supports single alert or 4-stage kill-chain campaign)
  app.post('/api/simulate-attack', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req, res) => {
    try {
      const mode = req.body?.mode === 'kill_chain' ? 'kill_chain' : 'single';
      if (mode === 'kill_chain') {
        const campaignId = `camp-${Date.now()}`;
        const attackerIp = `185.220.101.${Math.floor(Math.random() * 200 + 20)}`;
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
        // Fallback simulation
        return res.json({
          scenarioName: 'DDoS SYN Flood Spike',
          vector: { origin: 'FRA / DE', target: 'BOM / IN', riskScore: 84 },
          anomaly: {
            severity: 'CRITICAL',
            event: 'Layer 7 HTTP/2 Flood & SYN Spike',
            ip: `${Math.floor(Math.random() * 200 + 10)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 254 + 1)}`,
            asset: 'auth-gateway-01',
            payloadSnippet: 'POST /v1/auth/login HTTP/2.0 Header: X-Forwarded-For random-spoof',
            confidence: 94,
            mitigationRule: 'Rate-limit 100 req/min per ASN + IP Challenge',
          },
        });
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
      res.json(data);
    } catch (err: any) {
      console.error('Error in /api/simulate-attack:', err);
      res.json({
        scenarioName: 'UDP Amplification Attack',
        vector: { origin: 'SGP / SG', target: 'IHN / US', riskScore: 78 },
        anomaly: {
          severity: 'HIGH',
          event: 'NTP Reflection Volumetric Spike',
          ip: '198.51.100.42',
          asset: 'dns-resolver-04',
          payloadSnippet: 'UDP / 123 MONLIST packet surge',
          confidence: 88,
          mitigationRule: 'Drop NTP monlist requests at edge router',
        },
      });
    }
  });

  // Deep Anomaly Payload Analyzer Endpoint
  app.post('/api/analyze-packet', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req, res) => {
    try {
      const { anomaly } = req.body || {};
      if (!anomaly || typeof anomaly !== 'object') {
        return res.status(400).json({ error: 'anomaly payload object is required.' });
      }
      if (!ai) {
        return res.json({
          analysis: `Analysis for ${anomaly?.event || 'Event'}: Suspected botnet probe originating from ${anomaly?.ip || 'IP'}. Request payload matches automated vulnerability scanning signatures.`,
          recommendedActions: [
            'Apply automatic IP ban to firewall ACL',
            'Enforce Cloudflare Turnstile CAPTCHA on endpoint',
            'Update signature rule in WAF Engine',
          ],
        });
      }

      const prompt = `Perform a SOC Incident Triage Analysis for this detected threat anomaly:
${JSON.stringify(anomaly, null, 2)}

Provide a structured analysis including:
1. Threat summary & intent
2. Risk assessment & potential business impact
3. 3-4 clear step-by-step containment & mitigation instructions.`;

      const response = await ai.models.generateContent({
        model: geminiModel,
        contents: prompt,
      });

      res.json({
        analysis: response.text,
      });
    } catch (err: any) {
      res.status(500).json({ error: err.message });
    }
  });

  // Per-User Telemetry Ingestion Endpoint (accepts Bearer JWT or X-Collector-Token)
  app.post('/api/ingest/telemetry', async (req: AuthenticatedRequest, res) => {
    try {
      const tokenHeader = req.headers['x-collector-token'];
      const collectorToken = Array.isArray(tokenHeader) ? tokenHeader[0] : tokenHeader;

      const ownerCheck = await resolveIngestOwnerId({
        supabaseClient: supabaseServer,
        actor: req.actor,
        collectorToken,
      });

      if (ownerCheck.ok === false) {
        return res.status(ownerCheck.status).json({ error: ownerCheck.error });
      }

      if (!supabaseServer) {
        return res.status(503).json({ error: 'Supabase server client not configured.' });
      }

      const { alerts = [], network_events = [], traffic_metrics = [], incidents = [] } = req.body || {};
      const counts = { alerts: 0, network_events: 0, traffic_metrics: 0, incidents: 0 };

      if (Array.isArray(alerts) && alerts.length > 0) {
        const rows = stampTenantOwner(alerts.slice(0, 200), ownerCheck.ownerId);
        const { error } = await supabaseServer.from('alerts').upsert(rows, { onConflict: 'id' });
        if (error) throw error;
        counts.alerts = rows.length;
      }

      if (Array.isArray(network_events) && network_events.length > 0) {
        const rows = stampTenantOwner(network_events.slice(0, 500), ownerCheck.ownerId);
        const { error } = await supabaseServer.from('network_events').upsert(rows, { onConflict: 'id' });
        if (error) throw error;
        counts.network_events = rows.length;
      }

      if (Array.isArray(traffic_metrics) && traffic_metrics.length > 0) {
        const rows = stampTenantOwner(traffic_metrics.slice(0, 200), ownerCheck.ownerId);
        const { error } = await supabaseServer.from('traffic_metrics').upsert(rows, { onConflict: 'id' });
        if (error) throw error;
        counts.traffic_metrics = rows.length;
      }

      if (Array.isArray(incidents) && incidents.length > 0) {
        const rows = stampTenantOwner(incidents.slice(0, 100), ownerCheck.ownerId);
        const { error } = await supabaseServer.from('incidents').upsert(rows, { onConflict: 'id' });
        if (error) throw error;
        counts.incidents = rows.length;
      }

      return res.json({ ok: true, owner_id: ownerCheck.ownerId, ingested: counts });
    } catch (err: any) {
      return res.status(500).json({ error: err?.message || 'Telemetry ingestion failed.' });
    }
  });

  // Structured Alert AI Security Analysis Endpoint (with pgvector RAG enrichment)
  app.post('/api/analyze-alert', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    try {
      const { alert } = req.body;
      if (!alert) {
        return res.status(400).json({ error: 'Alert payload required.' });
      }

      const similarCases = await retrieveSimilarSecurityCases({
        ai,
        supabaseClient: supabaseServer,
        alert,
        ownerId: req.actor?.userId ?? null,
      });

      if (!ai) {
        // Structured fallback when Gemini API key is missing
        return res.json({
          summary: `High severity security event (${alert.event || 'Anomaly'}) detected from source ${alert.ip || 'Unknown IP'} targeting ${alert.asset || 'Internal Asset'}.`,
          possible_attack_type: alert.attackVector || alert.event || 'Network Telemetry Anomaly',
          evidence_explanation: `Detected suspicious payload "${alert.payloadSnippet || 'Abnormal traffic spike'}" with ${alert.confidence || 90}% detection confidence score.`,
          recommended_investigation_steps: [
            `Verify active network socket connections on ${alert.asset || 'target asset'}.`,
            `Inspect authentication and application logs around timestamp ${alert.timestamp || 'event time'}.`,
            `Cross-reference source IP ${alert.ip || 'origin'} against threat intelligence feeds.`,
            `Audit ingress firewall and WAF ACL rules.`
          ],
          recommended_containment_options: [
            `Apply rate-limiting or ACL drop rule to source IP ${alert.ip || 'origin'}.`,
            `Quarantine target asset ${alert.asset || 'host'} if lateral movement is observed.`,
            `Deploy WAF signature update to block payload pattern.`
          ],
          confidence: 0.88,
          is_advisory_only: true,
          similar_cases: similarCases,
        });
      }

      const ragContextBlock =
        similarCases.length > 0
          ? `\nSimilar Historical Cases from pgvector RAG:\n${JSON.stringify(similarCases, null, 2)}`
          : '';

      const prompt = `You are Gemini SOC Copilot. Perform a structured AI Security Analysis for this alert:
${JSON.stringify(alert, null, 2)}${ragContextBlock}

Respond strictly with a JSON object matching this schema:
{
  "summary": "<Concise 1-2 sentence executive overview>",
  "possible_attack_type": "<Specific security attack classification>",
  "evidence_explanation": "<Detailed evidence breakdown of payload and telemetry>",
  "recommended_investigation_steps": ["<Step 1>", "<Step 2>", ...],
  "recommended_containment_options": ["<Option 1>", "<Option 2>", ...],
  "confidence": <Float between 0.0 and 1.0>
}`;

      const response = await ai.models.generateContent({
        model: geminiModel,
        contents: prompt,
        config: {
          responseMimeType: 'application/json',
          temperature: 0.3,
        },
      });

      const text = response.text || '{}';
      const parsed = parseGeminiJson(text);
      res.json({ ...parsed, similar_cases: similarCases });
    } catch (err: any) {
      console.error('Error in /api/analyze-alert:', err);
      res.status(500).json({ error: err.message || 'Failed to generate AI Security Analysis.' });
    }
  });

  // --- Human-in-the-Loop Response Actions & Audit Logs (Supabase-backed with offline fallback) ---
  const memoryResponseActions: any[] = [];
  const memoryAuditLogs: any[] = [];
  const soarWebhookUrl = (process.env.SOAR_WEBHOOK_URL || '').trim();
  const enableActiveContainment = process.env.ENABLE_ACTIVE_CONTAINMENT === 'true';

  function normalizeDbResponseAction(rawAction: unknown): string {
    const upper = String(rawAction || 'BLOCK_IP').toUpperCase().trim().replace(/\s+/g, '_');
    if (upper === 'INVESTIGATE_HOST' || upper === 'MONITOR_TRAFFIC') {
      return upper.toLowerCase();
    }
    if (['BLOCK_IP', 'UNBLOCK_IP', 'ISOLATE_HOST', 'MONITOR_HOST', 'RATE_LIMIT', 'CHALLENGE'].includes(upper)) {
      return upper;
    }
    return 'MONITOR_HOST';
  }

  async function dispatchSoarWebhook(eventPayload: Record<string, any>): Promise<boolean> {
    if (!soarWebhookUrl) return false;
    try {
      const resp = await fetch(soarWebhookUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          source: 'cyberorbit-soc',
          active_containment: enableActiveContainment,
          ...eventPayload,
        }),
        signal: AbortSignal.timeout(5000),
      });
      return resp.ok;
    } catch (err: any) {
      console.warn('[SOAR Webhook] Dispatch failed:', err?.message || err);
      return false;
    }
  }

  async function updateIncidentStatusIfPresent(
    incidentId: string | null | undefined,
    nextStatus: string,
    ownerId?: string | null
  ) {
    if (!supabaseServer || !incidentId) return;
    try {
      let q = supabaseServer
        .from('incidents')
        .update({ status: nextStatus, updated_at: new Date().toISOString() })
        .eq('id', incidentId);
      if (ownerId) q = q.eq('owner_id', ownerId);
      await q;
    } catch {
      // Non-fatal if incident_id is not a persisted UUID
    }
  }

  const VALID_AUDIT_ACTIONS = [
    'LOGIN',
    'ALERT_ACKNOWLEDGED',
    'ALERT_STATUS_CHANGED',
    'ALERT_NOTE_ADDED',
    'INCIDENT_CREATED',
    'INCIDENT_UPDATED',
    'INCIDENT_RESOLVED',
    'RULE_CREATED',
    'RULE_UPDATED',
    'AI_ANALYSIS_GENERATED',
    'RESPONSE_REQUESTED',
    'RESPONSE_APPROVED',
    'RESPONSE_REJECTED',
  ];

  async function persistAuditEntry(entry: Record<string, any>) {
    if (supabaseServer) {
      try {
        await supabaseServer.from('audit_logs').insert([entry]);
        return;
      } catch {
        // Fallback to memory buffer if offline
      }
    }
    memoryAuditLogs.unshift(entry);
  }

  app.get('/api/audit-logs', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (supabaseServer) {
      try {
        let q = supabaseServer.from('audit_logs').select('*').order('timestamp', { ascending: false }).limit(100);
        if (req.actor?.userId) q = q.eq('owner_id', req.actor.userId);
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

  app.post('/api/audit-logs', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const { action, entity, old_value = null, new_value = null, timestamp } = req.body || {};
    const actionClean = String(action || '').toUpperCase().trim();

    if (!VALID_AUDIT_ACTIONS.includes(actionClean)) {
      return res.status(400).json({
        error: `Invalid audit action '${action}'. Must be one of: ${VALID_AUDIT_ACTIONS.join(', ')}`,
      });
    }

    const newRecord: Record<string, any> = {
      id: crypto.randomUUID(),
      user: req.actor?.email || 'SYSTEM',
      action: actionClean,
      entity: entity || 'N/A',
      old_value,
      new_value,
      timestamp: timestamp || new Date().toISOString(),
    };
    if (req.actor?.userId) newRecord.owner_id = req.actor.userId;

    await persistAuditEntry(newRecord);
    return res.json(newRecord);
  });

  app.get('/api/response-actions', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (supabaseServer) {
      try {
        let q = supabaseServer.from('response_actions').select('*').order('timestamp', { ascending: false }).limit(50);
        if (req.actor?.userId) q = q.eq('owner_id', req.actor.userId);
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

  app.post('/api/response-actions/recommend', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const { action, target, reason, incident_id, alert_id } = req.body || {};
    const newRecord: Record<string, any> = {
      id: crypto.randomUUID(),
      requested_by: req.actor?.email || 'Gemini SOC Copilot',
      approved_by: 'Pending Analyst Review',
      action: normalizeDbResponseAction(action),
      target: target || 'Unknown Target',
      reason: reason || 'AI recommended containment advisory.',
      timestamp: new Date().toISOString(),
      status: 'PENDING', // AI CANNOT DIRECTLY EXECUTE - ALWAYS PENDING
      command_executed: null,
      incident_id: incident_id || null,
      alert_id: alert_id || null,
    };
    if (req.actor?.userId) newRecord.owner_id = req.actor.userId;

    if (supabaseServer) {
      try {
        const { data, error } = await supabaseServer.from('response_actions').insert([newRecord]).select();
        if (error) throw error;
        if (Array.isArray(data) && data[0]) Object.assign(newRecord, data[0]);
      } catch (err: any) {
        return res.status(500).json({ error: err?.message || 'Failed to persist response recommendation.' });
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

  app.post('/api/response-actions/decide', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const { action_id, decision, ttl_minutes, dry_run = false } = req.body || {};
    if (decision !== 'APPROVED' && decision !== 'REJECTED') {
      return res.status(400).json({ error: 'Decision must be APPROVED or REJECTED.' });
    }

    let record: Record<string, any> | undefined;
    if (supabaseServer) {
      let q = supabaseServer.from('response_actions').select('*').eq('id', action_id).limit(1);
      if (req.actor?.userId) q = q.eq('owner_id', req.actor.userId);
      const { data } = await q;
      record = Array.isArray(data) ? data[0] : undefined;
    } else {
      record = memoryResponseActions.find(
        (a) => a.id === action_id && (!req.actor?.userId || a.owner_id === req.actor.userId)
      );
    }

    if (!record) {
      return res.status(404).json({ error: 'Response action record not found.' });
    }

    const oldStatus = record.status;
    const actorName = req.actor?.email || 'SOC Lead';
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const ttlMin = typeof ttl_minutes === 'number' && ttl_minutes > 0 ? Math.min(43200, Math.round(ttl_minutes)) : 60;
    const expiresAt = decision === 'APPROVED' && String(record.action).toUpperCase() === 'BLOCK_IP'
      ? new Date(nowMs + ttlMin * 60_000).toISOString()
      : null;

    let nextStatus: string = decision;
    let cmd: string | null = null;

    if (decision === 'APPROVED') {
      const act = String(record.action).toUpperCase();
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
          await new Promise<void>((resolve) => {
            const p = spawn(pythonBin, ['-c', pyCmd], { cwd: process.cwd(), timeout: 5000 });
            p.on('close', () => resolve());
            p.on('error', () => resolve());
          });
          nextStatus = 'EXECUTED';
        } catch {
          nextStatus = 'SIMULATED';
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
        .eq('id', action_id);
      if (req.actor?.userId) upd = upd.eq('owner_id', req.actor.userId);
      const { data, error } = await upd.select();
      if (error) {
        return res.status(500).json({ error: error.message });
      }
      if (Array.isArray(data) && data[0]) record = data[0];
    } else {
      record.approved_by = actorName;
      record.status = nextStatus;
      record.command_executed = cmd;
      record.timestamp = nowIso;
      if (expiresAt) {
        record.ttl_minutes = ttlMin;
        record.expires_at = expiresAt;
      }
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
      await updateIncidentStatusIfPresent(record.incident_id, incNext, req.actor?.userId);
      soarDispatched = await dispatchSoarWebhook({
        event: 'response_action_approved',
        action: record.action,
        target: record.target,
        approved_by: actorName,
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
      new_value: { status: nextStatus, action: record.action, target: record.target, command_executed: cmd },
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
          await new Promise<void>((resolve) => {
            const p = spawn(pythonBin, ['-c', pyCmd], { cwd: process.cwd(), timeout: 5000 });
            p.on('close', () => resolve());
            p.on('error', () => resolve());
          });
          unblockStatus = 'EXECUTED';
        } catch {
          unblockStatus = 'SIMULATED';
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
        await supabaseServer
          .from('response_actions')
          .update({ status: 'EXPIRED' })
          .eq('id', rec.id);
        await supabaseServer.from('response_actions').insert([unblockRecord]);
      } else {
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

  app.post('/api/response-actions/sweep-expired', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const rolledBack = await sweepExpiredBlockIps(req.actor?.userId ?? null);
    return res.json({ ok: true, rolled_back_count: rolledBack.length, rolled_back: rolledBack });
  });

  // Execute Direct Simulated Response Action Endpoint (BLOCK_IP, UNBLOCK_IP, ISOLATE_HOST, MONITOR_HOST, INVESTIGATE_HOST)
  app.post('/api/response-actions/execute-simulated', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const { action, target, reason, incident_id } = req.body || {};
    const dbAction = normalizeDbResponseAction(action);
    const actionUpper = dbAction.toUpperCase();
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
        return res.status(500).json({ error: error.message });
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

  // Embed Resolved Incident into pgvector Knowledge Base
  app.post('/api/incidents/embed', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const { incident } = req.body || {};
    if (!incident || typeof incident !== 'object') {
      return res.status(400).json({ error: 'incident object is required.' });
    }
    const result = await embedResolvedIncident({
      ai,
      supabaseClient: supabaseServer,
      incident,
      ownerId: req.actor?.userId ?? null,
    });
    if (!result.ok) {
      return res.status(500).json({ error: result.reason || 'Failed to embed incident.' });
    }
    return res.json(result);
  });

  // Live Tenant PDF Report Export backed by backend/reports/generator.py
  app.post('/api/reports/export-pdf', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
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

      if (supabaseServer) {
        let evQ = supabaseServer.from('network_events').select('id', { count: 'exact', head: true });
        let alQ = supabaseServer.from('alerts').select('id, event, severity, ip, asset, status, timestamp, payload_snippet').order('timestamp', { ascending: false }).limit(200);
        let incQ = supabaseServer.from('incidents').select('id, title, severity, status, source_ip, created_at').order('created_at', { ascending: false }).limit(50);
        let actQ = supabaseServer.from('response_actions').select('action, target, status, timestamp').order('timestamp', { ascending: false }).limit(25);

        if (ownerId) {
          evQ = evQ.eq('owner_id', ownerId);
          alQ = alQ.eq('owner_id', ownerId);
          incQ = incQ.eq('owner_id', ownerId);
          actQ = actQ.eq('owner_id', ownerId);
        }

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
      return res.status(500).json({ error: err?.message || 'Failed to generate PDF report.' });
    }
  });

  // Sync CISA KEV Threat Intel Feed into tenant threat_indicators
  app.post('/api/threat-intel/sync', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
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
          return res.status(500).json({ error: error.message });
        }
      }

      return res.json({ ok: true, synced: records.length, source: 'CISA_KEV' });
    } catch (err: any) {
      return res.status(500).json({ error: err?.message || 'Failed to sync CISA KEV feed.' });
    }
  });

  // External Reputation Lookup (AbuseIPDB, VirusTotal, AlienVault OTX) with Supabase caching
  app.post('/api/threat-intel/lookup', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const indicator = String(req.body?.indicator || '').trim();
    if (!indicator) {
      return res.status(400).json({ error: 'indicator string is required.' });
    }
    const ownerId = req.actor?.userId ?? null;
    const isIp = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(indicator);
    const isHash = /^[a-fA-F0-9]{32,64}$/.test(indicator);
    const findings: Array<{ provider: string; risk_score: number; attack_type: string; evidence: string }> = [];

    const abuseKey = (process.env.ABUSEIPDB_API_KEY || '').trim();
    if (abuseKey && isIp) {
      try {
        const r = await fetch(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(indicator)}&maxAgeInDays=90`, {
          headers: { Key: abuseKey, Accept: 'application/json' },
          signal: AbortSignal.timeout(6000),
        });
        if (r.ok) {
          const body: any = await r.json();
          const score = Number(body?.data?.abuseConfidenceScore || 0);
          if (score > 0) {
            findings.push({
              provider: 'AbuseIPDB',
              risk_score: score,
              attack_type: body?.data?.usageType || 'AbuseIPDB Reported IP',
              evidence: `${body?.data?.totalReports || 0} abuse reports (${score}% confidence)`,
            });
          }
        }
      } catch { /* non-fatal */ }
    }

    const vtKey = (process.env.VIRUSTOTAL_API_KEY || '').trim();
    if (vtKey) {
      try {
        const vtPath = isIp ? `ip_addresses/${indicator}` : isHash ? `files/${indicator}` : `domains/${indicator}`;
        const r = await fetch(`https://www.virustotal.com/api/v3/${vtPath}`, {
          headers: { 'x-apikey': vtKey },
          signal: AbortSignal.timeout(6000),
        });
        if (r.ok) {
          const body: any = await r.json();
          const stats = body?.data?.attributes?.last_analysis_stats || {};
          const mal = Number(stats.malicious || 0);
          const susp = Number(stats.suspicious || 0);
          if (mal + susp > 0) {
            findings.push({
              provider: 'VirusTotal',
              risk_score: Math.min(100, mal * 15 + susp * 5),
              attack_type: 'VirusTotal Malicious Indicator',
              evidence: `${mal} malicious / ${susp} suspicious engines`,
            });
          }
        }
      } catch { /* non-fatal */ }
    }

    const otxKey = (process.env.OTX_API_KEY || '').trim();
    if (otxKey) {
      try {
        const sec = isIp ? 'IPv4' : isHash ? 'file' : 'domain';
        const r = await fetch(`https://otx.alienvault.com/api/v1/indicators/${sec}/${encodeURIComponent(indicator)}/general`, {
          headers: { 'X-OTX-API-KEY': otxKey },
          signal: AbortSignal.timeout(6000),
        });
        if (r.ok) {
          const body: any = await r.json();
          const pulses = Number(body?.pulse_info?.count || 0);
          if (pulses > 0) {
            findings.push({
              provider: 'AlienVaultOTX',
              risk_score: Math.min(100, 45 + pulses * 8),
              attack_type: 'AlienVault OTX Pulse Match',
              evidence: `${pulses} OTX threat pulse(s)`,
            });
          }
        }
      } catch { /* non-fatal */ }
    }

    const configuredProviders = [
      ...(abuseKey ? ['AbuseIPDB'] : []),
      ...(vtKey ? ['VirusTotal'] : []),
      ...(otxKey ? ['AlienVaultOTX'] : []),
    ];

    if (findings.length > 0 && supabaseServer) {
      const top = findings.sort((a, b) => b.risk_score - a.risk_score)[0];
      const idSeed = `${ownerId || ''}:EXT:${indicator}`;
      const hash = crypto.createHash('sha256').update(idSeed).digest('hex');
      const uuid = `${hash.slice(0, 8)}-${hash.slice(8, 12)}-4${hash.slice(13, 16)}-8${hash.slice(17, 20)}-${hash.slice(20, 32)}`;
      await supabaseServer.from('threat_indicators').upsert(
        [
          {
            id: uuid,
            ...(ownerId ? { owner_id: ownerId } : {}),
            origin: indicator,
            target: top.provider,
            origin_code: isIp ? 'IP' : isHash ? 'HASH' : 'DOM',
            target_code: 'EXT',
            risk_score: top.risk_score,
            risk_label: top.risk_score >= 85 ? 'CRITICAL' : top.risk_score >= 60 ? 'HIGH' : 'MEDIUM',
            attack_type: `${top.attack_type} (${top.evidence})`.slice(0, 160),
            is_isolated: false,
            last_updated: new Date().toISOString(),
          },
        ],
        { onConflict: 'id' }
      );
    }

    return res.json({
      indicator,
      configured_providers: configuredProviders,
      findings,
      cached: findings.length > 0 && Boolean(supabaseServer),
    });
  });

  // On-Demand PCAP Upload & StreamTelemetryWorker Evaluation
  app.post('/api/ingest/pcap', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    try {
      const { filename = 'upload.pcap', contentBase64 } = req.body || {};
      if (!contentBase64 || typeof contentBase64 !== 'string') {
        return res.status(400).json({ error: 'contentBase64 string is required.' });
      }
      const buffer = Buffer.from(contentBase64, 'base64');
      const parsedEvents = parsePcapBuffer(buffer, String(filename), 200);
      if (parsedEvents.length === 0) {
        return res.status(400).json({ error: 'No IPv4 packets found in PCAP capture.' });
      }

      const ownerId = req.actor?.userId ?? null;
      const ownedEvents = ownerId ? stampTenantOwner(parsedEvents, ownerId) : parsedEvents;

      let generatedAlerts: any[] = [];
      let correlatedIncidents: any[] = [];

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
        const parsedRes = JSON.parse(pyOut.trim() || '{}');
        if (Array.isArray(parsedRes.alerts)) generatedAlerts = parsedRes.alerts;
        if (Array.isArray(parsedRes.incidents)) correlatedIncidents = parsedRes.incidents;
      } catch {
        // Non-fatal if Python ML worker is unavailable; network_events are still persisted
      }

      if (supabaseServer) {
        const { error: evErr } = await supabaseServer
          .from('network_events')
          .upsert(ownedEvents, { onConflict: 'id' });
        if (evErr) throw evErr;

        if (generatedAlerts.length > 0) {
          const ownedAlerts = ownerId ? stampTenantOwner(generatedAlerts, ownerId) : generatedAlerts;
          await supabaseServer.from('alerts').upsert(ownedAlerts, { onConflict: 'id' });
        }
        if (correlatedIncidents.length > 0) {
          const ownedInc = ownerId ? stampTenantOwner(correlatedIncidents, ownerId) : correlatedIncidents;
          await supabaseServer.from('incidents').upsert(ownedInc, { onConflict: 'id' });
        }
      }

      return res.json({
        ok: true,
        filename: String(filename),
        packets_parsed: parsedEvents.length,
        events_ingested: ownedEvents.length,
        alerts_generated: generatedAlerts.length,
        incidents_correlated: correlatedIncidents.length,
      });
    } catch (err: any) {
      return res.status(400).json({ error: err?.message || 'Failed to parse PCAP capture.' });
    }
  });

  // ML Anomaly Ops Status & Explainability
  app.get('/api/ml/status', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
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

      return res.json({
        metadata,
        benchmark_models: benchmarkModels,
        recent_ml_alerts: mlAlerts,
      });
    } catch (err: any) {
      return res.status(500).json({ error: err?.message || 'Failed to read ML status.' });
    }
  });

  app.post('/api/ml/feedback', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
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

  // Retrain IsolationForest ML Model from Tenant Telemetry (excluding DISMISSED false-positive sources)
  app.post('/api/ml/retrain', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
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
        'from backend.ml.train import ModelTrainer',
        'events = json.loads(sys.stdin.read() or "[]")',
        'res = ModelTrainer().retrain_from_events(events)',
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

  // Seed MITRE ATT&CK TTPs & Runbooks into pgvector security_knowledge_embeddings
  app.post('/api/knowledge/seed-mitre', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!ai || !supabaseServer) {
      return res.status(503).json({
        error: 'Both GEMINI_API_KEY and Supabase server client are required to embed MITRE ATT&CK knowledge.',
      });
    }
    const ownerId = req.actor?.userId ?? null;
    const embeddingModel = (process.env.GEMINI_EMBEDDING_MODEL || 'gemini-embedding-001').trim();
    const ttps = [
      { id: 'T1110', title: 'T1110 Brute Force', content: 'MITRE ATT&CK T1110 Brute Force: Repeated failed logins (HTTP 401/403, SSH auth failures). Runbook: Rate-limit origin ASN/IP, lock targeted account, inspect auth-gateway logs.' },
      { id: 'T1498', title: 'T1498 Network Denial of Service', content: 'MITRE ATT&CK T1498 Network DoS: High SYN packet rate or UDP amplification surge targeting ingress gateways. Runbook: Apply SYN cookies, edge DROP/BGP Flowspec filter, verify upstream scrubbing.' },
      { id: 'T1046', title: 'T1046 Network Service Discovery', content: 'MITRE ATT&CK T1046 Network Service Discovery: Sequential port scanning across multiple destination ports from one source IP. Runbook: Block scanner IP and audit exposed services.' },
      { id: 'T1071', title: 'T1071 Application Layer Protocol (C2)', content: 'MITRE ATT&CK T1071 C2 Beaconing: Periodic outbound TLS/HTTP/DNS callbacks to untrusted external C2 infrastructure. Runbook: Isolate compromised host VLAN and capture PCAP.' },
      { id: 'T1190', title: 'T1190 Exploit Public-Facing Application', content: 'MITRE ATT&CK T1190 Web Exploitation: SQLi, XSS, or command injection payloads targeting web frontends. Runbook: Deploy WAF PCRE block rule and inspect application stack traces.' },
      { id: 'T1048', title: 'T1048 Exfiltration Over Alternative Protocol', content: 'MITRE ATT&CK T1048 Data Exfiltration: Abnormal outbound byte spikes or non-standard port transfers. Runbook: Monitor host egress, revoke credentials, and quarantine endpoint.' },
    ];

    try {
      const rows: Record<string, any>[] = [];
      for (const ttp of ttps) {
        const embRes = await ai.models.embedContent({
          model: embeddingModel,
          contents: ttp.content,
          config: { outputDimensionality: 768 },
        });
        const values = embRes?.embeddings?.[0]?.values || (embRes as any)?.embedding?.values;
        if (!Array.isArray(values) || values.length === 0) continue;
        rows.push({
          ...(ownerId ? { owner_id: ownerId } : {}),
          source_type: 'mitre_ttp',
          source_id: ttp.id,
          title: ttp.title,
          content: ttp.content,
          metadata: { framework: 'MITRE ATT&CK', technique_id: ttp.id },
          embedding: values,
        });
      }

      if (rows.length > 0) {
        const { error } = await supabaseServer
          .from('security_knowledge_embeddings')
          .upsert(rows, { onConflict: 'owner_id,source_type,source_id' });
        if (error) return res.status(500).json({ error: error.message });
      }

      return res.json({ ok: true, seeded: rows.length });
    } catch (err: any) {
      return res.status(500).json({ error: err?.message || 'Failed to seed MITRE ATT&CK knowledge.' });
    }
  });

  // Multi-channel SOAR Notification Dispatch (Slack, Discord, Teams, PagerDuty, SMTP)
  app.post('/api/integrations/notify', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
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
      return res.status(500).json({ error: err?.message || 'Notification dispatch failed.' });
    }
  });

  // Team / Organization Multi-Tenancy Endpoints
  app.get('/api/orgs', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.json({ organizations: [], active_org_id: null });
    }
    const [{ data: memberships }, { data: profileRow }] = await Promise.all([
      supabaseServer
        .from('organization_members')
        .select('org_id, role, organizations(id, name, slug, created_at)')
        .eq('user_id', req.actor.userId),
      supabaseServer
        .from('user_profiles')
        .select('org_id')
        .or(`id.eq.${req.actor.userId},user_id.eq.${req.actor.userId}`)
        .limit(1)
        .maybeSingle(),
    ]);
    return res.json({
      organizations: Array.isArray(memberships) ? memberships : [],
      active_org_id: profileRow?.org_id ?? null,
    });
  });

  app.post('/api/orgs', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.status(503).json({ error: 'Authenticated Supabase session required.' });
    }
    const name = String(req.body?.name || '').trim();
    if (!name) return res.status(400).json({ error: 'Organization name is required.' });
    const slug = `${name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')}-${crypto.randomBytes(2).toString('hex')}`;
    const { data: org, error: orgErr } = await supabaseServer
      .from('organizations')
      .insert([{ name, slug, created_by: req.actor.userId }])
      .select()
      .single();
    if (orgErr || !org) {
      return res.status(500).json({ error: orgErr?.message || 'Failed to create organization.' });
    }
    await supabaseServer.from('organization_members').insert([
      { org_id: org.id, user_id: req.actor.userId, role: 'ADMIN' },
    ]);
    await supabaseServer
      .from('user_profiles')
      .update({ org_id: org.id })
      .or(`id.eq.${req.actor.userId},user_id.eq.${req.actor.userId}`);
    return res.json({ ok: true, organization: org });
  });

  app.post('/api/orgs/switch', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.status(503).json({ error: 'Authenticated Supabase session required.' });
    }
    const orgId = req.body?.org_id ? String(req.body.org_id).trim() : null;
    if (orgId) {
      const { data: member } = await supabaseServer
        .from('organization_members')
        .select('org_id')
        .eq('org_id', orgId)
        .eq('user_id', req.actor.userId)
        .maybeSingle();
      if (!member) {
        return res.status(403).json({ error: 'You are not a member of that organization.' });
      }
    }
    const { error } = await supabaseServer
      .from('user_profiles')
      .update({ org_id: orgId })
      .or(`id.eq.${req.actor.userId},user_id.eq.${req.actor.userId}`);
    if (error) {
      return res.status(500).json({ error: error.message });
    }
    return res.json({ ok: true, active_org_id: orgId });
  });

  app.get('/api/orgs/:orgId/members', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.json({ members: [] });
    }
    const { orgId } = req.params;
    const { data: myMembership } = await supabaseServer
      .from('organization_members')
      .select('role')
      .eq('org_id', orgId)
      .eq('user_id', req.actor.userId)
      .maybeSingle();
    if (!myMembership) {
      return res.status(403).json({ error: 'Access denied to this organization.' });
    }
    const { data: rows, error } = await supabaseServer
      .from('organization_members')
      .select('org_id, user_id, role, created_at')
      .eq('org_id', orgId);
    if (error) {
      return res.status(500).json({ error: error.message });
    }
    const userIds = (rows || []).map((r: any) => r.user_id).filter(Boolean);
    let profilesById: Record<string, { email?: string; name?: string }> = {};
    if (userIds.length > 0) {
      const { data: profs } = await supabaseServer
        .from('user_profiles')
        .select('id, user_id, email, name');
      for (const p of profs || []) {
        if (p.id) profilesById[p.id] = { email: p.email, name: p.name };
        if (p.user_id) profilesById[p.user_id] = { email: p.email, name: p.name };
      }
    }
    const members = (rows || []).map((r: any) => ({
      ...r,
      email: profilesById[r.user_id]?.email || r.user_id,
      name: profilesById[r.user_id]?.name || 'SOC Member',
    }));
    return res.json({ members, requester_role: myMembership.role });
  });

  app.post('/api/orgs/:orgId/invite', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.status(503).json({ error: 'Authenticated Supabase session required.' });
    }
    const { orgId } = req.params;
    const email = String(req.body?.email || '').trim().toLowerCase();
    const invitedRole = String(req.body?.role || 'ANALYST').toUpperCase();
    const allowedRoles = ['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'];
    if (!email || !allowedRoles.includes(invitedRole)) {
      return res.status(400).json({ error: 'Valid email and role (ADMIN, SOC_LEAD, ANALYST, VIEWER) are required.' });
    }
    const { data: requester } = await supabaseServer
      .from('organization_members')
      .select('role')
      .eq('org_id', orgId)
      .eq('user_id', req.actor.userId)
      .maybeSingle();
    if (!requester || !['ADMIN', 'SOC_LEAD'].includes(requester.role)) {
      return res.status(403).json({ error: 'Only organization ADMIN or SOC_LEAD can invite members.' });
    }
    const { data: targetProfile } = await supabaseServer
      .from('user_profiles')
      .select('id, user_id, email, name, org_id')
      .ilike('email', email)
      .limit(1)
      .maybeSingle();
    const targetUserId = targetProfile?.user_id || targetProfile?.id;
    if (!targetUserId) {
      return res.status(404).json({ error: `No registered CyberOrbit user found with email ${email}. Ask them to sign up first.` });
    }
    const { error: upsertErr } = await supabaseServer
      .from('organization_members')
      .upsert([{ org_id: orgId, user_id: targetUserId, role: invitedRole }], { onConflict: 'org_id,user_id' });
    if (upsertErr) {
      return res.status(500).json({ error: upsertErr.message });
    }
    if (!targetProfile.org_id) {
      await supabaseServer
        .from('user_profiles')
        .update({ org_id: orgId })
        .or(`id.eq.${targetUserId},user_id.eq.${targetUserId}`);
    }
    await supabaseServer.from('audit_logs').insert([
      {
        id: `aud-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        user: req.actor.email || 'admin',
        action: 'USER_ROLE_CHANGED',
        entity: `${orgId}:${email}`,
        new_value: { org_id: orgId, role: invitedRole, invited_email: email },
        owner_id: req.actor.userId,
        timestamp: new Date().toISOString(),
      },
    ]);
    return res.json({
      ok: true,
      member: { org_id: orgId, user_id: targetUserId, email: targetProfile.email, name: targetProfile.name, role: invitedRole },
    });
  });

  app.patch('/api/orgs/:orgId/members/:userId', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.status(503).json({ error: 'Authenticated Supabase session required.' });
    }
    const { orgId, userId } = req.params;
    const nextRole = String(req.body?.role || '').toUpperCase();
    if (!['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'].includes(nextRole)) {
      return res.status(400).json({ error: 'Invalid role.' });
    }
    const { data: requester } = await supabaseServer
      .from('organization_members')
      .select('role')
      .eq('org_id', orgId)
      .eq('user_id', req.actor.userId)
      .maybeSingle();
    if (!requester || requester.role !== 'ADMIN') {
      return res.status(403).json({ error: 'Only organization ADMINs can change member roles.' });
    }
    const { error } = await supabaseServer
      .from('organization_members')
      .update({ role: nextRole })
      .eq('org_id', orgId)
      .eq('user_id', userId);
    if (error) {
      return res.status(500).json({ error: error.message });
    }
    await supabaseServer.from('audit_logs').insert([
      {
        id: `aud-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        user: req.actor.email || 'admin',
        action: 'USER_ROLE_CHANGED',
        entity: `${orgId}:${userId}`,
        new_value: { org_id: orgId, user_id: userId, role: nextRole },
        owner_id: req.actor.userId,
        timestamp: new Date().toISOString(),
      },
    ]);
    return res.json({ ok: true, user_id: userId, role: nextRole });
  });

  // Live Sensor Onboarding & Heartbeat Monitor Endpoints
  app.get('/api/sensors/heartbeat', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.json({ sensors: [], total_events_last_60s: 0, global_eps: 0 });
    }
    const sinceIso = new Date(Date.now() - 60_000).toISOString();
    const [{ data: tokens }, { data: recentEvents }] = await Promise.all([
      supabaseServer
        .from('collector_tokens')
        .select('id, label, token_prefix, is_active, last_used_at, created_at')
        .eq('owner_id', req.actor.userId)
        .order('created_at', { ascending: false }),
      supabaseServer
        .from('network_events')
        .select('source')
        .eq('owner_id', req.actor.userId)
        .gte('timestamp', sinceIso)
        .limit(1000),
    ]);

    const totalEvents60s = Array.isArray(recentEvents) ? recentEvents.length : 0;
    const globalEps = Number((totalEvents60s / 60).toFixed(2));
    const sourceCounts: Record<string, number> = {};
    for (const ev of recentEvents || []) {
      const src = String(ev?.source || 'unknown').toLowerCase();
      sourceCounts[src] = (sourceCounts[src] || 0) + 1;
    }

    const nowMs = Date.now();
    const sensors = (tokens || []).map((t: any) => {
      const lastUsedMs = t.last_used_at ? new Date(t.last_used_at).getTime() : 0;
      const ageSec = lastUsedMs ? (nowMs - lastUsedMs) / 1000 : Infinity;
      let status: 'ONLINE' | 'IDLE' | 'OFFLINE' | 'REVOKED' = 'OFFLINE';
      if (!t.is_active) status = 'REVOKED';
      else if (ageSec <= 120) status = 'ONLINE';
      else if (ageSec <= 900) status = 'IDLE';

      const labelLower = String(t.label || '').toLowerCase();
      let matchedCount = 0;
      for (const [src, cnt] of Object.entries(sourceCounts)) {
        if (labelLower.includes(src) || src.includes(labelLower)) matchedCount += cnt;
      }
      const sensorEps = matchedCount > 0 ? Number((matchedCount / 60).toFixed(2)) : status === 'ONLINE' ? globalEps : 0;
      return {
        ...t,
        status,
        events_per_sec: sensorEps,
      };
    });

    return res.json({
      sensors,
      total_events_last_60s: totalEvents60s,
      global_eps: globalEps,
      source_counts: sourceCounts,
    });
  });

  app.post('/api/sensors/tokens', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.status(503).json({ error: 'Authenticated Supabase session required.' });
    }
    const label = String(req.body?.label || 'Production Sensor').trim().slice(0, 80);
    const rawToken = `cb_col_${crypto.randomBytes(24).toString('hex')}`;
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
    const tokenPrefix = rawToken.slice(0, 14);
    const { data, error } = await supabaseServer
      .from('collector_tokens')
      .insert([{
        owner_id: req.actor.userId,
        label,
        token_hash: tokenHash,
        token_prefix: tokenPrefix,
        is_active: true,
      }])
      .select('id, label, token_prefix, is_active, last_used_at, created_at')
      .single();
    if (error) {
      return res.status(500).json({ error: error.message });
    }
    return res.json({ ok: true, token: rawToken, record: data });
  });

  app.delete('/api/sensors/tokens/:id', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (!supabaseServer || !req.actor?.userId) {
      return res.status(503).json({ error: 'Authenticated Supabase session required.' });
    }
    const { error } = await supabaseServer
      .from('collector_tokens')
      .update({ is_active: false })
      .eq('id', req.params.id)
      .eq('owner_id', req.actor.userId);
    if (error) {
      return res.status(500).json({ error: error.message });
    }
    return res.json({ ok: true, id: req.params.id });
  });

  // Configurable SOAR Playbooks (If-This-Then-That)
  const memorySoarPlaybooks: any[] = [];

  app.get('/api/playbooks', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    if (supabaseServer && req.actor?.userId) {
      const { data, error } = await supabaseServer
        .from('soar_playbooks')
        .select('*')
        .eq('owner_id', req.actor.userId)
        .order('created_at', { ascending: false });
      if (!error && Array.isArray(data)) {
        return res.json({ playbooks: data });
      }
    }
    const list = req.actor?.userId
      ? memorySoarPlaybooks.filter((p) => p.owner_id === req.actor?.userId)
      : memorySoarPlaybooks;
    return res.json({ playbooks: list });
  });

  app.post('/api/playbooks', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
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
      const { data, error } = await supabaseServer
        .from('soar_playbooks')
        .insert([record])
        .select()
        .single();
      if (error) return res.status(500).json({ error: error.message });
      return res.json({ ok: true, playbook: data });
    }
    memorySoarPlaybooks.unshift(record);
    return res.json({ ok: true, playbook: record });
  });

  app.patch('/api/playbooks/:id', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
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
      if (error) return res.status(500).json({ error: error.message });
      return res.json({ ok: true, playbook: data });
    }
    const found = memorySoarPlaybooks.find((p) => p.id === id);
    if (!found) return res.status(404).json({ error: 'Playbook not found.' });
    Object.assign(found, patch);
    return res.json({ ok: true, playbook: found });
  });

  app.delete('/api/playbooks/:id', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const { id } = req.params;
    if (supabaseServer && req.actor?.userId) {
      const { error } = await supabaseServer
        .from('soar_playbooks')
        .delete()
        .eq('id', id)
        .eq('owner_id', req.actor.userId);
      if (error) return res.status(500).json({ error: error.message });
      return res.json({ ok: true, id });
    }
    const idx = memorySoarPlaybooks.findIndex((p) => p.id === id);
    if (idx >= 0) memorySoarPlaybooks.splice(idx, 1);
    return res.json({ ok: true, id });
  });

  app.post('/api/playbooks/evaluate', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const severity = String(req.body?.severity || 'CRITICAL').toUpperCase();
    const ip = String(req.body?.ip || '185.220.101.47').trim();
    const asset = String(req.body?.asset || 'edge-api-01').trim();
    const eventName = String(req.body?.event || 'Critical Threat Intel Match').trim();
    let threatIntelMatch = Boolean(req.body?.threat_intel_match);

    if (!threatIntelMatch && supabaseServer && ip) {
      const { data: ioc } = await supabaseServer
        .from('threat_indicators')
        .select('id')
        .eq('indicator', ip)
        .limit(1)
        .maybeSingle();
      if (ioc) threatIntelMatch = true;
    }

    let playbooks: any[] = memorySoarPlaybooks;
    if (supabaseServer && req.actor?.userId) {
      const { data } = await supabaseServer
        .from('soar_playbooks')
        .select('*')
        .eq('owner_id', req.actor.userId)
        .eq('enabled', true);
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

      if (pb.action_auto_create_incident && supabaseServer && req.actor?.userId) {
        incidentId = `inc-pb-${Date.now()}-${Math.floor(Math.random() * 1000)}`;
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
        await supabaseServer
          .from('soar_playbooks')
          .update({
            execution_count: Number(pb.execution_count || 0) + 1,
            last_triggered_at: nowIso,
            updated_at: nowIso,
          })
          .eq('id', pb.id);
      } else {
        pb.execution_count = Number(pb.execution_count || 0) + 1;
        pb.last_triggered_at = nowIso;
      }

      matchedResults.push({
        playbook_id: pb.id,
        playbook_name: pb.name,
        incident_id: incidentId,
        queued_action_id: queuedActionId,
        webhook_sent: webhookSent,
      });
    }

    return res.json({
      ok: true,
      evaluated_count: playbooks.length,
      triggered_count: matchedResults.length,
      triggered: matchedResults,
    });
  });

  // STIX / TAXII 2.1 Feed Polling Endpoint
  app.post('/api/threat-intel/sync-taxii', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    try {
      const collectionUrl = String(req.body?.collection_url || process.env.TAXII_COLLECTION_URL || '').trim();
      if (!collectionUrl) {
        return res.status(400).json({ error: 'Provide collection_url or set TAXII_COLLECTION_URL.' });
      }
      const taxiiResp = await fetch(collectionUrl, {
        headers: { Accept: 'application/taxii+json;version=2.1, application/json' },
        signal: AbortSignal.timeout(10_000),
      });
      if (!taxiiResp.ok) {
        return res.status(502).json({ error: `TAXII endpoint returned HTTP ${taxiiResp.status}` });
      }
      const bundle: any = await taxiiResp.json();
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
        if (error) return res.status(500).json({ error: error.message });
      }
      return res.json({ ok: true, synced: Array.isArray(records) ? records.length : 0, source: 'STIX_TAXII_2_1' });
    } catch (err: any) {
      return res.status(500).json({ error: err?.message || 'TAXII 2.1 sync failed.' });
    }
  });

  // Automated Scheduled Report Digest Configuration (Supabase-persisted per owner_id/org_id)
  const memoryReportSchedules = new Map<string, { enabled: boolean; cadence: 'daily' | 'weekly'; last_run_at: string | null }>();
  const reportScheduleTimers = new Map<string, ReturnType<typeof setInterval>>();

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

  app.get('/api/reports/schedule', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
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

  app.post('/api/reports/schedule', requireRole(['ADMIN', 'SOC_LEAD'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const ownerId = req.actor?.userId ?? null;
    const key = ownerId || 'default';
    const enabled = Boolean(req.body?.enabled);
    const cadence: 'daily' | 'weekly' = req.body?.cadence === 'weekly' ? 'weekly' : 'daily';
    const orgId = typeof req.body?.org_id === 'string' && req.body.org_id ? req.body.org_id : null;
    const nowIso = new Date().toISOString();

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
        return res.status(500).json({ error: error.message });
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

  // Explicit JSON 404 for unknown /api/* routes (prevents SPA HTML fallback on bad API paths)
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Explicit JSON error handler for /api/* (e.g. malformed JSON bodies from express.json())
  app.use('/api', (err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    const status = err?.status || err?.statusCode || 500;
    res.status(status).json({ error: err?.message || 'Internal server error.' });
  });

  // Vite middleware or production build handling
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
