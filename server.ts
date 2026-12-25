import { EventEmitter } from 'node:events';
import express from 'express';
import path from 'path';
import { GoogleGenAI } from '@google/genai';
import { createClient } from '@supabase/supabase-js';
import dotenv from 'dotenv';
import {
  AuthenticatedRequest,
  applyTenantOrOrgFilter,
  createRateLimiter,
  createSupabaseAuthMiddleware,
  requireRole,
  resolveActiveOrgId,
} from './src/lib/serverSecurity';
import { securityHeadersAndCorsMiddleware } from './server/middleware/security';
import { safeErrorResponse } from './server/lib/errors';
import { validateApiBaseline } from './server/middleware/validate';
import {
  canStreamAlertToSubscriber,
  deterministicUuidFromSeed,
  ensureUuid,
  isSafeRegexPattern,
  MAX_PCAP_UPLOAD_BYTES,
  tenantScopedUuid,
} from './server/lib/helpers';
import { createHealthRouter } from './server/routes/health';
import { createOrgsRouter } from './server/routes/orgs';
import { createSensorsRouter } from './server/routes/sensors';
import { createMlRouter } from './server/routes/ml';
import { createPlaybooksRouter } from './server/routes/playbooks';
import { createAiRouter } from './server/routes/ai';
import { createIngestRouter } from './server/routes/ingest';
import { createResponseRouter } from './server/routes/response';
import { createDetectionRouter } from './server/routes/detection';
import { createReportsRouter } from './server/routes/reports';
import { createSuppressionRouter } from './server/routes/suppression';
import { DEFAULT_PROTECTED_ASSETS, type ProtectedAssetEntry } from './server/lib/cidr';
import { isSuppressionRuleActive, type SuppressionRule } from './server/lib/suppression';
import { LlmGateway } from './server/llm/gateway';
import { computeAuditRowHash } from './server/policy/engine';

dotenv.config();

export {
  canStreamAlertToSubscriber,
  deterministicUuidFromSeed,
  ensureUuid,
  isSafeRegexPattern,
  MAX_PCAP_UPLOAD_BYTES,
  tenantScopedUuid,
};

export function createApiApp() {
  const app = express();
  const geminiModel = (process.env.GEMINI_MODEL || 'gemini-3.5-flash-lite').trim();

  function parseGeminiJson(rawText: string) {
    const cleaned = rawText
      .replace(/^```(?:json)?\s*/i, '')
      .replace(/\s*```$/i, '')
      .trim();
    return JSON.parse(cleaned || '{}');
  }

  app.set('trust proxy', 1);
  app.use(express.json({ limit: '12mb' }));
  app.use(securityHeadersAndCorsMiddleware);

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
  const llmGateway = new LlmGateway({
    aiClient: ai,
    model: geminiModel,
    maxInputChars: Number(process.env.LLM_MAX_INPUT_CHARS || 6000),
    maxOutputTokens: Number(process.env.LLM_MAX_OUTPUT_TOKENS || 800),
    maxCallsPerHour: Number(process.env.LLM_MAX_CALLS_PER_HOUR || 120),
  });

  const supabaseUrl = (process.env.SUPABASE_URL || process.env.VITE_SUPABASE_URL || '').trim();
  const supabaseKey = (
    process.env.SUPABASE_SERVICE_ROLE_KEY ||
    process.env.SUPABASE_ANON_KEY ||
    process.env.VITE_SUPABASE_ANON_KEY ||
    ''
  ).trim();
  const supabaseServer =
    supabaseUrl && supabaseKey ? createClient(supabaseUrl, supabaseKey) : null;

  const requireApiAuth = process.env.REQUIRE_API_AUTH !== 'false';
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

  app.use(
    createHealthRouter({
      supabaseServer,
      getMetrics: () => ({ totalHttpRequests, totalApiErrors }),
    })
  );

  app.use('/api', apiRateLimiter, validateApiBaseline, verifySupabaseJwt);

  // Authenticated Role & Tenant Scope Introspection
  app.get('/api/auth/me', requireRole(['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'], requireApiAuth), async (req: AuthenticatedRequest, res) => {
    const userId = req.actor?.userId ?? null;
    const orgId = supabaseServer && userId ? await resolveActiveOrgId(supabaseServer, userId) : null;
    return res.json({
      authenticated: Boolean(req.actor),
      user_id: userId,
      email: req.actor?.email ?? null,
      role: req.actor?.role ?? 'ANALYST',
      org_id: orgId,
      tenant_scoped: Boolean(userId),
    });
  });

  // Shared Response, Audit & SSE Stream State
  const memoryResponseActions: any[] = [];
  const memoryAuditLogs: any[] = [];
  const memoryProtectedAssets: Array<ProtectedAssetEntry & { owner_id?: string | null }> = [];
  const memorySuppressionRules: SuppressionRule[] = [];
  const soarWebhookUrl = (process.env.SOAR_WEBHOOK_URL || '').trim();
  const enableActiveContainment = process.env.ENABLE_ACTIVE_CONTAINMENT === 'true';

  const alertStreamEmitter = new EventEmitter();
  alertStreamEmitter.setMaxListeners(100);
  const recentStreamAlerts: any[] = [];
  const seenStreamAlertIds = new Set<string>();

  function publishStreamAlerts(rows: any[]) {
    for (const row of rows) {
      if (!row || typeof row !== 'object') continue;
      const key = String(row.id || '');
      if (key && seenStreamAlertIds.has(key)) {
        continue;
      }
      if (key) {
        seenStreamAlertIds.add(key);
        if (seenStreamAlertIds.size > 500) {
          const oldest = seenStreamAlertIds.values().next().value;
          if (oldest) seenStreamAlertIds.delete(oldest);
        }
      }
      recentStreamAlerts.unshift(row);
      if (recentStreamAlerts.length > 50) recentStreamAlerts.pop();
      alertStreamEmitter.emit('alert', row);
    }
  }

  async function loadActiveSuppressionRules(
    ownerId?: string | null,
    orgId?: string | null
  ): Promise<SuppressionRule[]> {
    const nowMs = Date.now();
    if (supabaseServer) {
      try {
        let q = supabaseServer
          .from('alert_suppression_rules')
          .select('*')
          .eq('is_active', true)
          .gt('expires_at', new Date(nowMs).toISOString());
        q = applyTenantOrOrgFilter(q, ownerId, orgId);
        const { data } = await q;
        if (Array.isArray(data)) {
          return (data as SuppressionRule[]).filter((r) => isSuppressionRuleActive(r, nowMs));
        }
      } catch {
        // Non-fatal if migration 019 not yet applied
      }
      return [];
    }
    return memorySuppressionRules.filter(
      (r) =>
        isSuppressionRuleActive(r, nowMs) &&
        (!ownerId || r.owner_id === ownerId || (orgId && r.org_id === orgId))
    );
  }

  async function loadProtectedAssets(ownerId?: string | null): Promise<ProtectedAssetEntry[]> {
    const custom: ProtectedAssetEntry[] = [];
    if (supabaseServer && ownerId) {
      try {
        const orgId = await resolveActiveOrgId(supabaseServer, ownerId);
        let q = supabaseServer.from('protected_assets').select('id, cidr, label, reason');
        q = applyTenantOrOrgFilter(q, ownerId, orgId);
        const { data } = await q;
        if (Array.isArray(data)) custom.push(...data);
      } catch {
        // Non-fatal if migration 014 not yet applied
      }
    } else {
      custom.push(...memoryProtectedAssets.filter((p) => !ownerId || p.owner_id === ownerId));
    }
    return [...custom, ...DEFAULT_PROTECTED_ASSETS];
  }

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
    let prevHash: string | null = null;
    if (supabaseServer) {
      try {
        let prevQ = supabaseServer
          .from('audit_logs')
          .select('row_hash')
          .not('row_hash', 'is', null)
          .order('timestamp', { ascending: false })
          .limit(1);
        if (entry.owner_id) prevQ = prevQ.eq('owner_id', entry.owner_id);
        const { data: prevRows } = await prevQ;
        if (Array.isArray(prevRows) && prevRows[0]?.row_hash) {
          prevHash = String(prevRows[0].row_hash);
        }
      } catch {
        // Non-fatal if migration 017 not yet applied
      }
    } else {
      const prevMem = memoryAuditLogs.find(
        (m) => (!entry.owner_id || m.owner_id === entry.owner_id) && m.row_hash
      );
      prevHash = prevMem?.row_hash ? String(prevMem.row_hash) : null;
    }

    const rowHash = computeAuditRowHash(entry, prevHash);
    const chainedEntry = { ...entry, prev_hash: prevHash, row_hash: rowHash };

    if (supabaseServer) {
      try {
        const { error } = await supabaseServer.from('audit_logs').insert([chainedEntry]);
        if (!error) return;
        await supabaseServer.from('audit_logs').insert([entry]);
        return;
      } catch {
        // Fallback to memory buffer if offline
      }
    }
    memoryAuditLogs.unshift(chainedEntry);
  }

  // Mount Domain Routers
  app.use('/api', createAiRouter({ supabaseServer, requireApiAuth, ai, llmGateway, geminiModel, parseGeminiJson }));
  app.use('/api', createIngestRouter({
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
  }));
  app.use('/api', createResponseRouter({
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
  }));
  app.use('/api', createDetectionRouter({ supabaseServer, requireApiAuth, memoryResponseActions, llmGateway }));
  app.use('/api', createReportsRouter({ supabaseServer, requireApiAuth, ai, geminiModel, dispatchSoarWebhook }));
  app.use('/api', createSuppressionRouter({ supabaseServer, requireApiAuth, memorySuppressionRules, persistAuditEntry }));
  app.use('/api', createMlRouter({ supabaseServer, requireApiAuth }));
  app.use('/api', createOrgsRouter({ supabaseServer, requireApiAuth }));
  app.use('/api', createSensorsRouter({ supabaseServer, requireApiAuth }));
  app.use('/api', createPlaybooksRouter({
    supabaseServer,
    requireApiAuth,
    memoryResponseActions,
    dispatchSoarWebhook,
  }));

  // Explicit JSON 404 for unknown /api/* routes
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Explicit JSON error handler for /api/*
  app.use('/api', (err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    const status = Number(err?.status || err?.statusCode || 500);
    if (status === 400 && err instanceof SyntaxError) {
      return res.status(400).json({ error: 'Malformed JSON request body.' });
    }
    if (status >= 400 && status < 500) {
      return res.status(status).json({ error: 'Bad request.' });
    }
    return safeErrorResponse(res, 500, 'Internal server error.', err);
  });

  return app;
}

async function startServer() {
  const app = createApiApp();
  const PORT = Number(process.env.PORT) || 3000;

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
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

if (process.env.CYBERORBIT_NO_AUTOSTART !== 'true') {
  startServer();
}
