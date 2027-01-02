import express from 'express';
import path from 'path';
import { GoogleGenAI } from '@google/genai';
import { createClient } from '@supabase/supabase-js';
import dotenv from 'dotenv';
import {
  AuthenticatedRequest,
  applyTenantOrOrgFilter,
  createSupabaseAuthMiddleware,
  requireRole,
  resolveActiveOrgId,
} from './server/lib/serverSecurity';
import { createRedisSharedStore, createSharedRateLimiter } from './server/lib/redisStore';
import { securityHeadersAndCorsMiddleware } from './server/middleware/security';
import { createStructuredRequestLogger } from './server/middleware/requestLogger';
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
import { createAuthRouter } from './server/routes/auth';
import { createAlertStream } from './server/lib/alertStream';
import { createAuditPersister, VALID_AUDIT_ACTIONS } from './server/lib/auditLog';
import { createHealthRouter } from './server/routes/health';
import { createOrgsRouter } from './server/routes/orgs';
import { createSensorsRouter } from './server/routes/sensors';
import { createMlRouter } from './server/routes/ml';
import { createPlaybooksRouter } from './server/routes/playbooks';
import { createAiRouter } from './server/routes/ai';
import { createIngestRouter } from './server/routes/ingest';
import { createIdentityRouter } from './server/routes/identity';
import { createInvestigationsRouter } from './server/routes/investigations';
import { createAssetsRouter } from './server/routes/assets';
import { createEvidenceRouter } from './server/routes/evidence';
import { createResponseRouter } from './server/routes/response';
import { createDetectionRouter } from './server/routes/detection';
import { createReportsRouter } from './server/routes/reports';
import { createSuppressionRouter } from './server/routes/suppression';
import { DEFAULT_PROTECTED_ASSETS, type ProtectedAssetEntry } from './server/lib/cidr';
import { isSuppressionRuleActive, type SuppressionRule } from './server/lib/suppression';
import { LlmGateway } from './server/llm/gateway';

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

  // Do not trust X-Forwarded-For by default (prevents per-IP rate-limit bypass).
  // Set TRUST_PROXY=1 (or hop count) only when deployed behind a trusted reverse proxy.
  const trustProxyRaw = (process.env.TRUST_PROXY || '').trim();
  const trustProxyHops = /^\d+$/.test(trustProxyRaw) ? Number(trustProxyRaw) : 0;
  app.set('trust proxy', trustProxyHops > 0 ? trustProxyHops : false);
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
  if (process.env.NODE_ENV === 'production' && !requireApiAuth) {
    throw new Error('Refusing to start: API authentication is disabled in production.');
  }
  const sharedStore = createRedisSharedStore();
  const apiRateLimiter = createSharedRateLimiter({
    store: sharedStore,
    windowMs: 60_000,
    maxRequests: 120,
  });
  const verifySupabaseJwt = createSupabaseAuthMiddleware({
    supabaseClient: supabaseServer,
    requireAuth: requireApiAuth,
  });

  let totalHttpRequests = 0;
  let totalApiErrors = 0;
  app.use(createStructuredRequestLogger());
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

  // Shared Response, Audit & SSE Stream State
  const memoryResponseActions: any[] = [];
  const memoryAuditLogs: any[] = [];
  const memoryProtectedAssets: Array<ProtectedAssetEntry & { owner_id?: string | null }> = [];
  const memorySuppressionRules: SuppressionRule[] = [];
  const soarWebhookUrl = (process.env.SOAR_WEBHOOK_URL || '').trim();
  const enableActiveContainment = process.env.ENABLE_ACTIVE_CONTAINMENT === 'true';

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

  const { alertStreamEmitter, recentStreamAlerts, publishStreamAlerts } = createAlertStream();
  const persistAuditEntry = createAuditPersister(supabaseServer, memoryAuditLogs);

  // Mount Domain Routers
  app.use('/api', createAuthRouter({ supabaseServer, requireApiAuth }));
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
  app.use('/api', createIdentityRouter({ supabaseServer, requireApiAuth, memoryAuditLogs }));
  app.use('/api', createInvestigationsRouter({ supabaseServer, requireApiAuth }));
  app.use('/api', createAssetsRouter({ supabaseServer, requireApiAuth }));
  app.use('/api', createEvidenceRouter({ supabaseServer, requireApiAuth }));
  app.use('/api', createMlRouter({ supabaseServer, requireApiAuth, persistAuditEntry }));
  app.use('/api', createOrgsRouter({ supabaseServer, requireApiAuth, persistAuditEntry }));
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

  const HOST = process.env.HOST || '0.0.0.0';
  app.listen(PORT, HOST, () => {
    console.log(`Server running on http://${HOST}:${PORT}`);
  });
}

if (process.env.CYBERORBIT_NO_AUTOSTART !== 'true') {
  startServer();
}
