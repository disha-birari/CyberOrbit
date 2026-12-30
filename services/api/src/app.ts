import crypto from 'node:crypto';
import EventEmitter from 'node:events';
import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import cors from '@fastify/cors';
import { ApiSchemas } from '../../../packages/shared/src/index';
import {
  LlmGateway,
  computeAuditRowHash,
  decidePolicy,
  deriveAutonomyFromDrift,
  inferActionTier,
  runGroundedInvestigation,
  verifyAuditHashChain,
  type LlmClientLike,
} from '../../triage/src/index';
import { DEFAULT_PROTECTED_ASSETS, checkProtectedAsset } from '../../../server/lib/cidr';

export interface TenantActor {
  userId: string;
  email: string;
  role: 'ADMIN' | 'SOC_LEAD' | 'ANALYST' | 'VIEWER';
  orgId: string;
}

export interface FastifyApiOptions {
  requireAuth?: boolean;
  aiClient?: LlmClientLike | null;
  verifyToken?: (token: string) => Promise<TenantActor | null> | TenantActor | null;
  allowedOrigins?: string[];
}

function parseAllowedOrigins(explicit?: string[]): string[] {
  if (Array.isArray(explicit) && explicit.length > 0) {
    return explicit.map((o) => o.trim()).filter(Boolean);
  }
  const raw = String(process.env.CORS_ALLOWED_ORIGINS || '').trim();
  if (!raw) {
    return ['http://localhost:3000', 'http://127.0.0.1:3000'];
  }
  return raw
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean);
}

export async function createFastifyApp(options: FastifyApiOptions = {}): Promise<FastifyInstance> {
  const app = Fastify({ logger: false });
  const allowedOrigins = new Set(parseAllowedOrigins(options.allowedOrigins));
  await app.register(cors, {
    origin: (origin, cb) => {
      if (!origin || allowedOrigins.has(origin)) {
        return cb(null, true);
      }
      return cb(null, false);
    },
  });

  // Fail-closed by default: require verified authentication unless explicitly disabled for isolated local dev
  const requireAuth = options.requireAuth ?? process.env.REQUIRE_API_AUTH !== 'false';
  const verifyToken = options.verifyToken ?? null;
  const llmGateway = new LlmGateway({ aiClient: options.aiClient ?? null });
  const alertBus = new EventEmitter();

  const memoryAlerts: Array<Record<string, any>> = [];
  const memoryActions: Array<Record<string, any>> = [];
  const memoryAuditLogs: Array<Record<string, any>> = [];

  async function resolveActor(req: FastifyRequest): Promise<TenantActor | null> {
    const authHeader = String(req.headers.authorization || '').trim();
    if (!authHeader.toLowerCase().startsWith('bearer ')) return null;
    const token = authHeader.slice(7).trim();
    if (!token || !verifyToken) return null;
    try {
      const verified = await verifyToken(token);
      if (!verified || !verified.userId || !verified.orgId) return null;
      if (!['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'].includes(verified.role)) return null;
      return verified;
    } catch {
      return null;
    }
  }

  function appendAudit(entry: Omit<Record<string, any>, 'prev_hash' | 'row_hash'>) {
    const prevForTenant = memoryAuditLogs.find((r) => r.owner_id === entry.owner_id && r.row_hash);
    const prevHash = prevForTenant ? String(prevForTenant.row_hash) : null;
    const rowHash = computeAuditRowHash(entry, prevHash);
    const full = { ...entry, prev_hash: prevHash, row_hash: rowHash };
    memoryAuditLogs.unshift(full);
    return full;
  }

  async function requireActor(
    req: FastifyRequest,
    reply: FastifyReply,
    allowedRoles: TenantActor['role'][]
  ): Promise<TenantActor | null> {
    const actor = await resolveActor(req);
    if (requireAuth && !actor) {
      reply.code(401).send({ error: 'Authentication required.' });
      return null;
    }
    // Least-privilege fallback ONLY when requireAuth is explicitly false; never trust client headers
    const effective: TenantActor = actor || {
      userId: 'local-viewer',
      email: 'viewer@local.invalid',
      role: 'VIEWER',
      orgId: 'local-org',
    };
    if (!allowedRoles.includes(effective.role)) {
      reply.code(403).send({ error: 'Insufficient role permissions.' });
      return null;
    }
    return effective;
  }

  app.get('/healthz', async () => ({
    status: 'ok',
    service: 'cyberorbit-fastify-api',
    timestamp: new Date().toISOString(),
  }));

  app.get('/readyz', async () => ({
    status: 'ready',
    service: 'cyberorbit-fastify-api',
    checks: { api: 'ok', triage: 'ok' },
  }));

  app.get('/api/tenants', async (req, reply) => {
    const actor = await requireActor(req, reply, ['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER']);
    if (!actor) return;
    return {
      active_tenant: actor.userId,
      org_id: actor.orgId,
      role: actor.role,
    };
  });

  app.get('/api/alerts', async (req, reply) => {
    const actor = await requireActor(req, reply, ['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER']);
    if (!actor) return;
    return {
      alerts: memoryAlerts.filter((a) => !a.owner_id || a.owner_id === actor.userId),
    };
  });

  app.post('/api/alerts', async (req, reply) => {
    const actor = await requireActor(req, reply, ['ADMIN', 'SOC_LEAD', 'ANALYST']);
    if (!actor) return;
    const body = (req.body || {}) as Record<string, any>;
    const alert = {
      id: String(body.id || `al-${crypto.randomUUID().slice(0, 8)}`),
      owner_id: actor.userId,
      event: String(body.event || 'Security Alert'),
      ip: String(body.ip || '198.51.100.10'),
      severity: String(body.severity || 'HIGH').toUpperCase(),
      protocol: String(body.protocol || 'TCP'),
      asset: String(body.asset || 'edge-gateway-01'),
      timestamp: new Date().toISOString(),
    };
    memoryAlerts.unshift(alert);
    alertBus.emit('alert', alert);
    return reply.code(201).send(alert);
  });

  app.get('/api/alerts/stream', async (req, reply) => {
    const actor = await requireActor(req, reply, ['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER']);
    if (!actor) return;

    reply.raw.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      Connection: 'keep-alive',
    });
    reply.raw.write(`event: connected\ndata: ${JSON.stringify({ tenant: actor.userId })}\n\n`);

    const onAlert = (alert: Record<string, any>) => {
      if (alert.owner_id === actor.userId) {
        reply.raw.write(`event: alert\ndata: ${JSON.stringify(alert)}\n\n`);
      }
    };
    alertBus.on('alert', onAlert);
    req.raw.on('close', () => {
      alertBus.off('alert', onAlert);
    });
    return reply;
  });

  app.post('/api/analyze-alert', async (req, reply) => {
    const actor = await requireActor(req, reply, ['ADMIN', 'SOC_LEAD', 'ANALYST']);
    if (!actor) return;
    const parsed = ApiSchemas.analyzeAlert.safeParse(req.body);
    if (!parsed.success) {
      return reply.code(400).send({ error: parsed.error.issues[0]?.message || 'Invalid alert payload.' });
    }
    const investigation = await runGroundedInvestigation({
      alert: parsed.data.alert,
      tenantId: actor.userId,
      supabaseClient: null,
      gateway: llmGateway,
    });
    return {
      is_advisory_only: true,
      degraded: investigation.degraded,
      investigation,
    };
  });

  app.post('/api/response-actions/recommend', async (req, reply) => {
    const actor = await requireActor(req, reply, ['ADMIN', 'SOC_LEAD', 'ANALYST']);
    if (!actor) return;
    const body = (req.body || {}) as Record<string, any>;
    const action = String(body.action || 'MONITOR_HOST').toUpperCase() as any;
    const target = String(body.target || '').trim();
    const prot = checkProtectedAsset(target, DEFAULT_PROTECTED_ASSETS);
    if (prot.protected && action !== 'MONITOR_HOST') {
      return reply.code(403).send({ error: prot.reason || 'Target is protected.' });
    }
    const autonomyInfo = deriveAutonomyFromDrift({ driftStatus: 'HEALTHY', psiScore: 0.05 });
    const tier = inferActionTier(action, 'LOW');
    const policy = decidePolicy(
      { kind: action, target, ttlMinutes: 60, tier, collateralRisk: 'LOW' },
      {
        protectedTargets: DEFAULT_PROTECTED_ASSETS,
        autonomy: autonomyInfo.autonomy,
        actionsLastHour: 0,
        rateCap: 25,
      }
    );
    if (!policy.allowed) {
      return reply.code(403).send({ error: policy.reasons[0], policy_decision: policy });
    }
    const record = {
      id: `act-${crypto.randomUUID().slice(0, 8)}`,
      owner_id: actor.userId,
      action,
      target,
      reason: String(body.reason || 'Advisory recommendation'),
      status: 'PENDING',
      policy_decision: policy,
      timestamp: new Date().toISOString(),
    };
    memoryActions.unshift(record);
    appendAudit({
      id: crypto.randomUUID(),
      owner_id: actor.userId,
      user: actor.email,
      action: 'RESPONSE_REQUESTED',
      entity: record.id,
      old_value: null,
      new_value: { status: 'PENDING', action, target },
      timestamp: record.timestamp,
    });
    return record;
  });

  app.get('/api/audit/verify', async (req, reply) => {
    const actor = await requireActor(req, reply, ['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER']);
    if (!actor) return;
    const scoped = memoryAuditLogs.filter((r) => r.owner_id === actor.userId);
    const chronological = [...scoped].reverse();
    return verifyAuditHashChain(chronological);
  });

  return app;
}
