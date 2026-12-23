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

export interface FastifyApiOptions {
  requireAuth?: boolean;
  aiClient?: LlmClientLike | null;
}

interface TenantActor {
  userId: string;
  email: string;
  role: 'ADMIN' | 'SOC_LEAD' | 'ANALYST' | 'VIEWER';
  orgId: string;
}

function resolveActor(req: FastifyRequest): TenantActor | null {
  const authHeader = String(req.headers.authorization || '').trim();
  const tenantHeader = String(req.headers['x-tenant-id'] || '').trim();
  const roleHeader = String(req.headers['x-actor-role'] || '').trim().toUpperCase();

  if (authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice(7).trim();
    if (!token || token === 'invalid') return null;
    const role = (['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'].includes(roleHeader)
      ? roleHeader
      : 'ANALYST') as TenantActor['role'];
    return {
      userId: tenantHeader || `user-${crypto.createHash('sha256').update(token).digest('hex').slice(0, 8)}`,
      email: `${role.toLowerCase()}@cyberorbit.sec`,
      role,
      orgId: tenantHeader || 'org-default',
    };
  }
  return null;
}

export async function createFastifyApp(options: FastifyApiOptions = {}): Promise<FastifyInstance> {
  const app = Fastify({ logger: false });
  await app.register(cors, { origin: true });

  const requireAuth = options.requireAuth ?? process.env.REQUIRE_API_AUTH === 'true';
  const llmGateway = new LlmGateway({ aiClient: options.aiClient ?? null });
  const alertBus = new EventEmitter();

  const memoryAlerts: Array<Record<string, any>> = [];
  const memoryActions: Array<Record<string, any>> = [];
  const memoryAuditLogs: Array<Record<string, any>> = [];

  function appendAudit(entry: Omit<Record<string, any>, 'prev_hash' | 'row_hash'>) {
    const prevHash = memoryAuditLogs.length > 0 ? String(memoryAuditLogs[0].row_hash || '') : null;
    const rowHash = computeAuditRowHash(entry, prevHash);
    const full = { ...entry, prev_hash: prevHash, row_hash: rowHash };
    memoryAuditLogs.unshift(full);
    return full;
  }

  function requireActor(
    req: FastifyRequest,
    reply: FastifyReply,
    allowedRoles: TenantActor['role'][]
  ): TenantActor | null {
    const actor = resolveActor(req);
    if (requireAuth && !actor) {
      reply.code(401).send({ error: 'Authentication required.' });
      return null;
    }
    const effective: TenantActor = actor || {
      userId: String(req.headers['x-tenant-id'] || 'tenant-demo'),
      email: 'analyst@cyberorbit.sec',
      role: 'ADMIN',
      orgId: String(req.headers['x-tenant-id'] || 'org-demo'),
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
    const actor = requireActor(req, reply, ['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER']);
    if (!actor) return;
    return {
      active_tenant: actor.userId,
      org_id: actor.orgId,
      role: actor.role,
    };
  });

  app.get('/api/alerts', async (req, reply) => {
    const actor = requireActor(req, reply, ['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER']);
    if (!actor) return;
    return {
      alerts: memoryAlerts.filter((a) => !a.owner_id || a.owner_id === actor.userId),
    };
  });

  app.post('/api/alerts', async (req, reply) => {
    const actor = requireActor(req, reply, ['ADMIN', 'SOC_LEAD', 'ANALYST']);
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
    const actor = requireActor(req, reply, ['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER']);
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
    const actor = requireActor(req, reply, ['ADMIN', 'SOC_LEAD', 'ANALYST']);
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
    const actor = requireActor(req, reply, ['ADMIN', 'SOC_LEAD', 'ANALYST']);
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
    const actor = requireActor(req, reply, ['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER']);
    if (!actor) return;
    const scoped = memoryAuditLogs.filter((r) => r.owner_id === actor.userId);
    const chronological = [...scoped].reverse();
    return verifyAuditHashChain(chronological);
  });

  return app;
}
