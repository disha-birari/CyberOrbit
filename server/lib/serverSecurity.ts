import crypto from 'node:crypto';
import type { Request, Response, NextFunction } from 'express';

export type ApiActorRole = 'ADMIN' | 'SOC_LEAD' | 'ANALYST' | 'VIEWER';

export interface AuthenticatedApiActor {
  userId: string;
  email: string;
  role: ApiActorRole;
}

export interface AuthenticatedRequest extends Request {
  actor?: AuthenticatedApiActor;
}

export interface RateLimiterOptions {
  windowMs: number;
  maxRequests: number;
  nowFn?: () => number;
}

export function createRateLimiter(options: RateLimiterOptions) {
  const { windowMs, maxRequests, nowFn = () => Date.now() } = options;
  const buckets = new Map<string, { count: number; resetAt: number }>();
  let lastSweep = nowFn();

  return function rateLimitMiddleware(req: Request, res: Response, next: NextFunction) {
    const key = req.ip || req.socket?.remoteAddress || 'unknown';
    const now = nowFn();

    if (buckets.size > 1000 || now - lastSweep >= windowMs) {
      for (const [bucketKey, entry] of buckets.entries()) {
        if (now >= entry.resetAt) {
          buckets.delete(bucketKey);
        }
      }
      lastSweep = now;
    }

    const existing = buckets.get(key);
    res.setHeader('X-RateLimit-Limit', String(maxRequests));

    if (!existing || now >= existing.resetAt) {
      buckets.set(key, { count: 1, resetAt: now + windowMs });
      res.setHeader('X-RateLimit-Remaining', String(Math.max(0, maxRequests - 1)));
      res.setHeader('X-RateLimit-Reset', String(Math.ceil((now + windowMs) / 1000)));
      return next();
    }

    if (existing.count >= maxRequests) {
      const retryAfterSec = Math.max(1, Math.ceil((existing.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      res.setHeader('X-RateLimit-Remaining', '0');
      res.setHeader('X-RateLimit-Reset', String(Math.ceil(existing.resetAt / 1000)));
      return res.status(429).json({
        error: 'Rate limit exceeded. Please retry later.',
        retry_after_seconds: retryAfterSec,
      });
    }

    existing.count += 1;
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, maxRequests - existing.count)));
    res.setHeader('X-RateLimit-Reset', String(Math.ceil(existing.resetAt / 1000)));
    return next();
  };
}

export interface SupabaseAuthVerifierClient {
  auth: {
    getUser: (jwt: string) => Promise<{
      data: { user: { id: string; email?: string | null } | null };
      error: { message?: string } | null;
    }>;
  };
  from: (table: string) => any;
}

const sseTicketStore = new Map<string, { actor: AuthenticatedApiActor; expiresAt: number }>();

export function issueSseStreamTicket(actor: AuthenticatedApiActor, ttlMs = 30_000): string {
  const now = Date.now();
  for (const [k, v] of sseTicketStore.entries()) {
    if (v.expiresAt <= now) sseTicketStore.delete(k);
  }
  const ticket = `sse_${crypto.randomBytes(24).toString('hex')}`;
  sseTicketStore.set(ticket, { actor, expiresAt: now + ttlMs });
  return ticket;
}

export function consumeSseStreamTicket(ticket: string): AuthenticatedApiActor | null {
  const entry = sseTicketStore.get(ticket);
  if (!entry) return null;
  sseTicketStore.delete(ticket);
  if (entry.expiresAt <= Date.now()) return null;
  return entry.actor;
}

export function createSupabaseAuthMiddleware(options: {
  supabaseClient: SupabaseAuthVerifierClient | null;
  requireAuth: boolean;
}) {
  const { supabaseClient, requireAuth } = options;

  return async function verifySupabaseJwt(
    req: AuthenticatedRequest,
    res: Response,
    next: NextFunction
  ) {
    const authHeader = String(req.headers?.authorization || '');
    const hasBearer = authHeader.toLowerCase().startsWith('bearer ');
    const sseTicket =
      req.path === '/alerts/stream' && typeof req.query?.ticket === 'string'
        ? req.query.ticket.trim()
        : '';
    if (sseTicket) {
      const ticketActor = consumeSseStreamTicket(sseTicket);
      if (!ticketActor) {
        return res.status(401).json({ error: 'Invalid or expired SSE stream ticket.' });
      }
      req.actor = ticketActor;
      return next();
    }
    const token = hasBearer ? authHeader.slice(7).trim() : '';

    const collectorTokenHeader = req.headers?.['x-collector-token'];
    const hasCollectorToken = Boolean(
      Array.isArray(collectorTokenHeader) ? collectorTokenHeader[0] : collectorTokenHeader
    );
    const isCollectorRoute =
      req.path === '/ingest/telemetry' || req.path === '/wazuh/alerts';

    if (!token) {
      if (hasCollectorToken && isCollectorRoute) {
        return next();
      }
      if (requireAuth) {
        return res.status(401).json({
          error: 'Authentication required: missing Bearer token.',
        });
      }
      return next();
    }

    if (!supabaseClient) {
      return res.status(503).json({
        error: 'Authentication verifier unavailable (Supabase server client not configured).',
      });
    }

    try {
      const { data, error } = await supabaseClient.auth.getUser(token);
      if (error || !data?.user) {
        return res.status(401).json({
          error: error?.message || 'Invalid or expired Supabase JWT.',
        });
      }

      let resolvedRole: ApiActorRole = 'VIEWER';
      try {
        const profileRes = await supabaseClient
          .from('user_profiles')
          .select('role')
          .eq('user_id', data.user.id)
          .limit(1);
        const row = Array.isArray(profileRes?.data) ? profileRes.data[0] : null;
        if (row?.role && ['ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER'].includes(row.role)) {
          resolvedRole = row.role as ApiActorRole;
        }
      } catch {
        // Stay VIEWER if the user_profiles lookup fails
      }

      resolvedRole = await capRoleByTeam(supabaseClient, data.user.id, resolvedRole);

      req.actor = {
        userId: data.user.id,
        email: data.user.email || 'authenticated@cyberorbit.sec',
        role: resolvedRole,
      };
      return next();
    } catch (err: any) {
      return res.status(401).json({
        error: err?.message || 'Failed to verify authentication token.',
      });
    }
  };
}

const ROLE_RANK: Record<ApiActorRole, number> = { VIEWER: 0, ANALYST: 1, SOC_LEAD: 2, ADMIN: 3 };

/** Inside a team, the lower of the account role and the team role applies. */
export async function capRoleByTeam(client: any, userId: string, accountRole: ApiActorRole): Promise<ApiActorRole> {
  const orgId = await resolveActiveOrgId(client, userId);
  if (!orgId) return accountRole;
  try {
    const { data } = await client
      .from('organization_members')
      .select('role')
      .eq('org_id', orgId)
      .eq('user_id', userId)
      .limit(1)
      .maybeSingle();
    const teamRole = data?.role as ApiActorRole | undefined;
    if (teamRole && ROLE_RANK[teamRole] !== undefined) {
      return ROLE_RANK[teamRole] < ROLE_RANK[accountRole] ? teamRole : accountRole;
    }
    return accountRole;
  } catch {
    return 'VIEWER';
  }
}

export function requireRole(allowedRoles: ApiActorRole[], enforceWhenAnonymous = false) {
  return function rbacGuard(req: AuthenticatedRequest, res: Response, next: NextFunction) {
    if (!req.actor) {
      if (enforceWhenAnonymous) {
        return res.status(401).json({ error: 'Authentication required.' });
      }
      return next();
    }

    if (!allowedRoles.includes(req.actor.role)) {
      return res.status(403).json({
        error: `Forbidden: Role '${req.actor.role}' is not permitted to access this endpoint.`,
      });
    }

    return next();
  };
}

export interface SimilarSecurityCase {
  id: string;
  source_type: string;
  source_id: string;
  title: string;
  content: string;
  similarity: number;
}

export async function retrieveSimilarSecurityCases(params: {
  ai: any;
  supabaseClient: { rpc: (fn: string, args: Record<string, any>) => PromiseLike<{ data: any; error: any }> } | null;
  alert: Record<string, any>;
  ownerId?: string | null;
  matchCount?: number;
}): Promise<SimilarSecurityCase[]> {
  const { ai, supabaseClient, alert, ownerId = null, matchCount = 3 } = params;
  if (!ai || !supabaseClient || !alert) return [];

  try {
    const queryText = [
      alert.event || '',
      alert.attackVector || alert.attack_vector || '',
      alert.payloadSnippet || alert.payload_snippet || '',
      alert.asset || '',
    ]
      .filter(Boolean)
      .join(' | ');

    if (!queryText.trim()) return [];

    const embeddingModel = (process.env.GEMINI_EMBEDDING_MODEL || 'gemini-embedding-001').trim();
    const embRes = await ai.models.embedContent({
      model: embeddingModel,
      contents: queryText,
      config: { outputDimensionality: 768 },
    });

    const values = embRes?.embeddings?.[0]?.values || embRes?.embedding?.values;
    if (!Array.isArray(values) || values.length === 0) {
      return [];
    }

    const { data, error } = await supabaseClient.rpc('match_security_knowledge', {
      query_embedding: values,
      match_threshold: 0.65,
      match_count: matchCount,
      ...(ownerId ? { p_owner_id: ownerId } : {}),
    });

    if (error || !Array.isArray(data)) {
      return [];
    }

    return data.map((row: any) => ({
      id: String(row.id),
      source_type: String(row.source_type || 'incident'),
      source_id: String(row.source_id || ''),
      title: String(row.title || ''),
      content: String(row.content || ''),
      similarity: typeof row.similarity === 'number' ? Number(row.similarity.toFixed(4)) : 0,
    }));
  } catch {
    return [];
  }
}

export async function embedResolvedIncident(params: {
  ai: any;
  supabaseClient: { from: (table: string) => any } | null;
  incident: Record<string, any>;
  ownerId?: string | null;
}): Promise<{ ok: boolean; embedded: boolean; reason?: string }> {
  const { ai, supabaseClient, incident, ownerId = null } = params;
  if (!incident || String(incident.status || '').toUpperCase() !== 'RESOLVED') {
    return { ok: true, embedded: false, reason: 'Incident is not RESOLVED.' };
  }
  if (!ai || !supabaseClient) {
    return { ok: true, embedded: false, reason: 'Gemini or Supabase client unavailable.' };
  }

  try {
    const sourceId = String(incident.id || '');
    if (!sourceId) {
      return { ok: false, embedded: false, reason: 'Missing incident id.' };
    }
    const title = String(incident.title || `Resolved Incident ${sourceId}`);
    const content = [
      `Title: ${title}`,
      incident.severity ? `Severity: ${incident.severity}` : '',
      incident.attack_vector ? `Vector: ${incident.attack_vector}` : '',
      incident.source_ip ? `Source IP: ${incident.source_ip}` : '',
      incident.target_asset ? `Target: ${incident.target_asset}` : '',
      incident.evidence_summary || incident.summary ? `Evidence: ${incident.evidence_summary || incident.summary}` : '',
    ]
      .filter(Boolean)
      .join(' | ');

    const embeddingModel = (process.env.GEMINI_EMBEDDING_MODEL || 'gemini-embedding-001').trim();
    const embRes = await ai.models.embedContent({
      model: embeddingModel,
      contents: content,
      config: { outputDimensionality: 768 },
    });
    const values = embRes?.embeddings?.[0]?.values || embRes?.embedding?.values;
    if (!Array.isArray(values) || values.length === 0) {
      return { ok: false, embedded: false, reason: 'Empty embedding returned.' };
    }

    const row: Record<string, any> = {
      source_type: 'incident',
      source_id: sourceId,
      title,
      content,
      metadata: {
        severity: incident.severity || null,
        source_ip: incident.source_ip || null,
        rule_ids: Array.isArray(incident.rule_ids) ? incident.rule_ids : [],
      },
      embedding: values,
    };
    if (ownerId) {
      row.owner_id = ownerId;
    }

    const { error } = await supabaseClient
      .from('security_knowledge_embeddings')
      .upsert([row], { onConflict: 'owner_id,source_type,source_id' });
    if (error) {
      return { ok: false, embedded: false, reason: error.message };
    }
    return { ok: true, embedded: true };
  } catch (err: any) {
    return { ok: false, embedded: false, reason: err?.message || 'Embedding failed.' };
  }
}

export function hashCollectorToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken.trim()).digest('hex');
}

export async function resolveIngestOwnerId(params: {
  supabaseClient: { from: (table: string) => any } | null;
  actor?: AuthenticatedApiActor;
  collectorToken?: string | null;
}): Promise<{ ok: true; ownerId: string } | { ok: false; status: number; error: string }> {
  const { supabaseClient, actor, collectorToken } = params;

  if (actor) {
    if (!['ADMIN', 'SOC_LEAD', 'ANALYST'].includes(actor.role)) {
      return {
        ok: false,
        status: 403,
        error: `Forbidden: Role '${actor.role}' cannot ingest telemetry.`,
      };
    }
    return { ok: true, ownerId: actor.userId };
  }

  const trimmed = (collectorToken || '').trim();
  if (!trimmed) {
    return {
      ok: false,
      status: 401,
      error: 'Authentication required: provide Authorization Bearer JWT or X-Collector-Token.',
    };
  }

  if (!supabaseClient) {
    return {
      ok: false,
      status: 503,
      error: 'Ingestion verifier unavailable (Supabase server client not configured).',
    };
  }

  const tokenHash = hashCollectorToken(trimmed);
  const { data, error } = await supabaseClient
    .from('collector_tokens')
    .select('id, owner_id, is_active')
    .eq('token_hash', tokenHash)
    .eq('is_active', true)
    .limit(1);

  if (error || !Array.isArray(data) || data.length === 0 || !data[0]?.owner_id) {
    return {
      ok: false,
      status: 401,
      error: 'Invalid or revoked collector token.',
    };
  }

  const profile = await supabaseClient
    .from('user_profiles')
    .select('role')
    .eq('user_id', data[0].owner_id)
    .limit(1);
  const role = await capRoleByTeam(supabaseClient, String(data[0].owner_id), profile?.data?.[0]?.role || 'VIEWER');
  if (!['ADMIN', 'SOC_LEAD', 'ANALYST'].includes(role)) {
    return { ok: false, status: 403, error: `Forbidden: the token owner's role '${role}' cannot ingest telemetry.` };
  }

  try {
    await supabaseClient
      .from('collector_tokens')
      .update({ last_used_at: new Date().toISOString() })
      .eq('id', data[0].id);
  } catch {
    // Non-fatal timestamp update
  }

  return { ok: true, ownerId: String(data[0].owner_id) };
}

export function stampTenantOwner<T extends Record<string, any>>(
  records: T[],
  ownerId: string | null
): Array<T & { owner_id: string | null }> {
  return records
    .filter((r) => r && typeof r === 'object')
    .map((r) => ({ ...r, owner_id: ownerId }));
}

export async function isOrgMember(
  supabaseClient: any,
  userId?: string | null,
  orgId?: string | null
): Promise<boolean> {
  if (!supabaseClient || !userId || !orgId) return false;
  try {
    const { data } = await supabaseClient
      .from('organization_members')
      .select('org_id')
      .eq('org_id', orgId)
      .eq('user_id', userId)
      .limit(1)
      .maybeSingle();
    return Boolean(data?.org_id);
  } catch {
    return false;
  }
}

export async function resolveActiveOrgId(
  supabaseClient: any,
  userId?: string | null
): Promise<string | null> {
  if (!supabaseClient || !userId) return null;
  try {
    const { data: profile } = await supabaseClient
      .from('user_profiles')
      .select('org_id')
      .or(`id.eq.${userId},user_id.eq.${userId}`)
      .limit(1)
      .maybeSingle();

    const preferredOrgId = profile?.org_id ? String(profile.org_id) : null;

    if (preferredOrgId) {
      const member = await isOrgMember(supabaseClient, userId, preferredOrgId);
      return member ? preferredOrgId : null;
    }

    const { data: fallbackMembership } = await supabaseClient
      .from('organization_members')
      .select('org_id')
      .eq('user_id', userId)
      .order('created_at', { ascending: true })
      .limit(1)
      .maybeSingle();
    return fallbackMembership?.org_id ? String(fallbackMembership.org_id) : null;
  } catch {
    return null;
  }
}

export function applyTenantOrOrgFilter(
  query: any,
  userId?: string | null,
  orgId?: string | null
) {
  if (!userId) return query;
  if (orgId) {
    return query.or(`org_id.eq.${orgId},owner_id.eq.${userId}`);
  }
  return query.eq('owner_id', userId);
}
