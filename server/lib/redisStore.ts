import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import type { AuthenticatedApiActor } from './serverSecurity';

export interface RateLimitCounter {
  count: number;
  resetAt: number;
}

export interface SharedStateStore {
  readonly backend: 'redis' | 'memory';
  incrementRateLimit(key: string, windowMs: number): Promise<RateLimitCounter>;
  setJson(key: string, value: unknown, ttlMs: number): Promise<void>;
  getJson<T = unknown>(key: string): Promise<T | null>;
  getDelJson<T = unknown>(key: string): Promise<T | null>;
  deleteKey(key: string): Promise<void>;
}

/** Encode a single Redis command in RESP2 array format. */
function encodeRespCommand(args: string[]): string {
  return `*${args.length}\r\n${args.map((a) => `$${Buffer.byteLength(a)}\r\n${a}\r\n`).join('')}`;
}

/** Parse one RESP2 reply frame from raw buffer text. */
function parseRespValue(raw: string): string | number | null {
  if (!raw) return null;
  const prefix = raw[0];
  const end = raw.indexOf('\r\n');
  if (prefix === '+') return end === -1 ? raw.slice(1) : raw.slice(1, end);
  if (prefix === ':') return Number(end === -1 ? raw.slice(1) : raw.slice(1, end));
  if (prefix === '-') throw new Error(end === -1 ? raw.slice(1) : raw.slice(1, end));
  if (prefix === '$') {
    if (end === -1) return null;
    const len = Number(raw.slice(1, end));
    if (len < 0) return null;
    return raw.slice(end + 2, end + 2 + len);
  }
  return null;
}

async function sendRespCommand(redisUrl: string, args: string[], timeoutMs = 1500): Promise<string | number | null> {
  const parsed = new URL(redisUrl);
  const isTls = parsed.protocol === 'rediss:';
  const host = parsed.hostname || '127.0.0.1';
  const port = Number(parsed.port || 6379);
  const password = parsed.password ? decodeURIComponent(parsed.password) : '';
  const username = parsed.username ? decodeURIComponent(parsed.username) : '';
  const db = parsed.pathname && parsed.pathname.length > 1 ? parsed.pathname.slice(1) : '';

  const cmds: string[][] = [];
  if (password) {
    cmds.push(username ? ['AUTH', username, password] : ['AUTH', password]);
  }
  if (db && /^\d+$/.test(db)) {
    cmds.push(['SELECT', db]);
  }
  cmds.push(args);

  return new Promise((resolve, reject) => {
    const socket = isTls ? tls.connect({ host, port }) : net.connect({ host, port });
    let buffer = '';
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error('Redis command timeout'));
    }, timeoutMs);

    socket.on('error', (err) => {
      clearTimeout(timer);
      socket.destroy();
      reject(err);
    });

    socket.on('connect', () => {
      socket.write(cmds.map(encodeRespCommand).join(''));
    });

    const responses: string[] = [];
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      while (buffer.length > 0) {
        const crlf = buffer.indexOf('\r\n');
        if (crlf === -1) break;
        const type = buffer[0];
        if (type === '$' ) {
          const len = Number(buffer.slice(1, crlf));
          if (len < 0) {
            responses.push(buffer.slice(0, crlf + 2));
            buffer = buffer.slice(crlf + 2);
            continue;
          }
          const totalLen = crlf + 2 + len + 2;
          if (buffer.length < totalLen) break;
          responses.push(buffer.slice(0, totalLen));
          buffer = buffer.slice(totalLen);
        } else {
          responses.push(buffer.slice(0, crlf + 2));
          buffer = buffer.slice(crlf + 2);
        }
      }
      if (responses.length >= cmds.length) {
        clearTimeout(timer);
        socket.end();
        try {
          resolve(parseRespValue(responses[cmds.length - 1]));
        } catch (err) {
          reject(err);
        }
      }
    });
  });
}

/** In-memory fallback store used when REDIS_URL is unset or unreachable. */
export function createMemorySharedStore(nowFn: () => number = () => Date.now()): SharedStateStore {
  const kv = new Map<string, { raw: string; expiresAt: number }>();
  const counters = new Map<string, { count: number; resetAt: number }>();

  const prune = () => {
    const now = nowFn();
    for (const [k, v] of kv.entries()) if (v.expiresAt <= now) kv.delete(k);
    for (const [k, v] of counters.entries()) if (v.resetAt <= now) counters.delete(k);
  };

  return {
    backend: 'memory',
    async incrementRateLimit(key, windowMs) {
      prune();
      const now = nowFn();
      const existing = counters.get(key);
      if (!existing || existing.resetAt <= now) {
        const next = { count: 1, resetAt: now + windowMs };
        counters.set(key, next);
        return next;
      }
      existing.count += 1;
      return { count: existing.count, resetAt: existing.resetAt };
    },
    async setJson(key, value, ttlMs) {
      prune();
      kv.set(key, { raw: JSON.stringify(value), expiresAt: nowFn() + ttlMs });
    },
    async getJson<T>(key: string): Promise<T | null> {
      prune();
      const entry = kv.get(key);
      if (!entry || entry.expiresAt <= nowFn()) return null;
      return JSON.parse(entry.raw) as T;
    },
    async getDelJson<T>(key: string): Promise<T | null> {
      prune();
      const entry = kv.get(key);
      if (!entry) return null;
      kv.delete(key);
      if (entry.expiresAt <= nowFn()) return null;
      return JSON.parse(entry.raw) as T;
    },
    async deleteKey(key: string) {
      kv.delete(key);
      counters.delete(key);
    },
  };
}

/** Redis-backed shared state store with automatic per-call fallback to memory if Redis is unreachable. */
export function createRedisSharedStore(
  redisUrl: string = (process.env.REDIS_URL || '').trim(),
  prefix = 'cyberorbit:'
): SharedStateStore {
  const fallback = createMemorySharedStore();
  if (!redisUrl) return fallback;

  return {
    backend: 'redis',
    async incrementRateLimit(key, windowMs) {
      const fullKey = `${prefix}rl:${key}`;
      try {
        const countRaw = await sendRespCommand(redisUrl, ['INCR', fullKey]);
        const count = Number(countRaw || 1);
        if (count === 1) {
          await sendRespCommand(redisUrl, ['PEXPIRE', fullKey, String(Math.max(1000, windowMs))]);
        }
        const ttlRaw = await sendRespCommand(redisUrl, ['PTTL', fullKey]);
        const ttlMs = Number(ttlRaw) > 0 ? Number(ttlRaw) : windowMs;
        return { count, resetAt: Date.now() + ttlMs };
      } catch {
        return fallback.incrementRateLimit(key, windowMs);
      }
    },
    async setJson(key, value, ttlMs) {
      const fullKey = `${prefix}kv:${key}`;
      try {
        await sendRespCommand(redisUrl, ['SET', fullKey, JSON.stringify(value), 'PX', String(Math.max(100, ttlMs))]);
      } catch {
        await fallback.setJson(key, value, ttlMs);
      }
    },
    async getJson<T>(key: string): Promise<T | null> {
      const fullKey = `${prefix}kv:${key}`;
      try {
        const raw = await sendRespCommand(redisUrl, ['GET', fullKey]);
        return typeof raw === 'string' ? (JSON.parse(raw) as T) : null;
      } catch {
        return fallback.getJson<T>(key);
      }
    },
    async getDelJson<T>(key: string): Promise<T | null> {
      const fullKey = `${prefix}kv:${key}`;
      try {
        const raw = await sendRespCommand(redisUrl, ['GETDEL', fullKey]);
        return typeof raw === 'string' ? (JSON.parse(raw) as T) : null;
      } catch {
        return fallback.getDelJson<T>(key);
      }
    },
    async deleteKey(key: string) {
      try {
        await sendRespCommand(redisUrl, ['DEL', `${prefix}kv:${key}`, `${prefix}rl:${key}`]);
      } catch {
        await fallback.deleteKey(key);
      }
    },
  };
}

/** Express rate-limit middleware backed by a SharedStateStore (Redis or in-memory). */
export function createSharedRateLimiter(options: {
  store: SharedStateStore;
  windowMs: number;
  maxRequests: number;
}) {
  const { store, windowMs, maxRequests } = options;
  return async function sharedRateLimitMiddleware(req: Request, res: Response, next: NextFunction) {
    const key = req.ip || req.socket?.remoteAddress || 'unknown';
    const { count, resetAt } = await store.incrementRateLimit(key, windowMs);
    res.setHeader('X-RateLimit-Limit', String(maxRequests));
    res.setHeader('X-RateLimit-Remaining', String(Math.max(0, maxRequests - count)));
    res.setHeader('X-RateLimit-Reset', String(Math.ceil(resetAt / 1000)));
    if (count > maxRequests) {
      const retryAfterSec = Math.max(1, Math.ceil((resetAt - Date.now()) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      return res.status(429).json({
        error: 'Rate limit exceeded. Please retry later.',
        retry_after_seconds: retryAfterSec,
      });
    }
    return next();
  };
}

export async function issueSseTicketShared(
  store: SharedStateStore,
  actor: AuthenticatedApiActor,
  ttlMs = 30_000
): Promise<string> {
  const ticket = `sse_${crypto.randomBytes(24).toString('hex')}`;
  await store.setJson(`sse_ticket:${ticket}`, actor, ttlMs);
  return ticket;
}

export async function consumeSseTicketShared(
  store: SharedStateStore,
  ticket: string
): Promise<AuthenticatedApiActor | null> {
  if (!ticket || !ticket.startsWith('sse_')) return null;
  return store.getDelJson<AuthenticatedApiActor>(`sse_ticket:${ticket}`);
}
