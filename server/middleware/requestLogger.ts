import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

const SAFE_REQUEST_ID_RE = /^[a-zA-Z0-9._-]{1,64}$/;

export interface RequestWithId extends Request {
  requestId?: string;
}

export function resolveRequestId(rawHeader: unknown): string {
  const candidate = typeof rawHeader === 'string' ? rawHeader.trim() : '';
  if (candidate && SAFE_REQUEST_ID_RE.test(candidate)) {
    return candidate;
  }
  return crypto.randomUUID();
}

export function createStructuredRequestLogger(
  writeLine: (jsonLine: string) => void = (line) => console.log(line)
) {
  return function structuredRequestLogger(req: RequestWithId, res: Response, next: NextFunction) {
    const requestId = resolveRequestId(req.headers['x-request-id']);
    req.requestId = requestId;
    res.setHeader('X-Request-Id', requestId);

    const startedAt = process.hrtime.bigint();
    res.on('finish', () => {
      if (req.path === '/healthz' && res.statusCode < 400) return;
      const durationMs = Number(process.hrtime.bigint() - startedAt) / 1_000_000;
      const level = res.statusCode >= 500 ? 'error' : res.statusCode >= 400 ? 'warn' : 'info';
      writeLine(
        JSON.stringify({
          ts: new Date().toISOString(),
          level,
          msg: 'http_request',
          request_id: requestId,
          method: req.method,
          path: req.originalUrl?.split('?')[0] || req.path,
          status: res.statusCode,
          duration_ms: Number(durationMs.toFixed(2)),
          ip: req.ip || req.socket?.remoteAddress || 'unknown',
        })
      );
    });

    return next();
  };
}
