import type { NextFunction, Request, Response } from 'express';
import { z } from 'zod';

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function hasDangerousKeys(root: unknown): boolean {
  if (root === null || typeof root !== 'object') return false;
  const seen = new WeakSet<object>();
  const stack: unknown[] = [root];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (cur === null || typeof cur !== 'object') continue;
    if (seen.has(cur as object)) continue;
    seen.add(cur as object);
    if (Array.isArray(cur)) {
      for (const item of cur) {
        if (item !== null && typeof item === 'object') stack.push(item);
      }
      continue;
    }
    for (const key of Object.keys(cur as Record<string, unknown>)) {
      if (DANGEROUS_KEYS.has(key)) return true;
      const val = (cur as Record<string, unknown>)[key];
      if (val !== null && typeof val === 'object') stack.push(val);
    }
  }
  return false;
}

/**
 * Global baseline request validation applied to EVERY /api route:
 *  - Rejects prototype-pollution keys (__proto__, constructor, prototype)
 *  - Enforces bounded query string length
 *  - Ensures POST/PUT/PATCH bodies are JSON objects (or array on /wazuh/alerts)
 */
export function validateApiBaseline(req: Request, res: Response, next: NextFunction) {
  const [rawPath, rawQuery = ''] = req.originalUrl.split('?');
  if (rawQuery.length > 2048) {
    return res.status(400).json({ error: 'Query string exceeds maximum allowed length (2048 chars).' });
  }

  if (
    /[\x00-\x1f\x7f]/.test(req.path) ||
    req.path.includes('..') ||
    /%0[0-9a-f]|%1[0-9a-f]|%7f|%2e%2e/i.test(rawPath)
  ) {
    return res.status(400).json({ error: 'Invalid characters or traversal sequence in API path.' });
  }

  if (hasDangerousKeys(req.query) || hasDangerousKeys(req.body)) {
    return res.status(400).json({ error: 'Forbidden prototype-pollution key detected in request.' });
  }

  if (['POST', 'PUT', 'PATCH'].includes(req.method) && req.body !== undefined) {
    const isArrayAllowed = req.path === '/wazuh/alerts';
    if (
      typeof req.body !== 'object' ||
      req.body === null ||
      (Array.isArray(req.body) && !isArrayAllowed)
    ) {
      return res.status(400).json({ error: 'Request body must be a JSON object.' });
    }
  }

  return next();
}

/**
 * Per-route Zod validation middleware returning HTTP 400 with field-level details.
 */
export function validateRequest(schemas: {
  body?: z.ZodTypeAny;
  query?: z.ZodTypeAny;
  params?: z.ZodTypeAny;
}) {
  return function zodValidateMiddleware(req: Request, res: Response, next: NextFunction) {
    if (schemas.params) {
      const parsed = schemas.params.safeParse(req.params);
      if (!parsed.success) {
        return res.status(400).json({
          error: 'Invalid path parameters.',
          details: parsed.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
        });
      }
    }
    if (schemas.query) {
      const parsed = schemas.query.safeParse(req.query);
      if (!parsed.success) {
        return res.status(400).json({
          error: 'Invalid query parameters.',
          details: parsed.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
        });
      }
    }
    if (schemas.body) {
      const parsed = schemas.body.safeParse(req.body ?? {});
      if (!parsed.success) {
        return res.status(400).json({
          error: 'Invalid request body.',
          details: parsed.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
        });
      }
      req.body = parsed.data;
    }
    return next();
  };
}

export const CopilotHistoryTurnSchema = z
  .object({
    sender: z.literal('user'),
    text: z.string().trim().min(1).max(1000),
  })
  .strict();

export const UntrustedTelemetryPayloadSchema = z
  .object({
    id: z.string().max(128).optional(),
    event: z.string().max(300).optional(),
    severity: z.string().max(32).optional(),
    ip: z.string().max(64).optional(),
    destIp: z.string().max(64).optional().nullable(),
    dest_ip: z.string().max(64).optional().nullable(),
    asset: z.string().max(160).optional(),
    protocol: z.string().max(32).optional().nullable(),
    payloadSnippet: z.string().max(2000).optional(),
    payload_snippet: z.string().max(2000).optional(),
  })
  .passthrough();

export const ApiSchemas = {
  copilot: z.object({
    message: z.string().trim().min(1, 'message string is required.').max(4000),
    context: z
      .record(z.string().max(64), z.any())
      .refine((val) => JSON.stringify(val).length <= 16_000, {
        message: 'context exceeds maximum serialized size (16000 bytes).',
      })
      .optional(),
    history: z.array(CopilotHistoryTurnSchema).max(10).optional(),
    send_raw_identifiers: z.boolean().optional(),
  }),
  simulateAttack: z.object({
    mode: z.enum(['single', 'kill_chain']).optional(),
  }),
  analyzePacket: z.object({
    anomaly: UntrustedTelemetryPayloadSchema,
    send_raw_identifiers: z.boolean().optional(),
  }),
  analyzeAlert: z.object({
    alert: UntrustedTelemetryPayloadSchema,
    send_raw_identifiers: z.boolean().optional(),
  }),
  ingestTelemetry: z.object({
    alerts: z.array(z.record(z.string(), z.any())).max(200).optional(),
    network_events: z.array(z.record(z.string(), z.any())).max(500).optional(),
    traffic_metrics: z.array(z.record(z.string(), z.any())).max(200).optional(),
    incidents: z.array(z.record(z.string(), z.any())).max(100).optional(),
  }),
  ingestPcap: z.object({
    filename: z.string().trim().min(1).max(200).optional(),
    contentBase64: z.string().min(1, 'contentBase64 string is required.'),
  }),
  rulesGenerate: z.object({
    description: z.string().trim().min(1, 'Rule description is required.').max(1000),
    send_raw_identifiers: z.boolean().optional(),
  }),
  threatLookup: z.object({
    indicator: z.string().trim().min(1, 'indicator string is required.').max(255),
  }),
  threatSync: z.object({
    limit: z.number().int().min(1).max(50).optional(),
  }),
  protectedAsset: z.object({
    cidr: z.string().trim().min(1, 'cidr or hostname is required.').max(128),
    label: z.string().trim().min(1).max(120).optional(),
    reason: z.string().trim().min(1).max(300).optional(),
    org_id: z.string().trim().max(128).optional().nullable(),
  }),
  reportSchedule: z.object({
    enabled: z.boolean(),
    cadence: z.enum(['daily', 'weekly']).optional(),
    org_id: z.string().trim().max(128).optional().nullable(),
  }),
  suppressionRule: z.object({
    rule_id: z.string().trim().max(128).optional().nullable(),
    source_ip: z.string().trim().max(128).optional().nullable(),
    asset: z.string().trim().max(128).optional().nullable(),
    reason: z.string().trim().min(3, 'Suppression reason (min 3 chars) is required.').max(300),
    expires_at: z.string().trim().min(1, 'expires_at ISO timestamp is required.').max(64),
  }),
};
