import type { Response } from 'express';

/**
 * Logs internal errors server-side and returns a sanitized public message to clients
 * so internal stack traces, table/column names, or host paths are never leaked.
 */
export function safeErrorResponse(
  res: Response,
  status: number,
  publicMessage: string,
  internalErr?: unknown
) {
  if (internalErr !== undefined) {
    console.error(`[API ${status}] ${publicMessage}:`, internalErr);
  }
  return res.status(status).json({ error: publicMessage });
}
