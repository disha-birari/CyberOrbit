import type { Request, Response, NextFunction } from 'express';

export function buildAllowedOrigins(): string[] {
  const raw = (process.env.CORS_ALLOWED_ORIGINS || '').trim();
  const configured = raw
    ? raw.split(',').map((s) => s.trim()).filter(Boolean)
    : [];
  if (process.env.NODE_ENV !== 'production') {
    return Array.from(
      new Set([
        ...configured,
        'http://localhost:3000',
        'http://127.0.0.1:3000',
        'http://localhost:5173',
        'http://127.0.0.1:5173',
      ])
    );
  }
  return configured;
}

export function securityHeadersAndCorsMiddleware(
  req: Request,
  res: Response,
  next: NextFunction
) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader(
    'Content-Security-Policy',
    [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
      "font-src 'self' https://fonts.gstatic.com data:",
      "img-src 'self' data: blob: https:",
      "connect-src 'self' https://*.supabase.co wss://*.supabase.co https://generativelanguage.googleapis.com",
      "frame-ancestors 'none'",
      "object-src 'none'",
      "base-uri 'self'",
    ].join('; ')
  );

  const origin = req.headers.origin;
  const allowedOrigins = buildAllowedOrigins();
  if (origin && allowedOrigins.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PATCH,DELETE,OPTIONS');
    res.setHeader(
      'Access-Control-Allow-Headers',
      'Content-Type, Authorization, X-Collector-Token'
    );
  }

  if (req.method === 'OPTIONS') {
    if (origin && !allowedOrigins.includes(origin)) {
      return res.status(403).json({ error: 'CORS origin not allowed.' });
    }
    return res.status(204).end();
  }

  return next();
}
