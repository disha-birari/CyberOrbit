import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';

export function isSafeRegexPattern(pattern: string): { safe: boolean; reason?: string } {
  const raw = String(pattern || '').trim();
  if (!raw || raw.length > 500) {
    return { safe: false, reason: 'Pattern must be between 1 and 500 characters.' };
  }
  if (/(\([^)]*[+*][^)]*\)[+*?{])|(\.\*.*\.\*)/.test(raw)) {
    return { safe: false, reason: 'Nested quantifiers or multiple greedy wildcards risk ReDoS.' };
  }
  try {
    new RegExp(raw);
    return { safe: true };
  } catch {
    return { safe: false, reason: 'Invalid regular expression syntax.' };
  }
}

export const MAX_PCAP_UPLOAD_BYTES = 5 * 1024 * 1024; // 5 MiB

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export function deterministicUuidFromSeed(seed: string): string {
  const hex = crypto.createHash('sha256').update(seed).digest('hex');
  const bytes = Buffer.from(hex.slice(0, 32), 'hex');
  bytes[6] = (bytes[6] & 0x0f) | 0x50;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const h = bytes.toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

export function canStreamAlertToSubscriber(
  alertRow: any,
  subscriberUserId: string | null,
  subscriberOrgId: string | null
): boolean {
  if (!alertRow || typeof alertRow !== 'object') return false;
  const rowOwnerId = alertRow.owner_id ? String(alertRow.owner_id) : null;
  const rowOrgId = alertRow.org_id ? String(alertRow.org_id) : null;

  if (!subscriberUserId && !subscriberOrgId) {
    return !rowOwnerId && !rowOrgId;
  }
  // A team alert goes only to that team, even if the subscriber originally created it.
  if (rowOrgId) {
    return rowOrgId === subscriberOrgId;
  }
  if (subscriberUserId && rowOwnerId) {
    return rowOwnerId === subscriberUserId;
  }
  return false;
}

export function ensureUuid(candidate: unknown, seed: string): string {
  const raw = String(candidate || '').trim();
  if (UUID_RE.test(raw)) return raw;
  return deterministicUuidFromSeed(raw ? `${seed}|${raw}` : seed);
}

export function tenantScopedUuid(
  ownerId: string | null | undefined,
  candidateId: unknown,
  fallbackSeed: string
): string {
  const raw = String(candidateId || '').trim();
  const scopedSeed = raw ? `${ownerId || ''}|id:${raw}` : `${ownerId || ''}|${fallbackSeed}`;
  return deterministicUuidFromSeed(scopedSeed);
}

function isPrivateOrBlockedIp(ip: string): boolean {
  const clean = ip.replace(/^\[|\]$/g, '').toLowerCase();
  if (
    clean === '::1' ||
    clean === '::' ||
    clean.startsWith('fe80:') ||
    clean.startsWith('fc') ||
    clean.startsWith('fd') ||
    clean.startsWith('ff') ||
    clean.startsWith('64:ff9b:') ||
    clean.startsWith('2001:db8:')
  ) {
    return true;
  }
  // Check IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d) IPv6 addresses
  const lastColon = clean.lastIndexOf(':');
  const tail = lastColon !== -1 ? clean.slice(lastColon + 1) : clean;
  const v4 = net.isIPv4(tail) ? tail : clean;
  if (!net.isIPv4(v4)) return net.isIPv6(clean) ? false : true;
  const parts = v4.split('.').map(Number);
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

export async function validateExternalTaxiiUrl(
  rawUrl: string
): Promise<{ ok: true; url: URL; pinnedAddress: string; pinnedFamily: 4 | 6 } | { ok: false; reason: string }> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, reason: 'Invalid TAXII collection URL.' };
  }

  const allowHttp = process.env.ALLOW_HTTP_TAXII_DEV === 'true';
  if (parsed.protocol !== 'https:' && !(allowHttp && parsed.protocol === 'http:')) {
    return { ok: false, reason: 'TAXII collection_url must use https://.' };
  }

  const host = parsed.hostname.toLowerCase();
  if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    return { ok: false, reason: 'Blocked internal or localhost TAXII host.' };
  }

  const allowedHosts = (process.env.TAXII_ALLOWED_HOSTS || '')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  if (allowedHosts.length > 0 && !allowedHosts.includes(host)) {
    return { ok: false, reason: 'TAXII host is not in TAXII_ALLOWED_HOSTS.' };
  }

  const bareHost = host.replace(/^\[|\]$/g, '');
  const ipVer = net.isIP(bareHost);
  if (ipVer === 4 || ipVer === 6) {
    if (isPrivateOrBlockedIp(bareHost)) {
      return { ok: false, reason: 'Blocked private or link-local TAXII IP.' };
    }
    return { ok: true, url: parsed, pinnedAddress: bareHost, pinnedFamily: ipVer };
  }

  try {
    const resolved = await dns.lookup(host, { all: true });
    if (!resolved.length || resolved.some((r) => isPrivateOrBlockedIp(r.address))) {
      return { ok: false, reason: 'TAXII hostname resolves to a blocked private/internal IP.' };
    }
    const primary = resolved[0];
    const family: 4 | 6 = primary.family === 6 ? 6 : 4;
    return { ok: true, url: parsed, pinnedAddress: primary.address, pinnedFamily: family };
  } catch {
    return { ok: false, reason: 'Unable to resolve TAXII hostname.' };
  }
}

/**
 * Performs an HTTP(S) GET request pinned to the exact validated IP address
 * to prevent DNS-rebinding TOCTOU attacks while preserving TLS SNI.
 */
export function fetchWithPinnedIp(
  url: URL,
  pinnedAddress: string,
  pinnedFamily: 4 | 6,
  headers: Record<string, string> = {},
  timeoutMs = 10_000
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const client = url.protocol === 'https:' ? https : http;
    const req = client.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80,
        path: `${url.pathname}${url.search}`,
        method: 'GET',
        headers: {
          Host: url.host,
          ...headers,
        },
        lookup: (_hostname, _opts, cb) => {
          cb(null, pinnedAddress, pinnedFamily);
        },
        ...(url.protocol === 'https:' ? { servername: url.hostname } : {}),
        timeout: timeoutMs,
      },
      (resp) => {
        const status = resp.statusCode || 500;
        if (status >= 300 && status < 400) {
          resp.resume();
          reject(new Error(`Redirects are blocked on TAXII fetch (HTTP ${status}).`));
          return;
        }
        const chunks: Buffer[] = [];
        resp.on('data', (chunk: Buffer) => chunks.push(chunk));
        resp.on('end', () => resolve({ status, body: Buffer.concat(chunks).toString('utf8') }));
      }
    );
    req.on('timeout', () => {
      req.destroy(new Error('TAXII fetch timed out.'));
    });
    req.on('error', reject);
    req.end();
  });
}
