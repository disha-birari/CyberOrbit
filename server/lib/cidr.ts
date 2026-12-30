import net from 'node:net';

export interface ProtectedAssetEntry {
  id?: string;
  cidr: string;
  label: string;
  reason: string;
  is_default?: boolean;
}

export const DEFAULT_PROTECTED_ASSETS: ProtectedAssetEntry[] = [
  {
    id: 'default-loopback-v4',
    cidr: '127.0.0.0/8',
    label: 'IPv4 Loopback',
    reason: 'Loopback range cannot be blocked without breaking local host services.',
    is_default: true,
  },
  {
    id: 'default-loopback-v6',
    cidr: '::1/128',
    label: 'IPv6 Loopback',
    reason: 'IPv6 loopback address cannot be blocked.',
    is_default: true,
  },
  {
    id: 'default-link-local',
    cidr: '169.254.0.0/16',
    label: 'Link-Local / Cloud Metadata',
    reason: 'Link-local and cloud metadata range is protected from automated containment.',
    is_default: true,
  },
  {
    id: 'default-gateway-host',
    cidr: 'gateway',
    label: 'Network Gateways',
    reason: 'Gateway hosts are protected from automated isolation/blocking.',
    is_default: true,
  },
  {
    id: 'default-dns-host',
    cidr: 'dns',
    label: 'DNS Resolvers',
    reason: 'DNS infrastructure is protected to prevent self-inflicted outage.',
    is_default: true,
  },
  {
    id: 'default-sensor-host',
    cidr: 'sensor',
    label: 'Telemetry Sensors',
    reason: 'Security telemetry sensors are protected from containment.',
    is_default: true,
  },
];

function ipv4ToInt(ip: string): number {
  const parts = ip.split('.').map((p) => Number(p));
  return (((parts[0] << 24) >>> 0) + ((parts[1] << 16) >>> 0) + ((parts[2] << 8) >>> 0) + parts[3]) >>> 0;
}

function ipv6ToBigInt(ip: string): bigint {
  let addr = ip.toLowerCase();
  // Convert trailing embedded dotted-quad IPv4 (e.g., ::ffff:127.0.0.1) to two 16-bit hex groups
  const lastColon = addr.lastIndexOf(':');
  if (lastColon !== -1) {
    const tail = addr.slice(lastColon + 1);
    if (net.isIP(tail) === 4) {
      const v4 = ipv4ToInt(tail);
      const hi = ((v4 >>> 16) & 0xffff).toString(16);
      const lo = (v4 & 0xffff).toString(16);
      addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
    }
  }
  if (addr.includes('::')) {
    const [left, right] = addr.split('::');
    const leftParts = left ? left.split(':') : [];
    const rightParts = right ? right.split(':') : [];
    const missing = 8 - (leftParts.length + rightParts.length);
    const expanded = [...leftParts, ...Array(Math.max(0, missing)).fill('0'), ...rightParts];
    addr = expanded.join(':');
  }
  const groups = addr.split(':').map((g) => BigInt(parseInt(g || '0', 16)));
  let result = 0n;
  for (const g of groups) {
    result = (result << 16n) | g;
  }
  return result;
}

interface ParsedRangeV4 {
  version: 4;
  prefix: number;
  start: number;
  end: number;
}

interface ParsedRangeV6 {
  version: 6;
  prefix: number;
  start: bigint;
  end: bigint;
}

type ParsedRange = ParsedRangeV4 | ParsedRangeV6;

const IPV4_MAPPED_PREFIX = 0xffffn;
const IPV6_MAX = (1n << 128n) - 1n;
const HOSTNAME_RE = /^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$/;

function parseStrictPrefix(prefixStr: string | undefined, maxBits: number): number | null {
  if (prefixStr === undefined) return maxBits;
  if (!/^\d+$/.test(prefixStr)) return null;
  const prefix = Number(prefixStr);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxBits) return null;
  return prefix;
}

function parseCidrOrIp(raw: string): ParsedRange | null {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return null;
  const parts = trimmed.split('/');
  if (parts.length > 2) return null;
  const [addrPart, prefixStr] = parts;
  if (!addrPart) return null;

  const ver = net.isIP(addrPart);
  if (ver === 4) {
    const prefix = parseStrictPrefix(prefixStr, 32);
    if (prefix === null) return null;
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    const start = (ipv4ToInt(addrPart) & mask) >>> 0;
    const end = (start | (~mask >>> 0)) >>> 0;
    return { version: 4, prefix, start, end };
  }

  if (ver === 6) {
    const prefix = parseStrictPrefix(prefixStr, 128);
    if (prefix === null) return null;
    const hostBits = BigInt(128 - prefix);
    const mask = prefix === 0 ? 0n : ((IPV6_MAX >> hostBits) << hostBits);
    const start = ipv6ToBigInt(addrPart) & mask;
    const end = start | ((1n << hostBits) - 1n);

    // Normalize IPv4-mapped IPv6 addresses (::ffff:a.b.c.d / ::ffff:xxxx:yyyy) to IPv4
    if (prefix >= 96 && (start >> 32n) === IPV4_MAPPED_PREFIX) {
      const v4Prefix = prefix - 96;
      const v4Start = Number(start & 0xffffffffn) >>> 0;
      const v4End = Number(end & 0xffffffffn) >>> 0;
      return { version: 4, prefix: v4Prefix, start: v4Start, end: v4End };
    }

    return { version: 6, prefix, start, end };
  }

  return null;
}

function rangesOverlap(a: ParsedRange, b: ParsedRange): boolean {
  if (a.version === b.version) {
    return a.start <= b.end && b.start <= a.end;
  }
  // Check if a broad IPv6 CIDR (e.g., ::/0) covers the IPv4-mapped IPv6 space (::ffff:0:0/96)
  const v6 = a.version === 6 ? a : b;
  const v4 = a.version === 4 ? a : b;
  const mappedStart = (IPV4_MAPPED_PREFIX << 32n) | BigInt(v4.start);
  const mappedEnd = (IPV4_MAPPED_PREFIX << 32n) | BigInt(v4.end);
  return v6.start <= mappedEnd && mappedStart <= v6.end;
}

export function isValidContainmentTarget(target: string): boolean {
  const targetClean = String(target || '').trim();
  if (!targetClean) return false;
  if (parseCidrOrIp(targetClean) !== null) return true;
  if (targetClean.includes('..')) return false;
  return HOSTNAME_RE.test(targetClean);
}

export function ipMatchesCidr(targetIpOrCidr: string, cidrOrIp: string): boolean {
  const target = parseCidrOrIp(targetIpOrCidr);
  const rule = parseCidrOrIp(cidrOrIp);
  if (!target || !rule) return false;
  return rangesOverlap(target, rule);
}

export function isContainmentAction(action: string): boolean {
  const upper = String(action || '').toUpperCase().trim();
  return upper === 'BLOCK_IP' || upper === 'ISOLATE_HOST' || upper === 'RATE_LIMIT';
}

export function checkProtectedAsset(
  target: string,
  entries: ProtectedAssetEntry[] = DEFAULT_PROTECTED_ASSETS
): { protected: boolean; match?: ProtectedAssetEntry; reason?: string } {
  const targetClean = String(target || '').trim();
  if (!targetClean) return { protected: false };

  if (!isValidContainmentTarget(targetClean)) {
    return {
      protected: true,
      reason: `Invalid target '${targetClean}': must be a valid IP, CIDR, or hostname without special characters.`,
    };
  }

  const parsedTarget = parseCidrOrIp(targetClean);
  const targetLower = targetClean.toLowerCase();

  if (parsedTarget && parsedTarget.prefix === 0) {
    return {
      protected: true,
      reason: `Wildcard CIDR '${targetClean}' is blocked because it covers all addresses.`,
    };
  }

  for (const entry of entries) {
    const rule = String(entry.cidr || '').trim();
    if (!rule) continue;

    const parsedRule = parseCidrOrIp(rule);
    if (parsedTarget && parsedRule) {
      if (rangesOverlap(parsedTarget, parsedRule)) {
        return {
          protected: true,
          match: entry,
          reason: `Target '${targetClean}' matches protected asset '${entry.label}' (${rule}): ${entry.reason}`,
        };
      }
    } else if (!parsedTarget && !parsedRule) {
      const ruleLower = rule.toLowerCase();
      if (targetLower === ruleLower || targetLower.includes(ruleLower)) {
        return {
          protected: true,
          match: entry,
          reason: `Target '${targetClean}' matches protected infrastructure '${entry.label}' (${rule}): ${entry.reason}`,
        };
      }
    }
  }

  return { protected: false };
}
