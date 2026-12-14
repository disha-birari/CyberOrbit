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

export function ipMatchesCidr(targetIp: string, cidrOrIp: string): boolean {
  const ipTrim = targetIp.trim();
  const rawRule = cidrOrIp.trim();
  if (!ipTrim || !rawRule) return false;

  const ipVer = net.isIP(ipTrim);
  if (ipVer === 0) return false;

  const [networkPart, prefixStr] = rawRule.split('/');
  const ruleVer = net.isIP(networkPart);
  if (ruleVer !== ipVer) return false;

  if (ipVer === 4) {
    const prefix = prefixStr !== undefined ? Number(prefixStr) : 32;
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return (ipv4ToInt(ipTrim) & mask) === (ipv4ToInt(networkPart) & mask);
  }

  const prefix = prefixStr !== undefined ? Number(prefixStr) : 128;
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return false;
  const shift = BigInt(128 - prefix);
  return (ipv6ToBigInt(ipTrim) >> shift) === (ipv6ToBigInt(networkPart) >> shift);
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

  const targetIsIp = net.isIP(targetClean) !== 0;
  const targetLower = targetClean.toLowerCase();

  for (const entry of entries) {
    const rule = String(entry.cidr || '').trim();
    if (!rule) continue;

    if (targetIsIp && net.isIP(rule.split('/')[0]) !== 0) {
      if (ipMatchesCidr(targetClean, rule)) {
        return {
          protected: true,
          match: entry,
          reason: `Target '${targetClean}' matches protected asset '${entry.label}' (${rule}): ${entry.reason}`,
        };
      }
    } else if (net.isIP(rule.split('/')[0]) === 0) {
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
