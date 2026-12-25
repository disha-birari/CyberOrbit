import crypto from 'node:crypto';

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
  if (subscriberOrgId && rowOrgId) {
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
