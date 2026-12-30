export interface EvidenceRow {
  id: string;
  owner_id?: string | null;
  org_id?: string | null;
  source_ip?: string | null;
  destination_ip?: string | null;
  ip?: string | null;
  source_port?: number | null;
  destination_port?: number | null;
  protocol?: string | null;
  severity?: string | null;
  event?: string | null;
  event_type?: string | null;
}

export interface StructuredClaim {
  text: string;
  eventIds: string[];
  referencedIp?: string | null;
  referencedPort?: number | null;
  referencedProtocol?: string | null;
}

export interface ValidatedClaim extends StructuredClaim {
  verified: boolean;
  reason: string;
  resolvedEventIds: string[];
}

export interface ClaimValidationSummary {
  verifiedClaims: ValidatedClaim[];
  unverifiedClaims: ValidatedClaim[];
  allClaims: ValidatedClaim[];
  verificationRate: number;
}

function rowSupportsIp(row: EvidenceRow, ip: string): boolean {
  const target = ip.trim().toLowerCase();
  if (!target) return true;
  return [row.source_ip, row.destination_ip, row.ip]
    .filter(Boolean)
    .some((v) => String(v).trim().toLowerCase() === target);
}

function rowSupportsPort(row: EvidenceRow, port: number): boolean {
  return Number(row.source_port) === port || Number(row.destination_port) === port;
}

function rowSupportsProtocol(row: EvidenceRow, proto: string): boolean {
  const p = proto.trim().toUpperCase();
  if (!p) return true;
  return String(row.protocol || '').trim().toUpperCase() === p;
}

/**
 * Verifies every AI claim against tenant-scoped raw evidence rows:
 * 1. Every cited eventId must exist in the tenant's evidence set.
 * 2. Any referenced IP, port, or protocol must match at least one cited row.
 */
export function validateClaims(
  claims: StructuredClaim[],
  evidenceRows: EvidenceRow[],
  tenantId?: string | null,
  orgId?: string | null
): ClaimValidationSummary {
  const byId = new Map<string, EvidenceRow>();
  for (const row of evidenceRows) {
    if (!row?.id) continue;
    if (tenantId && row.owner_id && row.owner_id !== tenantId) {
      const sameOrg = Boolean(orgId && row.org_id && row.org_id === orgId);
      if (!sameOrg) continue;
    }
    byId.set(String(row.id), row);
  }

  const allClaims: ValidatedClaim[] = [];
  for (const claim of claims) {
    const citedIds = Array.isArray(claim.eventIds) ? claim.eventIds.map(String).filter(Boolean) : [];
    if (citedIds.length === 0) {
      allClaims.push({
        ...claim,
        verified: false,
        reason: 'Claim cites zero event IDs.',
        resolvedEventIds: [],
      });
      continue;
    }

    const resolvedRows: EvidenceRow[] = [];
    const missingIds: string[] = [];
    for (const id of citedIds) {
      const found = byId.get(id);
      if (found) resolvedRows.push(found);
      else missingIds.push(id);
    }

    if (missingIds.length > 0) {
      allClaims.push({
        ...claim,
        verified: false,
        reason: `Unresolved or cross-tenant event ID(s): ${missingIds.join(', ')}`,
        resolvedEventIds: resolvedRows.map((r) => r.id),
      });
      continue;
    }

    if (claim.referencedIp && !resolvedRows.some((r) => rowSupportsIp(r, claim.referencedIp!))) {
      allClaims.push({
        ...claim,
        verified: false,
        reason: `Referenced IP '${claim.referencedIp}' is not supported by cited event(s).`,
        resolvedEventIds: resolvedRows.map((r) => r.id),
      });
      continue;
    }

    if (
      typeof claim.referencedPort === 'number' &&
      !resolvedRows.some((r) => rowSupportsPort(r, claim.referencedPort!))
    ) {
      allClaims.push({
        ...claim,
        verified: false,
        reason: `Referenced port '${claim.referencedPort}' is not supported by cited event(s).`,
        resolvedEventIds: resolvedRows.map((r) => r.id),
      });
      continue;
    }

    if (
      claim.referencedProtocol &&
      !resolvedRows.some((r) => rowSupportsProtocol(r, claim.referencedProtocol!))
    ) {
      allClaims.push({
        ...claim,
        verified: false,
        reason: `Referenced protocol '${claim.referencedProtocol}' is not supported by cited event(s).`,
        resolvedEventIds: resolvedRows.map((r) => r.id),
      });
      continue;
    }

    allClaims.push({
      ...claim,
      verified: true,
      reason: `Verified against ${resolvedRows.length} tenant event record(s).`,
      resolvedEventIds: resolvedRows.map((r) => r.id),
    });
  }

  const verifiedClaims = allClaims.filter((c) => c.verified);
  const unverifiedClaims = allClaims.filter((c) => !c.verified);
  const verificationRate =
    allClaims.length > 0 ? Number((verifiedClaims.length / allClaims.length).toFixed(4)) : 1;

  return {
    verifiedClaims,
    unverifiedClaims,
    allClaims,
    verificationRate,
  };
}
