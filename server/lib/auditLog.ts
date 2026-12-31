import { computeAuditRowHash } from '../policy/engine';
import { applyTenantOrOrgFilter, resolveActiveOrgId } from './serverSecurity';

export const VALID_AUDIT_ACTIONS = [
  'LOGIN',
  'ALERT_ACKNOWLEDGED',
  'ALERT_STATUS_CHANGED',
  'ALERT_NOTE_ADDED',
  'INCIDENT_CREATED',
  'INCIDENT_UPDATED',
  'INCIDENT_RESOLVED',
  'RULE_CREATED',
  'RULE_UPDATED',
  'AI_ANALYSIS_GENERATED',
  'RESPONSE_REQUESTED',
  'RESPONSE_APPROVED',
  'RESPONSE_REJECTED',
  'USER_ROLE_CHANGED',
];

/** Read all tenant/org audit logs in chronological order, paging past Supabase's 1,000-row cap. */
export async function fetchAllAuditLogsChronological(
  supabaseServer: any,
  ownerId?: string | null,
  orgId?: string | null,
  pageSize = 1000
): Promise<any[]> {
  const rows: any[] = [];
  for (let from = 0; ; from += pageSize) {
    let q: any = supabaseServer
      .from('audit_logs')
      .select('*')
      .order('timestamp', { ascending: true })
      .order('id', { ascending: true });
    q = applyTenantOrOrgFilter(q, ownerId, orgId);
    const paged = typeof q.range === 'function';
    const { data, error } = await (paged ? q.range(from, from + pageSize - 1) : q);
    if (error) throw error;
    if (!Array.isArray(data)) break;
    rows.push(...data);
    if (!paged || data.length < pageSize) break;
  }
  return rows;
}

/** Serialized hash-chained audit writer, with an in-memory fallback when Supabase is unavailable. */
export function createAuditPersister(supabaseServer: any, memoryAuditLogs: any[]) {
  const scopeQueues = new Map<string, Promise<void>>();

  async function writeChained(input: Record<string, any>) {
    const entry = { ...input };
    const ownerId = entry.owner_id ? String(entry.owner_id) : null;
    // Decide the chain before hashing. The database trigger stamps org_id on insert,
    // so it must already be the chain we link into.
    if (!entry.org_id && ownerId && supabaseServer) {
      const resolved = await resolveActiveOrgId(supabaseServer, ownerId);
      if (resolved) entry.org_id = resolved;
    }
    const orgId = entry.org_id ? String(entry.org_id) : null;

    for (let attempt = 0; attempt < 5; attempt += 1) {
      let prev: { row_hash?: string; timestamp?: string } | null = null;
      if (supabaseServer) {
        try {
          let prevQ = supabaseServer
            .from('audit_logs')
            .select('row_hash, timestamp')
            .not('row_hash', 'is', null)
            .order('timestamp', { ascending: false })
            .limit(1);
          prevQ = orgId
            ? prevQ.eq('org_id', orgId)
            : applyTenantOrOrgFilter(prevQ, ownerId, null);
          const { data: prevRows } = await prevQ;
          if (Array.isArray(prevRows) && prevRows[0]) prev = prevRows[0];
        } catch {
          // Non-fatal if migration 017 not yet applied
        }
      } else {
        prev =
          memoryAuditLogs.find((m) => {
            if (!m.row_hash) return false;
            if (orgId) return m.org_id === orgId;
            return !m.org_id && (ownerId ? m.owner_id === ownerId : true);
          }) ?? null;
      }

      // Verification reads rows in time order, so a successor must be strictly later.
      const prevMs = Date.parse(String(prev?.timestamp || ''));
      if (Number.isFinite(prevMs) && !(Date.parse(String(entry.timestamp)) > prevMs)) {
        entry.timestamp = new Date(prevMs + 1).toISOString();
      }

      const prevHash = prev?.row_hash ? String(prev.row_hash) : null;
      const rowHash = computeAuditRowHash(entry, prevHash);
      const chainedEntry = { ...entry, prev_hash: prevHash, row_hash: rowHash };

      if (supabaseServer) {
        try {
          const { error } = await supabaseServer.from('audit_logs').insert([chainedEntry]);
          if (!error) return;
          // Another process appended to this chain first: read the new head and retry.
          if (error.code === '23505' && attempt < 4) continue;
          console.error('Audit log write failed:', error.message);
        } catch {
          // Fallback to memory buffer if offline
        }
      }
      memoryAuditLogs.unshift(chainedEntry);
      if (memoryAuditLogs.length > 2_000) {
        memoryAuditLogs.length = 2_000;
      }
      return;
    }
  }

  return function persistAuditEntry(entry: Record<string, any>): Promise<void> {
    const scopeKey = entry.org_id
      ? `org:${entry.org_id}`
      : entry.owner_id
        ? `owner:${entry.owner_id}`
        : 'global';
    const prior = scopeQueues.get(scopeKey) || Promise.resolve();
    const next = prior.then(() => writeChained(entry), () => writeChained(entry));
    scopeQueues.set(
      scopeKey,
      next.finally(() => {
        if (scopeQueues.get(scopeKey) === next) {
          scopeQueues.delete(scopeKey);
        }
      })
    );
    return next;
  };
}
