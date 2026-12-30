import { computeAuditRowHash } from '../policy/engine';
import { applyTenantOrOrgFilter } from './serverSecurity';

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

/** Serialized hash-chained audit writer, with an in-memory fallback when Supabase is unavailable. */
export function createAuditPersister(supabaseServer: any, memoryAuditLogs: any[]) {
  const scopeQueues = new Map<string, Promise<void>>();

  async function writeChained(entry: Record<string, any>) {
    const orgId = entry.org_id ? String(entry.org_id) : null;
    const ownerId = entry.owner_id ? String(entry.owner_id) : null;
    let prevHash: string | null = null;

    if (supabaseServer) {
      try {
        let prevQ = supabaseServer
          .from('audit_logs')
          .select('row_hash')
          .not('row_hash', 'is', null)
          .order('timestamp', { ascending: false })
          .limit(1);
        prevQ = orgId
          ? prevQ.eq('org_id', orgId)
          : applyTenantOrOrgFilter(prevQ, ownerId, null);
        const { data: prevRows } = await prevQ;
        if (Array.isArray(prevRows) && prevRows[0]?.row_hash) {
          prevHash = String(prevRows[0].row_hash);
        }
      } catch {
        // Non-fatal if migration 017 not yet applied
      }
    } else {
      const prevMem = memoryAuditLogs.find((m) => {
        if (!m.row_hash) return false;
        if (orgId) return m.org_id === orgId || m.owner_id === ownerId;
        if (ownerId) return m.owner_id === ownerId;
        return true;
      });
      prevHash = prevMem?.row_hash ? String(prevMem.row_hash) : null;
    }

    const rowHash = computeAuditRowHash(entry, prevHash);
    const chainedEntry = { ...entry, prev_hash: prevHash, row_hash: rowHash };

    if (supabaseServer) {
      try {
        const { error } = await supabaseServer.from('audit_logs').insert([chainedEntry]);
        if (!error) return;
        console.error('Audit log write failed:', error.message);
      } catch {
        // Fallback to memory buffer if offline
      }
    }
    memoryAuditLogs.unshift(chainedEntry);
    if (memoryAuditLogs.length > 2_000) {
      memoryAuditLogs.length = 2_000;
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
