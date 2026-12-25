import { computeAuditRowHash } from '../policy/engine';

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
];

/** Hash-chained audit writer, with an in-memory fallback when Supabase is unavailable. */
export function createAuditPersister(supabaseServer: any, memoryAuditLogs: any[]) {
  return async function persistAuditEntry(entry: Record<string, any>) {
    let prevHash: string | null = null;
    if (supabaseServer) {
      try {
        let prevQ = supabaseServer
          .from('audit_logs')
          .select('row_hash')
          .not('row_hash', 'is', null)
          .order('timestamp', { ascending: false })
          .limit(1);
        if (entry.owner_id) prevQ = prevQ.eq('owner_id', entry.owner_id);
        const { data: prevRows } = await prevQ;
        if (Array.isArray(prevRows) && prevRows[0]?.row_hash) {
          prevHash = String(prevRows[0].row_hash);
        }
      } catch {
        // Non-fatal if migration 017 not yet applied
      }
    } else {
      const prevMem = memoryAuditLogs.find(
        (m) => (!entry.owner_id || m.owner_id === entry.owner_id) && m.row_hash
      );
      prevHash = prevMem?.row_hash ? String(prevMem.row_hash) : null;
    }

    const rowHash = computeAuditRowHash(entry, prevHash);
    const chainedEntry = { ...entry, prev_hash: prevHash, row_hash: rowHash };

    if (supabaseServer) {
      try {
        const { error } = await supabaseServer.from('audit_logs').insert([chainedEntry]);
        if (!error) return;
        const { error: retryError } = await supabaseServer.from('audit_logs').insert([entry]);
        if (!retryError) return;
        console.error('Audit log write failed:', retryError.message);
      } catch {
        // Fallback to memory buffer if offline
      }
    }
    memoryAuditLogs.unshift(chainedEntry);
  }
}
