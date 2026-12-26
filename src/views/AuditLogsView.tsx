import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { ClipboardList, Download, RefreshCw, Search, ShieldCheck, AlertTriangle } from 'lucide-react';
import { authorizedFetch } from '../lib/apiClient';
import { AuditLogRecord, VALID_AUDIT_ACTIONS, fetchAuditLogs } from '../lib/auditLogger';

export const AuditLogsView: React.FC = () => {
  const [logs, setLogs] = useState<AuditLogRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [verifyResult, setVerifyResult] = useState<{
    intact: boolean;
    checked: number;
    broken_id?: string | null;
    reason?: string;
  } | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [actionFilter, setActionFilter] = useState<string>('ALL');
  const [actorFilter, setActorFilter] = useState<string>('ALL');
  const [timeWindow, setTimeWindow] = useState<'ALL' | '24H' | '7D'>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [identityPrincipal, setIdentityPrincipal] = useState('');
  const [identityBusy, setIdentityBusy] = useState(false);
  const [identityReport, setIdentityReport] = useState<{
    principal: string;
    event_count: number;
    risk_score: number;
    providers_seen: string[];
    findings: Array<{ kind: string; severity: string; mitre_id: string; timestamp: string; summary: string }>;
    devices: Array<{ device_id: string; device_name: string; device_os: string; ips: string[]; event_count: number }>;
  } | null>(null);

  const handleInvestigateIdentity = async () => {
    const target = identityPrincipal.trim();
    if (!target) return;
    setIdentityBusy(true);
    try {
      const res = await authorizedFetch(`/api/identity/investigate/${encodeURIComponent(target)}`);
      const data = await res.json().catch(() => null);
      if (res.ok && data) setIdentityReport(data);
    } finally {
      setIdentityBusy(false);
    }
  };

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchAuditLogs();
      setLogs(Array.isArray(data) ? data : []);
    } catch (err: any) {
      setError(err?.message || 'Failed to load audit logs.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  const uniqueActors = useMemo(() => {
    const actors = new Set<string>();
    for (const l of logs) {
      if (l.user) actors.add(l.user);
    }
    return Array.from(actors).sort();
  }, [logs]);

  const filteredLogs = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const now = Date.now();
    const cutoffMs =
      timeWindow === '24H'
        ? now - 24 * 3600_000
        : timeWindow === '7D'
        ? now - 7 * 24 * 3600_000
        : 0;

    return logs.filter((entry) => {
      const matchesAction = actionFilter === 'ALL' || entry.action === actionFilter;
      const matchesActor = actorFilter === 'ALL' || entry.user === actorFilter;
      const matchesTime =
        cutoffMs === 0 || new Date(entry.timestamp).getTime() >= cutoffMs;
      const matchesQuery =
        !q ||
        String(entry.user || '').toLowerCase().includes(q) ||
        String(entry.entity || '').toLowerCase().includes(q) ||
        String(entry.action || '').toLowerCase().includes(q) ||
        JSON.stringify(entry.new_value ?? '').toLowerCase().includes(q);
      return matchesAction && matchesActor && matchesTime && matchesQuery;
    });
  }, [logs, actionFilter, actorFilter, timeWindow, searchQuery]);

  const handleExportJson = () => {
    const blob = new Blob([JSON.stringify(filteredLogs, null, 2)], {
      type: 'application/json;charset=utf-8;',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cyberorbit-audit-trail-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleExportCsv = () => {
    const escapeCsv = (val: unknown) => {
      const s = typeof val === 'string' ? val : JSON.stringify(val ?? '');
      return `"${s.replace(/"/g, '""')}"`;
    };
    const header = ['ID', 'Timestamp', 'Actor', 'Action', 'Entity', 'Old Value', 'New Value'];
    const rows = filteredLogs.map((l) => [
      escapeCsv(l.id),
      escapeCsv(l.timestamp),
      escapeCsv(l.user),
      escapeCsv(l.action),
      escapeCsv(l.entity),
      escapeCsv(l.old_value),
      escapeCsv(l.new_value),
    ]);
    const csv = [header.join(','), ...rows.map((r) => r.join(','))].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cyberorbit-audit-trail-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleVerifyChain = async () => {
    setVerifying(true);
    try {
      const resp = await authorizedFetch('/api/audit/verify');
      if (resp.ok) {
        const data = await resp.json();
        setVerifyResult(data);
      }
    } catch {
      // Non-fatal
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="flex flex-col gap-5">
      {/* Header & Controls */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm flex flex-wrap justify-between items-center gap-4">
        <div>
          <h2 className="font-display text-lg font-extrabold text-[#253835] flex items-center gap-2 m-0">
            <ClipboardList className="w-5 h-5 text-[#d49b28]" />
            <span>SOC Audit Trail & Compliance Ledger</span>
          </h2>
          <p className="text-xs text-[#6c8582] mt-0.5 m-0">
            Append-only hash-chained record of analyst triage, rule edits, logins, and containment approvals.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => void handleVerifyChain()}
            disabled={verifying}
            className="bg-[#e8f5e9] hover:bg-[#d2ebd5] text-[#1b5e20] px-4 py-2 rounded-full font-bold text-xs border border-[#a5d6a7] cursor-pointer flex items-center gap-1.5 disabled:opacity-50"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>{verifying ? 'Verifying...' : 'Verify Hash Chain'}</span>
          </button>
          <button
            onClick={() => void loadLogs()}
            disabled={loading}
            className="bg-[#f0f5f3] hover:bg-[#dce3e0] text-[#334d4a] px-4 py-2 rounded-full font-bold text-xs border border-[#d4deda] cursor-pointer flex items-center gap-1.5 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
          <button
            onClick={handleExportCsv}
            disabled={filteredLogs.length === 0}
            className="bg-[#334d4a] hover:bg-[#253835] text-white px-5 py-2 rounded-full font-bold text-xs border-none cursor-pointer flex items-center gap-1.5 disabled:opacity-40"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export CSV ({filteredLogs.length})</span>
          </button>
          <button
            onClick={handleExportJson}
            disabled={filteredLogs.length === 0}
            className="bg-[#f0f5f3] hover:bg-[#dce3e0] text-[#334d4a] px-4 py-2 rounded-full font-bold text-xs border border-[#d4deda] cursor-pointer flex items-center gap-1.5 disabled:opacity-40"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {verifyResult && (
        <div
          className={`rounded-2xl px-4 py-3 border text-xs font-bold flex items-center gap-2 ${
            verifyResult.intact
              ? 'bg-[#e8f5e9] border-[#a5d6a7] text-[#1b5e20]'
              : 'bg-[#fde8e8] border-[#f8b4b4] text-[#a61b1b]'
          }`}
        >
          {verifyResult.intact ? (
            <ShieldCheck className="w-4 h-4 shrink-0" />
          ) : (
            <AlertTriangle className="w-4 h-4 shrink-0" />
          )}
          <span>
            {verifyResult.intact
              ? `Hash Chain Intact (${verifyResult.checked} chained audit record(s) verified)`
              : `Hash Chain Tamper Detected at row ${verifyResult.broken_id || 'unknown'}: ${verifyResult.reason || 'hash mismatch'}`}
          </span>
        </div>
      )}

      {/* Identity Investigation (Entra ID / Okta / AWS IAM) */}
      <div className="bg-white rounded-[24px] p-4 border border-[#d4deda] shadow-xs space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <span className="text-xs font-extrabold text-[#253835] block">
              Identity Investigation (Entra ID · Okta · AWS IAM)
            </span>
            <span className="text-[11px] text-[#6c8582]">
              Inspect login anomalies, impossible travel, privilege changes, and user-to-device links
            </span>
          </div>
          <div className="flex items-center gap-2">
            <input
              type="text"
              value={identityPrincipal}
              onChange={(e) => setIdentityPrincipal(e.target.value)}
              placeholder="Principal email or IAM user..."
              className="px-3.5 py-1.5 rounded-full border border-[#d4deda] text-xs text-[#253835] bg-[#f8faf9] min-w-[220px]"
            />
            <button
              type="button"
              disabled={identityBusy || !identityPrincipal.trim()}
              onClick={() => void handleInvestigateIdentity()}
              className="px-4 py-1.5 rounded-full text-xs font-bold bg-[#334d4a] text-white border-none cursor-pointer disabled:opacity-40"
            >
              {identityBusy ? 'Investigating...' : 'Investigate'}
            </button>
          </div>
        </div>

        {identityReport && (
          <div className="bg-[#f8faf9] border border-[#d4deda] rounded-2xl p-3.5 text-xs space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-bold text-[#253835]">
                Principal: <span className="font-mono-code">{identityReport.principal}</span> · Events:{' '}
                {identityReport.event_count} · Providers:{' '}
                {identityReport.providers_seen.join(', ') || 'None'}
              </span>
              <span className="px-2.5 py-0.5 rounded-full font-mono-code font-bold bg-white border border-[#d4deda] text-[#253835]">
                RISK: {identityReport.risk_score}/100
              </span>
            </div>
            {identityReport.findings.length > 0 && (
              <div className="space-y-1">
                {identityReport.findings.map((f, idx) => (
                  <div key={idx} className="bg-white border border-[#d4deda] rounded-lg px-2.5 py-1.5 text-[11px]">
                    <span className="font-bold text-[#a61b1b]">
                      [{f.severity}] {f.kind} ({f.mitre_id})
                    </span>{' '}
                    — {f.summary}
                  </div>
                ))}
              </div>
            )}
            {identityReport.devices.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {identityReport.devices.map((d) => (
                  <span
                    key={d.device_id}
                    className="bg-white border border-[#d4deda] rounded-lg px-2.5 py-1 text-[11px] font-mono-code text-[#253835]"
                  >
                    Device: {d.device_name} ({d.device_os}) · IPs: {d.ips.join(', ') || 'N/A'}
                  </span>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Filters */}
      <div className="bg-white rounded-[24px] p-4 border border-[#d4deda] shadow-xs flex flex-wrap items-center gap-3">
        <div className="flex-1 min-w-[220px] flex items-center gap-2 bg-[#f0f5f3] px-3.5 py-2 rounded-full border border-[#d4deda]">
          <Search className="w-4 h-4 text-[#6c8582]" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter by actor email, entity ID, or action..."
            className="w-full bg-transparent border-none outline-none text-xs text-[#253835]"
          />
        </div>

        <select
          value={actionFilter}
          onChange={(e) => setActionFilter(e.target.value)}
          className="bg-[#f0f5f3] text-[#253835] text-xs font-bold px-3.5 py-2 rounded-full border border-[#d4deda] outline-none cursor-pointer"
        >
          <option value="ALL">ALL ACTIONS ({logs.length})</option>
          {VALID_AUDIT_ACTIONS.map((act) => (
            <option key={act} value={act}>
              {act}
            </option>
          ))}
        </select>

        <select
          value={actorFilter}
          onChange={(e) => setActorFilter(e.target.value)}
          className="bg-[#f0f5f3] text-[#253835] text-xs font-bold px-3.5 py-2 rounded-full border border-[#d4deda] outline-none cursor-pointer"
        >
          <option value="ALL">ALL ACTORS ({uniqueActors.length})</option>
          {uniqueActors.map((actor) => (
            <option key={actor} value={actor}>
              {actor}
            </option>
          ))}
        </select>

        <select
          value={timeWindow}
          onChange={(e) => setTimeWindow(e.target.value as 'ALL' | '24H' | '7D')}
          className="bg-[#f0f5f3] text-[#253835] text-xs font-bold px-3.5 py-2 rounded-full border border-[#d4deda] outline-none cursor-pointer"
        >
          <option value="ALL">All Time</option>
          <option value="24H">Last 24 Hours</option>
          <option value="7D">Last 7 Days</option>
        </select>
      </div>

      {/* Audit Table */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm">
        {error && (
          <div className="mb-4 bg-[#fde8e8] text-[#d94b4b] p-3 rounded-xl text-xs font-semibold border border-[#f8b4b4]">
            {error}
          </div>
        )}

        {loading && logs.length === 0 ? (
          <div className="py-12 text-center text-xs font-bold text-[#6c8582]">
            Loading audit trail from Supabase...
          </div>
        ) : filteredLogs.length === 0 ? (
          <div className="py-12 text-center bg-[#f8faf9] rounded-2xl border border-dashed border-[#c2d1cc]">
            <ShieldCheck className="w-8 h-8 text-[#2d9d78] mx-auto mb-2 opacity-70" />
            <p className="text-xs font-bold text-[#334d4a] m-0">No Audit Events Recorded Yet</p>
            <p className="text-[11px] text-[#6c8582] mt-1 m-0">
              Actions such as logins, alert triage, rule changes, and containment approvals appear here.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#d4deda] text-left text-[10px] font-bold text-[#6c8582] uppercase tracking-wider">
                  <th className="py-3 px-3">TIMESTAMP</th>
                  <th className="py-3 px-3">ACTOR</th>
                  <th className="py-3 px-3">ACTION</th>
                  <th className="py-3 px-3">ENTITY</th>
                  <th className="py-3 px-3">DETAILS</th>
                </tr>
              </thead>
              <tbody>
                {filteredLogs.slice(0, 100).map((entry) => (
                  <tr key={entry.id} className="border-b border-[#edf2f0] hover:bg-[#f0f5f3]">
                    <td className="py-3 px-3 font-mono-code text-[11px] text-[#6c8582] whitespace-nowrap">
                      {new Date(entry.timestamp).toLocaleString()}
                    </td>
                    <td className="py-3 px-3 font-semibold text-[#253835]">{entry.user}</td>
                    <td className="py-3 px-3">
                      <span className="px-2.5 py-0.5 rounded-full text-[10px] font-bold bg-[#334d4a]/10 text-[#334d4a]">
                        {entry.action}
                      </span>
                    </td>
                    <td className="py-3 px-3 font-mono-code text-[11px] text-[#334d4a]">
                      {entry.entity}
                    </td>
                    <td className="py-3 px-3 font-mono-code text-[10px] text-[#6c8582] max-w-md truncate">
                      {entry.new_value ? JSON.stringify(entry.new_value) : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
