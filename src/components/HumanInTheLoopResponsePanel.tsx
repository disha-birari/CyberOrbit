import React, { useState, useEffect } from 'react';
import { authorizedFetch } from '../lib/apiClient';
import { useAuth } from '../context/AuthContext';
import {
  ShieldAlert,
  CheckCircle,
  XCircle,
  UserCheck,
  Bot,
  Activity,
  AlertTriangle,
  Clock,
  Radio,
  Lock,
} from 'lucide-react';

export interface BlastRadiusReport {
  active_legitimate_flows: number;
  unique_peer_hosts: number;
  is_critical_infrastructure: boolean;
  collateral_risk: 'LOW' | 'MEDIUM' | 'HIGH';
  safer_alternative?: string | null;
}

export interface ResponseActionRecordUI {
  id: string;
  requested_by: string;
  approved_by: string;
  action: 'block_ip' | 'investigate_host' | 'monitor_traffic' | 'isolate_host' | string;
  target: string;
  reason: string;
  timestamp: string;
  status: 'PENDING' | 'APPROVED' | 'REJECTED' | string;
  command_executed?: string | null;
  ttl_minutes?: number | null;
  expires_at?: string | null;
  blast_radius?: BlastRadiusReport | null;
}

interface HumanInTheLoopResponsePanelProps {
  onTriggerToast: (msg: string) => void;
  currentOperatorName?: string;
}

export const HumanInTheLoopResponsePanel: React.FC<HumanInTheLoopResponsePanelProps> = ({
  onTriggerToast,
  currentOperatorName,
}) => {
  const { profile, permissions, role } = useAuth();
  const effectiveOperatorName = currentOperatorName || profile.name;
  const [actions, setActions] = useState<ResponseActionRecordUI[]>([]);
  const [loading, setLoading] = useState(false);
  const [busyActionId, setBusyActionId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [ttlByAction, setTtlByAction] = useState<Record<string, number>>({});
  const [dryRunPreview, setDryRunPreview] = useState<string | null>(null);
  const [highRiskConfirmedIds, setHighRiskConfirmedIds] = useState<Record<string, boolean>>({});
  const [protectedAssets, setProtectedAssets] = useState<Array<{ id?: string; cidr: string; label: string; reason: string }>>([]);

  const fetchActions = async () => {
    setLoading(true);
    setActionError(null);
    try {
      const res = await authorizedFetch('/api/response-actions');
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.error || `HTTP ${res.status} loading response queue`);
      }
      const data = await res.json();
      setActions(data);
    } catch (err: any) {
      setActionError(err?.message || 'Failed to load response actions.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchActions();
    authorizedFetch('/api/protected-assets')
      .then((r) => (r.ok ? r.json() : null))
      .then((body) => {
        if (Array.isArray(body?.protected_assets)) {
          setProtectedAssets(body.protected_assets);
        }
      })
      .catch(() => {});
  }, []);

  const handleDecide = async (
    actionId: string,
    decision: 'APPROVED' | 'REJECTED',
    dryRun = false
  ) => {
    if (!permissions.canApproveResponseActions) {
      const msg = `Permission Denied: Role '${role}' cannot approve or reject containment actions.`;
      setActionError(msg);
      onTriggerToast(msg);
      return;
    }
    setActionError(null);
    setDryRunPreview(null);
    setBusyActionId(actionId);
    try {
      const ttlMinutes = ttlByAction[actionId] ?? 60;
      const res = await authorizedFetch('/api/response-actions/decide', {
        method: 'POST',
        body: JSON.stringify({
          action_id: actionId,
          decision,
          ttl_minutes: ttlMinutes,
          dry_run: dryRun,
          approved_by: effectiveOperatorName,
        }),
      });

      const payload = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(payload.error || `HTTP ${res.status} persisting response decision`);
      }

      if (dryRun && payload.dry_run) {
        setDryRunPreview(
          `Dry-Run Preview: ${payload.command_preview}${payload.expires_at ? ` (TTL ${payload.ttl_minutes}m)` : ''}`
        );
        return;
      }

      const updatedRecord: ResponseActionRecordUI = payload;
      setActions((prev) =>
        prev.map((a) => (a.id === actionId ? updatedRecord : a))
      );
      onTriggerToast(
        `Action ${updatedRecord.action} on ${updatedRecord.target} was ${decision} by ${effectiveOperatorName}`
      );
    } catch (err: any) {
      const msg = err?.message || 'Failed to persist response decision.';
      setActionError(msg);
      onTriggerToast(msg);
    } finally {
      setBusyActionId(null);
    }
  };

  const handleRollbackIp = async (rec: ResponseActionRecordUI) => {
    if (!permissions.canApproveResponseActions) return;
    setBusyActionId(rec.id);
    setActionError(null);
    try {
      const res = await authorizedFetch('/api/response-actions/execute-simulated', {
        method: 'POST',
        body: JSON.stringify({
          action: 'UNBLOCK_IP',
          target: rec.target,
          reason: `Rollback temporary containment ${rec.id}`,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status} rolling back IP block`);
      if (data.response_action) {
        setActions((prev) => [data.response_action, ...prev]);
      }
      onTriggerToast(`Rolled back containment for ${rec.target} (UNBLOCK_IP)`);
    } catch (err: any) {
      setActionError(err?.message || 'Rollback failed.');
    } finally {
      setBusyActionId(null);
    }
  };

  const getActionBadge = (actionStr: string) => {
    switch (actionStr.toLowerCase()) {
      case 'block_ip':
        return {
          label: 'BLOCK IP',
          icon: <Lock className="w-3.5 h-3.5" />,
          color: 'bg-[#fde8e8] text-[#d94b4b] border-[#f8b4b4]',
        };
      case 'unblock_ip':
        return {
          label: 'UNBLOCK IP',
          icon: <CheckCircle className="w-3.5 h-3.5" />,
          color: 'bg-[#e8f5e9] text-[#2d9d78] border-[#a5d6a7]',
        };
      case 'isolate_host':
        return {
          label: 'ISOLATE HOST',
          icon: <ShieldAlert className="w-3.5 h-3.5" />,
          color: 'bg-[#fdf3e1] text-[#b8821a] border-[#f6d79b]',
        };
      case 'monitor_host':
      case 'monitor_traffic':
      case 'investigate_host':
      default:
        return {
          label: 'MONITOR HOST',
          icon: <Radio className="w-3.5 h-3.5" />,
          color: 'bg-[#e3f2fd] text-[#1976d2] border-[#90caf9]',
        };
    }
  };

  const pendingActions = actions.filter(
    (a) => a.status === 'PENDING' || a.status === 'PENDING_SECOND_APPROVAL'
  );
  const historyActions = actions.filter(
    (a) => a.status !== 'PENDING' && a.status !== 'PENDING_SECOND_APPROVAL'
  );

  return (
    <div className="flex flex-col gap-6">
      {/* Header Banner */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm flex flex-wrap justify-between items-center gap-4">
        <div>
          <div className="flex items-center gap-2">
            <UserCheck className="w-5 h-5 text-[#d49b28]" />
            <h2 className="font-display text-lg font-extrabold text-[#253835] m-0">
              Human-in-the-Loop Incident Response Control
            </h2>
          </div>
          <p className="text-xs text-[#6c8582] mt-1 m-0">
            Strict AI Safety Policy Enforced: AI recommends actions; Human Analyst explicitly approves or rejects before execution.
          </p>
        </div>

        <div className="flex items-center gap-2 bg-[#f0f5f3] px-3.5 py-1.5 rounded-full border border-[#d4deda]">
          <Bot className="w-4 h-4 text-[#334d4a]" />
          <span className="text-xs font-bold text-[#253835]">AI Direct Execution: </span>
          <span className="text-[11px] font-extrabold text-[#d94b4b] bg-[#fde8e8] px-2 py-0.5 rounded-full uppercase border border-[#f8b4b4]">
            PROHIBITED
          </span>
        </div>
      </div>

      {/* Pending Approval Queue */}
      {actionError && (
        <div className="bg-[#fde8e8] border border-[#f8b4b4] text-[#a61b1b] px-4 py-3 rounded-2xl text-xs font-semibold">
          {actionError}
        </div>
      )}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm">
        <div className="flex justify-between items-center mb-4">
          <h3 className="font-display text-base font-extrabold text-[#253835] m-0 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-[#d49b28]" />
            <span>Pending Analyst Approval Queue</span>
            <span className="text-xs font-bold bg-[#334d4a] text-white px-2.5 py-0.5 rounded-full ml-1">
              {pendingActions.length}
            </span>
          </h3>
          <span className="text-[11px] font-bold text-[#6c8582]">
            Current Operator: <span className="text-[#334d4a] font-extrabold">{effectiveOperatorName}</span>
          </span>
        </div>

        {pendingActions.length === 0 ? (
          <div className="text-center py-8 bg-[#f8faf9] rounded-2xl border border-dashed border-[#c2d1cc]">
            <CheckCircle className="w-8 h-8 text-[#2d9d78] mx-auto mb-2 opacity-80" />
            <p className="text-xs font-bold text-[#253835] m-0">No Pending AI Response Recommendations</p>
            <p className="text-[11px] text-[#6c8582] mt-1">All AI containment advisories have been reviewed.</p>
          </div>
        ) : (
          <div className="space-y-4">
            {pendingActions.map((rec) => {
              const badge = getActionBadge(rec.action);
              return (
                <div
                  key={rec.id}
                  className="bg-[#f8faf9] p-4 rounded-2xl border border-[#d4deda] flex flex-wrap justify-between items-center gap-4 hover:border-[#334d4a]/30 transition-all"
                >
                  <div className="space-y-1.5 max-w-xl">
                    <div className="flex items-center gap-2.5">
                      <span className={`text-[10px] font-extrabold px-2.5 py-0.5 rounded-full border uppercase flex items-center gap-1 ${badge.color}`}>
                        {badge.icon}
                        {badge.label}
                      </span>
                      {(rec as any).policy_tier && (
                        <span className="text-[10px] font-extrabold px-2 py-0.5 rounded-full bg-[#253835] text-white">
                          {(rec as any).policy_tier}
                        </span>
                      )}
                      {rec.status === 'PENDING_SECOND_APPROVAL' && (
                        <span className="text-[10px] font-extrabold px-2 py-0.5 rounded-full bg-[#fdf3e1] text-[#8a5d0a] border border-[#d49b28]">
                          Needs 2nd Approver
                        </span>
                      )}
                      <span className="font-mono-code font-bold text-xs text-[#253835]">
                        Target: <span className="text-[#d49b28]">{rec.target}</span>
                      </span>
                      <span className="text-[10px] font-bold bg-[#334d4a]/10 text-[#334d4a] px-2 py-0.5 rounded-full flex items-center gap-1">
                        <Bot className="w-3 h-3" />
                        {rec.requested_by}
                      </span>
                      {protectedAssets.some((pa) => {
                        const t = String(rec.target || '').toLowerCase();
                        const c = String(pa.cidr || '').toLowerCase();
                        return c && (t === c || (!c.includes('/') && t.includes(c)));
                      }) && (
                        <span className="text-[10px] font-extrabold bg-[#fde8e8] text-[#a61b1b] border border-[#f8b4b4] px-2 py-0.5 rounded-full">
                          Never-Block Protected
                        </span>
                      )}
                    </div>

                    <p className="text-xs text-[#334d4a] font-medium m-0">
                      <span className="font-bold text-[#253835]">Reason: </span>
                      {rec.reason}
                    </p>

                    {/* Blast-Radius Digital Twin Pill */}
                    {(() => {
                      const br = rec.blast_radius;
                      const risk = br?.collateral_risk || 'LOW';
                      const flows = br?.active_legitimate_flows ?? 0;
                      const peers = br?.unique_peer_hosts ?? 0;
                      const pillClass =
                        risk === 'HIGH'
                          ? 'bg-[#fde8e8] text-[#a61b1b] border-[#f8b4b4]'
                          : risk === 'MEDIUM'
                          ? 'bg-[#fdf3e1] text-[#8a5d0a] border-[#f6d79b]'
                          : 'bg-[#e8f5e9] text-[#1b5e20] border-[#a5d6a7]';
                      return (
                        <div className="space-y-1.5 pt-0.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={`text-[10px] font-extrabold px-2.5 py-0.5 rounded-full border ${pillClass}`}
                            >
                              Collateral Risk (Simulated Heuristic): {risk} ({flows} active flows · {peers} peers)
                            </span>
                            {br?.safer_alternative && (
                              <span className="text-[10px] font-semibold text-[#6c8582]">
                                Tip: {br.safer_alternative}
                              </span>
                            )}
                          </div>
                          {risk === 'HIGH' && (
                            <label className="flex items-center gap-1.5 text-[11px] font-bold text-[#a61b1b] cursor-pointer">
                              <input
                                type="checkbox"
                                checked={Boolean(highRiskConfirmedIds[rec.id])}
                                onChange={(e) =>
                                  setHighRiskConfirmedIds((prev) => ({
                                    ...prev,
                                    [rec.id]: e.target.checked,
                                  }))
                                }
                              />
                              <span>
                                Confirm High Collateral Risk override before executing containment
                              </span>
                            </label>
                          )}
                        </div>
                      );
                    })()}

                    <div className="text-[10px] text-[#6c8582] flex items-center gap-3">
                      <span className="flex items-center gap-1">
                        <Clock className="w-3 h-3" />
                        Requested: {new Date(rec.timestamp).toLocaleTimeString()}
                      </span>
                      <span>•</span>
                      <span>
                        Status: <b className="text-[#b8821a] uppercase">PENDING APPROVAL</b>
                      </span>
                    </div>
                  </div>

                  {/* Approve / Reject / Dry-Run & TTL Controls */}
                  <div className="flex flex-wrap items-center gap-2">
                    {rec.action.toUpperCase() === 'BLOCK_IP' && (
                      <select
                        value={ttlByAction[rec.id] ?? 60}
                        onChange={(e) =>
                          setTtlByAction((prev) => ({ ...prev, [rec.id]: Number(e.target.value) }))
                        }
                        className="bg-white border border-[#d4deda] text-[#253835] text-[11px] font-bold px-2.5 py-2 rounded-full outline-none cursor-pointer"
                      >
                        <option value={15}>TTL: 15m</option>
                        <option value={60}>TTL: 60m</option>
                        <option value={1440}>TTL: 24h</option>
                      </select>
                    )}
                    <button
                      disabled={!permissions.canApproveResponseActions || busyActionId === rec.id}
                      onClick={() => handleDecide(rec.id, 'APPROVED', true)}
                      className="bg-white hover:bg-[#f0f5f3] text-[#334d4a] border border-[#d4deda] px-3.5 py-2 rounded-full font-bold text-xs cursor-pointer disabled:opacity-50"
                    >
                      Dry-Run
                    </button>
                    <button
                      disabled={
                        !permissions.canApproveResponseActions ||
                        busyActionId === rec.id ||
                        (rec.blast_radius?.collateral_risk === 'HIGH' &&
                          !highRiskConfirmedIds[rec.id])
                      }
                      onClick={() => handleDecide(rec.id, 'APPROVED', false)}
                      className="bg-[#2d9d78] hover:bg-[#238062] text-white px-5 py-2.5 rounded-full font-extrabold text-xs border-none cursor-pointer flex items-center gap-1.5 shadow-xs hover:shadow transition-all disabled:opacity-50"
                    >
                      <CheckCircle className="w-4 h-4" />
                      <span>{busyActionId === rec.id ? 'Saving...' : 'Approve'}</span>
                    </button>
                    <button
                      disabled={!permissions.canApproveResponseActions || busyActionId === rec.id}
                      onClick={() => handleDecide(rec.id, 'REJECTED')}
                      className="bg-[#f0f5f3] hover:bg-[#e3eae7] text-[#d94b4b] border border-[#d4deda] hover:border-[#f8b4b4] px-4 py-2.5 rounded-full font-bold text-xs cursor-pointer flex items-center gap-1.5 transition-all disabled:opacity-50"
                    >
                      <XCircle className="w-4 h-4 text-[#d94b4b]" />
                      <span>Reject</span>
                    </button>
                  </div>
                </div>
              );
            })}
            {dryRunPreview && (
              <div className="bg-[#253835] text-[#86efac] p-3 rounded-xl font-mono-code text-xs">
                {dryRunPreview}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Decision Audit Log Table */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm">
        <h3 className="font-display text-base font-extrabold text-[#253835] m-0 mb-4 flex items-center justify-between gap-2">
          <span className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-[#334d4a]" />
            <span>Response Decisions Audit Log ({historyActions.length})</span>
          </span>
          {permissions.canApproveResponseActions && (
            <button
              type="button"
              onClick={async () => {
                try {
                  const res = await authorizedFetch('/api/response-actions/sweep-expired', {
                    method: 'POST',
                  });
                  const data = await res.json().catch(() => ({}));
                  if (res.ok) {
                    onTriggerToast(
                      `TTL Sweep complete: ${data.rolled_back_count ?? 0} expired IP block(s) rolled back`
                    );
                    await fetchActions();
                  }
                } catch {
                  // Non-fatal
                }
              }}
              className="px-3 py-1 rounded-full bg-[#f0f5f3] hover:bg-[#dce3e0] text-[#334d4a] text-[11px] font-bold border border-[#d4deda] cursor-pointer"
            >
              Sweep Expired TTLs
            </button>
          )}
        </h3>

        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#d4deda]">
                <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">ACTION &amp; TARGET</th>
                <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">REASON / COMMAND</th>
                <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">APPROVED BY</th>
                <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">TIMESTAMP</th>
                <th className="text-right py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">STATUS</th>
              </tr>
            </thead>
            <tbody>
              {historyActions.map((rec) => {
                const badge = getActionBadge(rec.action);
                return (
                  <tr key={rec.id} className="border-b border-[#edf2f0] hover:bg-[#f0f5f3]">
                    <td className="py-3 px-3">
                      <div className="flex items-center gap-2">
                        <span className={`text-[10px] font-extrabold px-2 py-0.5 rounded-full border uppercase ${badge.color}`}>
                          {badge.label}
                        </span>
                        <span className="font-mono-code font-bold text-[#253835]">{rec.target}</span>
                      </div>
                    </td>
                    <td className="py-3 px-3 text-[#334d4a]">
                      <div className="font-medium">{rec.reason}</div>
                      {rec.expires_at && (
                        <div className="text-[10px] font-mono-code text-[#b8821a] mt-0.5">
                          TTL {rec.ttl_minutes ?? 60}m · Expires: {new Date(rec.expires_at).toLocaleString()}
                        </div>
                      )}
                      {rec.command_executed && (
                        <code className="text-[10px] text-[#6c8582] block mt-0.5">{rec.command_executed}</code>
                      )}
                    </td>
                    <td className="py-3 px-3 font-semibold text-[#253835]">{rec.approved_by}</td>
                    <td className="py-3 px-3 font-mono-code text-[11px] text-[#6c8582]">
                      {new Date(rec.timestamp).toLocaleString()}
                    </td>
                    <td className="py-3 px-3 text-right">
                      <div className="flex items-center justify-end gap-1.5">
                        {rec.action.toUpperCase() === 'BLOCK_IP' &&
                          (rec.status === 'SIMULATED' || rec.status === 'EXECUTED') &&
                          permissions.canApproveResponseActions && (
                            <button
                              onClick={() => void handleRollbackIp(rec)}
                              disabled={busyActionId === rec.id}
                              className="px-2 py-0.5 rounded-full bg-white border border-[#d4deda] text-[10px] font-bold text-[#334d4a] cursor-pointer hover:bg-[#f0f5f3] disabled:opacity-40"
                            >
                              Rollback
                            </button>
                          )}
                        <span
                          className={`text-[10px] font-extrabold px-2.5 py-1 rounded-full uppercase inline-block border ${
                            rec.status === 'APPROVED' || rec.status === 'EXECUTED' || rec.status === 'SIMULATED'
                              ? 'bg-[#e8f5e9] text-[#2d9d78] border-[#a5d6a7]'
                              : rec.status === 'REJECTED'
                              ? 'bg-[#fde8e8] text-[#d94b4b] border-[#f8b4b4]'
                              : 'bg-[#fdf3e1] text-[#b8821a] border-[#f6d79b]'
                          }`}
                        >
                          {rec.status === 'SIMULATED' ? 'SIMULATED (NO LIVE BLOCK)' : rec.status}
                        </span>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
