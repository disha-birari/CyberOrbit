import React, { useEffect, useState } from 'react';
import {
  X,
  Globe,
  Activity,
  ShieldAlert,
  Shield,
  Lock,
  Loader2,
  CheckCircle2,
  Ban,
} from 'lucide-react';
import { supabase } from '../lib/supabase';
import { authorizedFetch } from '../lib/apiClient';
import { SupabaseClientLike } from '../lib/realtimeStream';
import { useAuth } from '../context/AuthContext';
import {
  EntityDossierData,
  fetchEntityDossier,
  recommendBlockIp,
} from '../lib/entityDossier';
import { getAccessibleSeverityMeta } from '../lib/socMetrics';

interface EntityDossierDrawerProps {
  target: string | null;
  onClose: () => void;
  onTriggerToast: (msg: string) => void;
  client?: SupabaseClientLike | null;
}

export const EntityDossierDrawer: React.FC<EntityDossierDrawerProps> = ({
  target,
  onClose,
  onTriggerToast,
  client = supabase,
}) => {
  const { profile, permissions, role } = useAuth();
  const [dossier, setDossier] = useState<EntityDossierData | null>(null);
  const [loading, setLoading] = useState(false);
  const [isPinned, setIsPinned] = useState(false);

  useEffect(() => {
    if (!target) return;
    authorizedFetch('/api/investigations/pins')
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (Array.isArray(d?.pins)) {
          setIsPinned(d.pins.some((p: any) => String(p.entity).toLowerCase() === target.toLowerCase()));
        }
      })
      .catch(() => {});
  }, [target]);

  const handleTogglePin = async () => {
    if (!target) return;
    if (isPinned) {
      const res = await authorizedFetch(`/api/investigations/pins/${encodeURIComponent(target)}`, {
        method: 'DELETE',
      });
      if (res.ok) {
        setIsPinned(false);
        onTriggerToast(`Unpinned ${target} timeline`);
      }
    } else {
      const res = await authorizedFetch('/api/investigations/pins', {
        method: 'POST',
        body: JSON.stringify({ entity: target, label: target }),
      });
      if (res.ok) {
        setIsPinned(true);
        onTriggerToast(`Pinned ${target} timeline`);
      }
    }
  };

  const [blockReason, setBlockReason] = useState('');
  const [blocking, setBlocking] = useState(false);
  const [blockError, setBlockError] = useState<string | null>(null);
  const [blockSuccess, setBlockSuccess] = useState<string | null>(null);

  useEffect(() => {
    if (!target) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [target, onClose]);

  useEffect(() => {
    if (!target) {
      setDossier(null);
      setBlockError(null);
      setBlockSuccess(null);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setBlockError(null);
    setBlockSuccess(null);
    setBlockReason('');

    fetchEntityDossier({ client, target })
      .then((res) => {
        if (!cancelled) setDossier(res);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [target, client]);

  if (!target) return null;

  const handleRecommendBlock = async () => {
    if (!permissions.canTriageAlerts) {
      setBlockError(`Unauthorized: Role '${role}' cannot propose response actions.`);
      return;
    }

    setBlocking(true);
    setBlockError(null);
    setBlockSuccess(null);

    try {
      const res = await recommendBlockIp({
        target,
        reason: blockReason,
        requestedBy: profile?.email || role,
      });

      if (!res.ok || !res.record) {
        setBlockError(res.error || 'Failed to queue BLOCK_IP recommendation.');
        return;
      }

      setBlockSuccess(
        `Queued PENDING BLOCK_IP recommendation (${res.record.id}) for SOC Lead approval.`
      );
      setBlockReason('');
      onTriggerToast(`Recommended BLOCK_IP for ${target} (pending approval)`);

      setDossier((prev) =>
        prev
          ? { ...prev, responseActions: [res.record!, ...prev.responseActions] }
          : prev
      );
    } finally {
      setBlocking(false);
    }
  };

  const totalBytes = (dossier?.bytesIn ?? 0) + (dossier?.bytesOut ?? 0);

  return (
    <div className="fixed inset-0 z-50 bg-black/50 backdrop-blur-xs flex justify-end animate-in fade-in duration-200">
      <div
        role="dialog"
        aria-modal="true"
        aria-label={`Entity dossier for ${target}`}
        className="bg-white w-full max-w-2xl h-full flex flex-col shadow-2xl border-l border-[#d4deda] overflow-hidden"
      >
        {/* Header */}
        <div className="p-6 bg-[#334d4a] text-white flex justify-between items-start shrink-0">
          <div>
            <span className="text-[10px] font-bold text-[#d49b28] uppercase tracking-widest block mb-1">
              CROSS-ENTITY IP / HOST DOSSIER
            </span>
            <h2 className="font-mono-code text-xl font-extrabold text-white m-0 flex items-center gap-2">
              <Globe className="w-5 h-5 text-[#d49b28]" />
              <span>{target}</span>
            </h2>
            <p className="text-xs text-white/75 mt-1 m-0">
              Aggregated telemetry from <code>network_events</code>, <code>alerts</code>,{' '}
              <code>threat_indicators</code>, and <code>response_actions</code>.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void handleTogglePin()}
              className={`px-3 py-1.5 rounded-full text-[11px] font-bold border-none cursor-pointer ${
                isPinned ? 'bg-[#d49b28] text-white' : 'bg-white/15 text-white hover:bg-white/25'
              }`}
            >
              {isPinned ? 'Pinned' : 'Pin Timeline'}
            </button>
            <button
              onClick={onClose}
              aria-label="Close entity dossier"
              className="text-white/70 hover:text-white bg-white/10 hover:bg-white/20 p-2 rounded-full border-none cursor-pointer"
            >
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-5 bg-[#e8eceb]/40">
          {loading && !dossier ? (
            <div className="py-12 text-center text-xs text-[#6c8582] flex flex-col items-center gap-2">
              <Loader2 className="w-6 h-6 animate-spin text-[#334d4a]" />
              <span>Aggregating entity dossier for {target}...</span>
            </div>
          ) : (
            <>
              {dossier?.errors && dossier.errors.length > 0 && (
                <div className="bg-[#fde8e8] border border-[#f8b4b4] text-[#a61b1b] px-4 py-2.5 rounded-xl text-xs font-semibold">
                  {dossier.errors.join(' | ')}
                </div>
              )}

              {/* Summary KPIs */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="bg-white p-3.5 rounded-2xl border border-[#d4deda]">
                  <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                    Flow Volume
                  </span>
                  <b className="font-mono-code text-base text-[#253835]">
                    {(totalBytes / 1024).toFixed(1)} KB
                  </b>
                  <span className="text-[10px] text-[#6c8582] block">
                    {dossier?.flowCount ?? 0} flows
                  </span>
                </div>
                <div className="bg-white p-3.5 rounded-2xl border border-[#d4deda]">
                  <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                    Packets (In/Out)
                  </span>
                  <b className="font-mono-code text-base text-[#253835]">
                    {dossier?.packetsIn ?? 0} / {dossier?.packetsOut ?? 0}
                  </b>
                  <span className="text-[10px] text-[#6c8582] block">
                    {dossier?.protocols.join(', ') || 'No proto'}
                  </span>
                </div>
                <div className="bg-white p-3.5 rounded-2xl border border-[#d4deda]">
                  <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                    Alerts Matched
                  </span>
                  <b className="font-mono-code text-base text-[#d49b28]">
                    {dossier?.alerts.length ?? 0}
                  </b>
                  <span className="text-[10px] text-[#6c8582] block">
                    {dossier?.triggeredRules.length ?? 0} distinct rules
                  </span>
                </div>
                <div className="bg-white p-3.5 rounded-2xl border border-[#d4deda]">
                  <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                    Threat Intel Score
                  </span>
                  <b
                    className={`font-mono-code text-base ${
                      (dossier?.highestThreatScore ?? 0) >= 75
                        ? 'text-[#d94b4b]'
                        : 'text-[#334d4a]'
                    }`}
                  >
                    {dossier?.highestThreatScore !== null &&
                    dossier?.highestThreatScore !== undefined
                      ? `${dossier.highestThreatScore}/100`
                      : 'Unlisted'}
                  </b>
                  <span className="text-[10px] text-[#6c8582] block">
                    {dossier?.threatIndicators[0]?.risk_label || 'No IOC record'}
                  </span>
                </div>
              </div>

              {/* 1-Click Recommend Block IP */}
              <div className="bg-white p-5 rounded-2xl border border-[#d4deda] shadow-xs">
                <h3 className="text-xs font-extrabold text-[#334d4a] uppercase tracking-wider mb-3 flex items-center gap-1.5 m-0">
                  <Ban className="w-4 h-4 text-[#d94b4b]" />
                  <span>Human-in-the-Loop Containment Recommendation</span>
                </h3>

                {!permissions.canTriageAlerts ? (
                  <div className="flex items-center gap-2 text-xs text-[#6c8582] bg-[#f8faf9] p-3 rounded-xl border border-[#d4deda]">
                    <Lock className="w-4 h-4 shrink-0" />
                    <span>Read-only role ({role}) cannot recommend containment actions.</span>
                  </div>
                ) : (
                  <div className="flex flex-col sm:flex-row gap-2">
                    <input
                      type="text"
                      value={blockReason}
                      onChange={(e) => setBlockReason(e.target.value)}
                      placeholder={`Justification for blocking ${target}...`}
                      className="flex-1 px-3.5 py-2 rounded-xl border border-[#d4deda] text-xs bg-[#f8faf9]"
                    />
                    <button
                      onClick={() => void handleRecommendBlock()}
                      disabled={blocking}
                      className="px-4 py-2 rounded-full bg-[#d94b4b] hover:bg-[#b83737] text-white text-xs font-bold border-none cursor-pointer disabled:opacity-50 shrink-0"
                    >
                      {blocking ? 'Queuing...' : 'Recommend Block IP'}
                    </button>
                  </div>
                )}

                {blockError && (
                  <p className="text-xs text-[#a61b1b] font-semibold mt-2 mb-0">{blockError}</p>
                )}
                {blockSuccess && (
                  <p className="text-xs text-[#2d9d78] font-semibold mt-2 mb-0 flex items-center gap-1">
                    <CheckCircle2 className="w-3.5 h-3.5" /> {blockSuccess}
                  </p>
                )}
              </div>

              {/* Triggered Rules */}
              <div className="bg-white p-5 rounded-2xl border border-[#d4deda] shadow-xs">
                <h3 className="text-xs font-extrabold text-[#334d4a] uppercase tracking-wider mb-3 flex items-center gap-1.5 m-0">
                  <Shield className="w-4 h-4 text-[#d49b28]" />
                  <span>Triggered Rules &amp; Signatures ({dossier?.triggeredRules.length ?? 0})</span>
                </h3>
                {!dossier || dossier.triggeredRules.length === 0 ? (
                  <p className="text-xs text-[#6c8582] m-0">No alerts triggered for {target}.</p>
                ) : (
                  <div className="space-y-2">
                    {dossier.triggeredRules.map((r) => {
                      const sevMeta = getAccessibleSeverityMeta(r.maxSeverity);
                      return (
                        <div
                          key={r.ruleKey}
                          className="flex justify-between items-center p-2.5 rounded-xl bg-[#f8faf9] border border-[#edf2f0] text-xs"
                        >
                          <span className="font-semibold text-[#253835]">{r.ruleKey}</span>
                          <div className="flex items-center gap-2">
                            <span
                              className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${sevMeta.badgeClass}`}
                            >
                              {sevMeta.label}
                            </span>
                            <span className="font-mono-code font-bold text-[#334d4a]">
                              {r.count}x
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Unified Chronological Entity Timeline */}
              <div
                data-testid="entity-timeline"
                className="bg-white p-5 rounded-2xl border border-[#d4deda] shadow-xs"
              >
                <h3 className="text-xs font-extrabold text-[#334d4a] uppercase tracking-wider mb-3 flex items-center gap-1.5 m-0">
                  <Activity className="w-4 h-4 text-[#d49b28]" />
                  <span>Unified Entity Timeline ({dossier?.timeline.length ?? 0})</span>
                </h3>
                {!dossier || dossier.timeline.length === 0 ? (
                  <p className="text-xs text-[#6c8582] m-0">
                    No chronological events recorded for {target}.
                  </p>
                ) : (
                  <div className="space-y-2 max-h-60 overflow-y-auto pr-1">
                    {dossier.timeline.slice(0, 25).map((item) => (
                      <div
                        key={item.id}
                        className="flex items-start justify-between gap-3 p-2.5 rounded-xl bg-[#f8faf9] border border-[#edf2f0] text-xs"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="text-[9px] font-extrabold uppercase px-1.5 py-0.5 rounded bg-[#334d4a] text-white">
                              {item.kind}
                            </span>
                            <span className="font-bold text-[#253835] truncate">
                              {item.title}
                            </span>
                          </div>
                          <p className="text-[11px] font-mono-code text-[#6c8582] mt-0.5 mb-0 truncate">
                            {item.detail}
                          </p>
                        </div>
                        <span className="text-[10px] font-mono-code text-[#6c8582] shrink-0">
                          {item.timestamp}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Threat Intel & Response History */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="bg-white p-4 rounded-2xl border border-[#d4deda]">
                  <h3 className="text-xs font-extrabold text-[#334d4a] uppercase mb-2 flex items-center gap-1.5 m-0">
                    <ShieldAlert className="w-4 h-4 text-[#d49b28]" />
                    <span>Threat Intel Records</span>
                  </h3>
                  {!dossier || dossier.threatIndicators.length === 0 ? (
                    <p className="text-xs text-[#6c8582] m-0">No matching IOC records.</p>
                  ) : (
                    <div className="space-y-1.5 text-xs">
                      {dossier.threatIndicators.map((t) => (
                        <div key={t.id} className="p-2 rounded-lg bg-[#f8faf9] border border-[#edf2f0]">
                          <div className="font-bold text-[#253835]">
                            {t.attack_type} ({t.risk_score}/100)
                          </div>
                          <div className="font-mono-code text-[10px] text-[#6c8582]">
                            {t.origin} → {t.target}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="bg-white p-4 rounded-2xl border border-[#d4deda]">
                  <h3 className="text-xs font-extrabold text-[#334d4a] uppercase mb-2 flex items-center gap-1.5 m-0">
                    <Activity className="w-4 h-4 text-[#2d9d78]" />
                    <span>Response Actions</span>
                  </h3>
                  {!dossier || dossier.responseActions.length === 0 ? (
                    <p className="text-xs text-[#6c8582] m-0">No queued or executed actions.</p>
                  ) : (
                    <div className="space-y-1.5 text-xs">
                      {dossier.responseActions.map((a) => (
                        <div key={a.id} className="p-2 rounded-lg bg-[#f8faf9] border border-[#edf2f0]">
                          <div className="font-bold text-[#253835]">
                            {a.action} · {a.status}
                          </div>
                          <div className="text-[10px] text-[#6c8582]">{a.reason}</div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </>
          )}
        </div>

        {/* Footer */}
        <div className="p-4 bg-white border-t border-[#d4deda] flex justify-between items-center shrink-0">
          <button
            onClick={onClose}
            className="px-5 py-2 rounded-full border border-[#d4deda] text-xs font-bold text-[#6c8582] hover:text-[#253835] bg-transparent cursor-pointer"
          >
            Close Dossier
          </button>
          <span className="text-[11px] font-mono-code text-[#6c8582]">
            Ports: {dossier?.destinationPorts.slice(0, 8).join(', ') || 'None'}
          </span>
        </div>
      </div>
    </div>
  );
};
