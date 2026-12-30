import React, { useState } from 'react';
import { AlertStatusType, AnomalyEvent, SeverityLevel } from '../types';
import {
  ShieldCheck,
  AlertOctagon,
  AlertTriangle,
  Info,
  CheckCircle2,
  WifiOff,
} from 'lucide-react';
import { AlertDetailDrawer } from './AlertDetailDrawer';
import { AlertTransitionResult } from '../lib/alertWorkflow';
import { RealtimeConnectionState } from '../lib/realtimeStream';
import { getAccessibleSeverityMeta } from '../lib/socMetrics';

interface PriorityTriageStreamProps {
  anomalies: AnomalyEvent[];
  onReviewAnomaly: (id: string) => void;
  onAnalyzePayload: (anomaly: AnomalyEvent) => void;
  onTransitionStatus?: (
    alertId: string,
    nextStatus: AlertStatusType,
    reason?: string
  ) => Promise<AlertTransitionResult>;
  onReloadAlerts?: () => void;
  onTriggerToast?: (msg: string) => void;
  loading?: boolean;
  connectionState?: RealtimeConnectionState;
  error?: string | null;
  stale?: boolean;
  onInspectEntity?: (target: string) => void;
}

export const PriorityTriageStream: React.FC<PriorityTriageStreamProps> = ({
  anomalies,
  onReviewAnomaly,
  onTransitionStatus,
  onReloadAlerts,
  onTriggerToast,
  loading = false,
  connectionState = 'connected',
  error = null,
  stale = false,
  onInspectEntity,
}) => {
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const selectedAnomaly = selectedAlertId
    ? anomalies.find((a) => a.id === selectedAlertId) ?? null
    : null;

  const renderSeverityIcon = (severity: SeverityLevel) => {
    switch (severity) {
      case 'CRITICAL':
        return <AlertOctagon className="w-3 h-3 shrink-0" aria-hidden="true" />;
      case 'HIGH':
        return <AlertTriangle className="w-3 h-3 shrink-0" aria-hidden="true" />;
      case 'MEDIUM':
        return <Info className="w-3 h-3 shrink-0" aria-hidden="true" />;
      case 'LOW':
      default:
        return <CheckCircle2 className="w-3 h-3 shrink-0" aria-hidden="true" />;
    }
  };

  return (
    <div className="bg-white rounded-2xl p-6 border border-[#d4deda] shadow-xs">
      <div className="flex justify-between items-center mb-4 gap-2 flex-wrap">
        <div>
          <div className="font-display text-base font-extrabold text-[#253835]">
            Priority Triage Stream
          </div>
          <div className="text-xs text-[#6c8582] mt-0.5">
            Recent detected alerts from public.alerts
            {stale ? ' · Stale view' : ''}
          </div>
        </div>
        <span className="text-[11px] font-bold px-3 py-1 rounded-full bg-[#dce3e0] text-[#253835]">
          SHOWING ({anomalies.length})
        </span>
      </div>

      <div className="overflow-x-auto">
        {loading && anomalies.length === 0 ? (
          <div className="py-12 px-4 text-center text-xs font-semibold text-[#6c8582]">
            Loading alerts from Supabase...
          </div>
        ) : anomalies.length === 0 && (connectionState === 'offline' || connectionState === 'error') ? (
          <div className="py-10 px-4 text-center bg-[#fdf3e1]/50 rounded-xl border border-[#f0cf8e]">
            {connectionState === 'offline' ? (
              <WifiOff className="w-7 h-7 text-[#8a5d0b] mx-auto mb-2" aria-hidden="true" />
            ) : (
              <AlertTriangle className="w-7 h-7 text-[#a61b1b] mx-auto mb-2" aria-hidden="true" />
            )}
            <p className="text-xs font-bold text-[#253835] m-0">
              {connectionState === 'offline'
                ? 'Alerts Stream Offline'
                : 'Failed to Query Alerts'}
            </p>
            <p className="text-[11px] text-[#6c8582] mt-1 m-0">
              {error || 'Unable to query public.alerts from Supabase.'}
            </p>
          </div>
        ) : anomalies.length === 0 ? (
          <div className="py-10 px-4 text-center bg-[#f8faf9] rounded-xl border border-dashed border-[#c2d1cc]">
            <ShieldCheck className="w-7 h-7 text-[#2d9d78] mx-auto mb-2" aria-hidden="true" />
            <p className="text-xs font-bold text-[#334d4a] m-0">No Alerts Recorded</p>
            <p className="text-[11px] text-[#6c8582] mt-1 m-0">
              Connected to Supabase. Zero matching alerts in the triage queue.
            </p>
          </div>
        ) : (
          <table className="w-full border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#d4deda]">
                <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase tracking-wider">
                  SEVERITY
                </th>
                <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase tracking-wider">
                  EVENT
                </th>
                <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase tracking-wider">
                  SOURCE IP
                </th>
                <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase tracking-wider">
                  ASSET
                </th>
                <th className="text-right py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase tracking-wider">
                  ACTION
                </th>
              </tr>
            </thead>
            <tbody>
              {anomalies.map((item) => {
                const sevMeta = getAccessibleSeverityMeta(item.severity);
                return (
                  <tr
                    key={item.id}
                    className="border-b border-[#edf2f0] hover:bg-[#f0f5f3] transition-colors cursor-pointer"
                    onClick={() => setSelectedAlertId(item.id)}
                  >
                    <td className="py-3 px-3">
                      <span
                        aria-label={sevMeta.ariaLabel}
                        className={`text-[10px] font-extrabold px-2.5 py-1 rounded-full uppercase inline-flex items-center gap-1 ${sevMeta.badgeClass}`}
                      >
                        {renderSeverityIcon(item.severity)}
                        <span>{sevMeta.label}</span>
                      </span>
                    </td>
                    <td className="py-3 px-3 font-semibold text-[#253835]">
                      <div className="flex items-center gap-1.5">
                        <span>{item.event}</span>
                        {(item.source?.toLowerCase().includes('simulat') ||
                          Boolean((item.rawEvent as any)?.is_simulated)) && (
                          <span className="bg-[#fdf3e1] text-[#8a5d0a] border border-[#f6d79b] text-[9px] font-extrabold uppercase px-1.5 py-0.5 rounded-full">
                            SIMULATED
                          </span>
                        )}
                        {item.cveId && (
                          <span className="bg-[#334d4a]/10 text-[#334d4a] text-[9px] font-mono-code px-1.5 py-0.5 rounded">
                            {item.cveId}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-3 px-3 font-mono-code text-xs text-[#334d4a] font-semibold">
                      {onInspectEntity ? (
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            onInspectEntity(item.ip);
                          }}
                          className="font-mono-code text-xs text-[#334d4a] font-semibold hover:underline bg-transparent border-none p-0 cursor-pointer"
                        >
                          {item.ip}
                        </button>
                      ) : (
                        item.ip
                      )}
                    </td>
                    <td className="py-3 px-3 text-[#6c8582] font-mono-code text-xs">
                      {item.asset}
                    </td>
                    <td className="py-3 px-3 text-right" onClick={(e) => e.stopPropagation()}>
                      <button
                        onClick={() => onReviewAnomaly(item.id)}
                        className={`review-btn text-xs font-bold py-1.5 px-4 rounded-full border-none cursor-pointer transition-colors ${
                          item.status === 'CONFIRMED' || item.status === 'MITIGATED'
                            ? 'bg-[#2d9d78] text-white'
                            : 'bg-[#d49b28] hover:bg-[#b8821a] text-white'
                        }`}
                      >
                        {item.status === 'CONFIRMED' || item.status === 'MITIGATED'
                          ? 'Confirmed'
                          : 'Review'}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {/* Alert Detail Drawer */}
      <AlertDetailDrawer
        alert={selectedAnomaly}
        onClose={() => setSelectedAlertId(null)}
        onTransitionStatus={
          onTransitionStatus
            ? (alertItem, nextStatus, reason) =>
                onTransitionStatus(alertItem.id, nextStatus, reason)
            : async (alertItem) => {
                onReviewAnomaly(alertItem.id);
                return { ok: true };
              }
        }
        onReloadAlerts={onReloadAlerts}
        onTriggerToast={onTriggerToast ?? (() => {})}
        onInspectEntity={onInspectEntity}
      />
    </div>
  );
};
