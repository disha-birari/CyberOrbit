import React from 'react';
import { Activity, ArrowRight, AlertTriangle, WifiOff, ShieldCheck } from 'lucide-react';
import { NetworkEvent } from '../types/network';
import { RealtimeConnectionState } from '../lib/realtimeStream';

interface LiveEventPreviewCardProps {
  events: NetworkEvent[];
  loading: boolean;
  connectionState: RealtimeConnectionState;
  error: string | null;
  stale: boolean;
  onViewAll: () => void;
  onInspectEntity?: (target: string) => void;
}

export const LiveEventPreviewCard: React.FC<LiveEventPreviewCardProps> = ({
  events,
  loading,
  connectionState,
  error,
  stale,
  onViewAll,
  onInspectEntity,
}) => {
  const previewRows = events.slice(0, 6);

  return (
    <div className="bg-white rounded-2xl p-5 border border-[#d4deda] shadow-xs">
      <div className="flex flex-wrap justify-between items-center gap-3 mb-4">
        <div>
          <h2 className="font-display text-base font-extrabold text-[#253835] flex items-center gap-2 m-0">
            <Activity className="w-4 h-4 text-[#d49b28]" aria-hidden="true" />
            <span>Live Network Event Preview</span>
          </h2>
          <p className="text-xs text-[#6c8582] mt-0.5 m-0">
            Newest persisted records from public.network_events (bounded preview)
          </p>
        </div>

        <div className="flex items-center gap-2">
          {stale && (
            <span className="text-[11px] font-bold px-2.5 py-1 rounded-full bg-[#fdf3e1] text-[#8a5d0b] border border-[#f0cf8e]">
              STALE
            </span>
          )}
          <button
            onClick={onViewAll}
            className="text-xs font-bold px-3.5 py-1.5 rounded-full bg-[#f0f5f3] hover:bg-[#dce3e0] text-[#334d4a] border border-[#d4deda] cursor-pointer flex items-center gap-1.5 transition-colors"
          >
            <span>Inspect Full Stream</span>
            <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>

      {loading && previewRows.length === 0 ? (
        <div className="py-8 text-center text-xs font-semibold text-[#6c8582]">
          Loading persisted network events...
        </div>
      ) : previewRows.length === 0 && (connectionState === 'offline' || connectionState === 'error') ? (
        <div className="py-8 px-4 text-center bg-[#fdf3e1]/50 rounded-xl border border-[#f0cf8e]">
          {connectionState === 'offline' ? (
            <WifiOff className="w-6 h-6 text-[#8a5d0b] mx-auto mb-1.5" aria-hidden="true" />
          ) : (
            <AlertTriangle className="w-6 h-6 text-[#a61b1b] mx-auto mb-1.5" aria-hidden="true" />
          )}
          <p className="text-xs font-bold text-[#253835] m-0">
            {connectionState === 'offline'
              ? 'Network Events Offline'
              : 'Failed to Query Network Events'}
          </p>
          <p className="text-[11px] text-[#6c8582] mt-1 m-0">
            {error || 'Unable to connect to public.network_events.'}
          </p>
        </div>
      ) : previewRows.length === 0 ? (
        <div className="py-8 px-4 text-center bg-[#f8faf9] rounded-xl border border-dashed border-[#c2d1cc]">
          <ShieldCheck className="w-6 h-6 text-[#2d9d78] mx-auto mb-1.5" aria-hidden="true" />
          <p className="text-xs font-bold text-[#334d4a] m-0">No Network Events Ingested</p>
          <p className="text-[11px] text-[#6c8582] mt-1 m-0">
            Connected to Supabase. Run the collector on Suricata EVE logs or test traffic to stream rows here.
          </p>
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-xs">
            <thead>
              <tr className="border-b border-[#d4deda]">
                <th className="text-left py-2.5 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                  TIME
                </th>
                <th className="text-left py-2.5 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                  SOURCE → DESTINATION
                </th>
                <th className="text-left py-2.5 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                  PROTO
                </th>
                <th className="text-left py-2.5 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                  EVENT / APPLICATION
                </th>
                <th className="text-right py-2.5 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                  VOLUME
                </th>
              </tr>
            </thead>
            <tbody>
              {previewRows.map((ev) => (
                <tr key={ev.id} className="border-b border-[#edf2f0] hover:bg-[#f8faf9]">
                  <td className="py-2.5 px-3 font-mono-code text-[11px] text-[#6c8582] whitespace-nowrap">
                    {new Date(ev.timestamp).toLocaleTimeString([], {
                      hour: '2-digit',
                      minute: '2-digit',
                      second: '2-digit',
                    })}
                  </td>
                  <td className="py-2.5 px-3 font-mono-code text-[#253835] whitespace-nowrap">
                    {ev.source_ip && onInspectEntity ? (
                      <button
                        onClick={() => onInspectEntity(ev.source_ip!)}
                        className="font-bold text-[#334d4a] hover:underline bg-transparent border-none p-0 cursor-pointer font-mono-code"
                      >
                        {ev.source_ip}
                      </button>
                    ) : (
                      <span className="font-bold text-[#334d4a]">{ev.source_ip || 'N/A'}</span>
                    )}
                    <span className="text-[#6c8582] mx-1.5">→</span>
                    <span>
                      {ev.destination_ip || 'N/A'}
                      {ev.destination_port ? `:${ev.destination_port}` : ''}
                    </span>
                  </td>
                  <td className="py-2.5 px-3">
                    <span className="bg-[#dce3e0] text-[#253835] px-2 py-0.5 rounded text-[10px] font-bold">
                      {ev.protocol || 'N/A'}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 font-medium text-[#253835]">
                    {ev.application || ev.event_type || 'flow'}
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono-code text-[#334d4a] whitespace-nowrap">
                    {((ev.bytes_in + ev.bytes_out) / 1024).toFixed(1)} KB
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
