import React, { useMemo, useRef, useState } from 'react';
import { Activity, ShieldCheck, ChevronLeft, ChevronRight, X, Upload, Pause, Play } from 'lucide-react';
import { useRealtimeNetworkEvents } from '../hooks/useRealtimeNetworkEvents';
import { RealtimeStatusBadge, RealtimeStatusBanner } from '../components/RealtimeStatusBanner';
import { NetworkEvent } from '../types/network';
import { authorizedFetch } from '../lib/apiClient';
import { useAuth } from '../context/AuthContext';

interface LiveTrafficViewProps {
  onInspectEntity?: (target: string) => void;
}

export const LiveTrafficView: React.FC<LiveTrafficViewProps> = ({ onInspectEntity }) => {
  const { permissions } = useAuth();
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [page, setPage] = useState(1);
  const [protocolFilter, setProtocolFilter] = useState('ALL');
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedEvent, setSelectedEvent] = useState<NetworkEvent | null>(null);
  const [pcapBusy, setPcapBusy] = useState(false);
  const [pcapStatus, setPcapStatus] = useState<string | null>(null);
  const [isPaused, setIsPaused] = useState(false);
  const [frozenEvents, setFrozenEvents] = useState<NetworkEvent[] | null>(null);
  const pageSize = 50;

  const handlePcapUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setPcapBusy(true);
    setPcapStatus(null);
    try {
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      let binary = '';
      for (let i = 0; i < bytes.length; i += 0x8000) {
        binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
      }
      const contentBase64 = btoa(binary);
      const res = await authorizedFetch('/api/ingest/pcap', {
        method: 'POST',
        body: JSON.stringify({ filename: file.name, contentBase64 }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status} analyzing PCAP`);
      setPcapStatus(
        `Analyzed ${file.name}: ${data.events_ingested} flows ingested, ${data.alerts_generated} alerts generated, ${data.incidents_correlated} incidents correlated.`
      );
      reload();
    } catch (err: any) {
      setPcapStatus(err?.message || 'PCAP analysis failed.');
    } finally {
      setPcapBusy(false);
    }
  };

  const {
    networkEvents,
    eventsTotalCount,
    loading,
    connectionState,
    error,
    stale,
    lastSyncedAt,
    pendingNewEventsCount,
    eventsHasMore,
    reload,
  } = useRealtimeNetworkEvents({
    includeEvents: true,
    includeMetrics: false,
    eventsPage: page,
    eventsPageSize: pageSize,
    filters: {
      protocol: protocolFilter,
      search: searchTerm,
    },
  });

  const displayedEvents = useMemo(
    () => (isPaused && frozenEvents ? frozenEvents : networkEvents),
    [isPaused, frozenEvents, networkEvents]
  );

  const bufferedWhilePaused = useMemo(() => {
    if (!isPaused || !frozenEvents) return 0;
    const frozenIds = new Set(frozenEvents.map((e) => e.id));
    return networkEvents.filter((e) => !frozenIds.has(e.id)).length;
  }, [isPaused, frozenEvents, networkEvents]);

  const togglePause = () => {
    if (isPaused) {
      setIsPaused(false);
      setFrozenEvents(null);
    } else {
      setFrozenEvents(networkEvents);
      setIsPaused(true);
    }
  };

  return (
    <div className="flex flex-col gap-5">
      {/* Top Banner Control */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm flex flex-wrap justify-between items-center gap-4">
        <div>
          <h2 className="font-display text-lg font-extrabold text-[#253835] flex items-center gap-2 m-0">
            <Activity className="w-5 h-5 text-[#d49b28]" />
            <span>Deep Packet Stream Inspector</span>
          </h2>
          <p className="text-xs text-[#6c8582] mt-1 m-0">
            Monitoring active network sockets and TCP/UDP buffer states from database network_events.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => {
              setSearchTerm(e.target.value);
              setPage(1);
            }}
            placeholder="Filter IP or app..."
            className="bg-[#f0f5f3] border border-[#d4deda] rounded-full px-3.5 py-1.5 text-xs text-[#253835] outline-none"
          />

          <select
            value={protocolFilter}
            onChange={(e) => {
              setProtocolFilter(e.target.value);
              setPage(1);
            }}
            className="bg-[#f0f5f3] border border-[#d4deda] rounded-full px-3 py-1.5 text-xs font-bold text-[#253835] outline-none cursor-pointer"
          >
            <option value="ALL">ALL PROTOCOLS</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="ICMP">ICMP</option>
          </select>

          <RealtimeStatusBadge connectionState={connectionState} stale={stale} />

          <button
            type="button"
            onClick={togglePause}
            aria-pressed={isPaused}
            className={`px-4 py-2 rounded-full text-xs font-bold border cursor-pointer flex items-center gap-1.5 transition-colors ${
              isPaused
                ? 'bg-[#fdf3e1] border-[#d49b28] text-[#9a6b0d]'
                : 'bg-[#f0f5f3] border-[#d4deda] text-[#253835] hover:bg-[#e3ebe8]'
            }`}
          >
            {isPaused ? (
              <>
                <Play className="w-3.5 h-3.5" />
                <span>
                  Resume Live{bufferedWhilePaused > 0 ? ` (${bufferedWhilePaused} new)` : ''}
                </span>
              </>
            ) : (
              <>
                <Pause className="w-3.5 h-3.5" />
                <span>Pause Feed</span>
              </>
            )}
          </button>

          {permissions.canTriageAlerts && (
            <>
              <input
                ref={fileInputRef}
                type="file"
                accept=".pcap,.cap"
                onChange={handlePcapUpload}
                className="hidden"
              />
              <button
                onClick={() => fileInputRef.current?.click()}
                disabled={pcapBusy}
                className="bg-[#d49b28] hover:bg-[#b8821a] text-white px-4 py-2 rounded-full text-xs font-bold border-none cursor-pointer flex items-center gap-1.5 transition-colors disabled:opacity-50"
              >
                <Upload className="w-3.5 h-3.5" />
                <span>{pcapBusy ? 'Analyzing PCAP...' : 'Upload PCAP'}</span>
              </button>
            </>
          )}

          <button
            onClick={reload}
            className="bg-[#334d4a] hover:bg-[#253835] text-white px-5 py-2 rounded-full text-xs font-bold border-none cursor-pointer transition-all"
          >
            Refresh Telemetry
          </button>
        </div>
      </div>

      {pcapStatus && (
        <div className="bg-[#f0f5f3] border border-[#d4deda] text-[#253835] px-4 py-3 rounded-2xl text-xs font-semibold">
          {pcapStatus}
        </div>
      )}

      <RealtimeStatusBanner
        connectionState={connectionState}
        error={error}
        stale={stale}
        lastSyncedAt={lastSyncedAt}
        pendingNewCount={pendingNewEventsCount}
        onRetry={reload}
        onJumpToLatest={() => setPage(1)}
        sourceName="Network Events Stream"
      />

      {/* Live Flow Stream Table */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm">
        <div className="flex justify-between items-center mb-4">
          <div className="font-display text-base font-extrabold text-[#253835]">
            Persisted Network Events ({networkEvents.length}
            {eventsTotalCount !== null ? ` of ${eventsTotalCount}` : ''}) · Page {page}
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              disabled={page <= 1}
              className="px-3 py-1 rounded-full border border-[#d4deda] bg-white text-xs font-bold text-[#334d4a] disabled:opacity-40 cursor-pointer flex items-center gap-1"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
              <span>Prev</span>
            </button>
            <button
              onClick={() => setPage((p) => p + 1)}
              disabled={!eventsHasMore}
              className="px-3 py-1 rounded-full border border-[#d4deda] bg-white text-xs font-bold text-[#334d4a] disabled:opacity-40 cursor-pointer flex items-center gap-1"
            >
              <span>Next</span>
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          {loading && networkEvents.length === 0 ? (
            <div className="py-12 text-center text-xs font-bold text-[#6c8582]">
              Loading network events from database...
            </div>
          ) : networkEvents.length === 0 ? (
            <div className="py-12 px-4 text-center bg-[#f8faf9] rounded-2xl border border-dashed border-[#c2d1cc]">
              <ShieldCheck className="w-8 h-8 text-[#2d9d78] mx-auto mb-2 opacity-70" />
              <p className="text-xs font-bold text-[#334d4a] m-0">
                {connectionState === 'offline' || connectionState === 'error'
                  ? 'Network Telemetry Unavailable'
                  : 'No Network Events Recorded'}
              </p>
              <p className="text-[11px] text-[#6c8582] mt-1 m-0">
                {connectionState === 'offline' || connectionState === 'error'
                  ? error || 'Unable to reach public.network_events in Supabase.'
                  : 'Connected to Supabase. No matching rows in public.network_events for this page/filter.'}
              </p>
            </div>
          ) : (
            <table className="w-full border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#d4deda]">
                  <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                    TIMESTAMP
                  </th>
                  <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                    SOURCE IP
                  </th>
                  <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                    DESTINATION IP / PORT
                  </th>
                  <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                    PROTOCOL
                  </th>
                  <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                    EVENT TYPE / APPLICATION
                  </th>
                  <th className="text-right py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                    TRAFFIC VOLUME
                  </th>
                </tr>
              </thead>
              <tbody>
                {displayedEvents.map((ev) => (
                  <tr
                    key={ev.id}
                    onClick={() => setSelectedEvent(ev)}
                    className="border-b border-[#edf2f0] hover:bg-[#f0f5f3] cursor-pointer"
                  >
                    <td className="py-3 px-3 font-mono-code text-[11px] text-[#6c8582]">
                      {new Date(ev.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                    </td>
                    <td className="py-3 px-3 font-mono-code font-bold text-[#334d4a]">
                      {ev.source_ip && onInspectEntity ? (
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            onInspectEntity(ev.source_ip!);
                          }}
                          className="font-mono-code font-bold text-[#334d4a] hover:underline bg-transparent border-none p-0 cursor-pointer"
                        >
                          {ev.source_ip}
                        </button>
                      ) : (
                        ev.source_ip || 'N/A'
                      )}
                    </td>
                    <td className="py-3 px-3 font-mono-code text-[#253835]">
                      {ev.destination_ip || 'N/A'} {ev.destination_port ? `:${ev.destination_port}` : ''}
                    </td>
                    <td className="py-3 px-3 font-bold text-[#253835]">
                      <span className="bg-[#dce3e0] px-2 py-0.5 rounded text-[10px]">
                        {ev.protocol || 'TCP'}
                      </span>
                    </td>
                    <td className="py-3 px-3 font-semibold text-[#253835]">
                      {ev.event_type || ev.application || 'connection'}
                    </td>
                    <td className="py-3 px-3 text-right font-mono-code text-[#253835]">
                      {((ev.bytes_in + ev.bytes_out) / 1024).toFixed(1)} KB ({(ev.packets_in + ev.packets_out)} pkts)
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Packet / Flow Detail Drawer */}
      {selectedEvent && (
        <div className="fixed inset-0 z-50 bg-black/50 backdrop-blur-xs flex justify-end">
          <div className="bg-white w-full max-w-xl h-full flex flex-col shadow-2xl border-l border-[#d4deda]">
            <div className="p-5 bg-[#334d4a] text-white flex justify-between items-center">
              <div>
                <div className="text-[10px] font-bold text-[#d49b28] uppercase">
                  Network Event Detail · {selectedEvent.source || 'suricata'}
                </div>
                <div className="font-mono-code text-sm font-bold">
                  {selectedEvent.source_ip || 'N/A'}:{selectedEvent.source_port ?? '*'} →{' '}
                  {selectedEvent.destination_ip || 'N/A'}:{selectedEvent.destination_port ?? '*'}
                </div>
              </div>
              <button
                onClick={() => setSelectedEvent(null)}
                className="p-1.5 rounded-full bg-white/10 text-white border-none cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-5 overflow-y-auto space-y-4 text-xs">
              <div className="grid grid-cols-2 gap-3 bg-[#f8faf9] p-3.5 rounded-xl border border-[#d4deda]">
                <div><span className="text-[#6c8582] block">Protocol / Type</span><b>{selectedEvent.protocol || 'N/A'} · {selectedEvent.event_type || 'flow'}</b></div>
                <div><span className="text-[#6c8582] block">Application</span><b>{selectedEvent.application || 'Unclassified'}</b></div>
                <div><span className="text-[#6c8582] block">Bytes (In / Out)</span><b>{selectedEvent.bytes_in} / {selectedEvent.bytes_out}</b></div>
                <div><span className="text-[#6c8582] block">Packets (In / Out)</span><b>{selectedEvent.packets_in} / {selectedEvent.packets_out}</b></div>
              </div>
              <pre className="bg-[#253835] text-[#86efac] p-3.5 rounded-xl font-mono-code text-[11px] overflow-x-auto m-0">
                {JSON.stringify(selectedEvent.raw_event || selectedEvent, null, 2)}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
