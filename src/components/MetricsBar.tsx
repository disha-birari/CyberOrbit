import React from 'react';
import { Zap, Radio, AlertTriangle, Clock, Layers, Timer, ShieldCheck } from 'lucide-react';
import {
  SocDashboardMetrics,
  SocServiceHealth,
  formatDurationSeconds,
  formatRelativeAge,
} from '../lib/socMetrics';
import { RealtimeConnectionState } from '../lib/realtimeStream';

interface MetricsBarProps {
  metrics: SocDashboardMetrics;
  serviceHealth: SocServiceHealth;
  connectionState: RealtimeConnectionState;
}

export const MetricsBar: React.FC<MetricsBarProps> = ({
  metrics,
  serviceHealth,
  connectionState,
}) => {
  const isUnavailable = connectionState === 'offline' || connectionState === 'error';
  const isLoading = connectionState === 'loading';

  const formatDelta = (delta: number | null) => {
    if (delta === null) return 'Single interval (baseline pending)';
    const sign = delta > 0 ? '+' : '';
    return `${sign}${delta}% vs prior interval`;
  };

  const latestTimeFormatted = metrics.latestEventTimestamp
    ? new Date(metrics.latestEventTimestamp).toLocaleTimeString([], {
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      })
    : '—';

  return (
    <section
      aria-label="Key SOC telemetry metrics"
      className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4"
    >
      {/* Card 1: Rolling Events/sec */}
      <div className="bg-white p-5 rounded-2xl border border-[#d4deda] shadow-xs">
        <div className="flex justify-between items-start mb-3">
          <div className="text-[11px] font-bold text-[#6c8582] uppercase tracking-wider">
            Events / Sec ({metrics.rollingWindowSeconds}s)
          </div>
          <Radio className="w-5 h-5 text-[#d49b28]" aria-hidden="true" />
        </div>
        <div className="text-2xl lg:text-3xl font-black text-[#253835] font-mono-code">
          {isLoading ? '...' : isUnavailable ? '—' : metrics.rollingEventsPerSecond.toFixed(2)}
          <span className="text-xs font-sans font-semibold text-[#6c8582] ml-1.5">eps</span>
        </div>
        <div className="text-[11px] text-[#6c8582] font-medium mt-2">
          {metrics.eventsInWindow} events in {metrics.eventWindowMinutes}m window
          {metrics.totalPersistedEvents !== null
            ? ` · ${metrics.totalPersistedEvents.toLocaleString()} persisted`
            : ''}
        </div>
      </div>

      {/* Card 2: Open Alerts */}
      <div className="bg-white p-5 rounded-2xl border border-[#d4deda] shadow-xs">
        <div className="flex justify-between items-start mb-3">
          <div className="text-[11px] font-bold text-[#6c8582] uppercase tracking-wider">
            Open Alerts ({metrics.alertWindowMinutes}m)
          </div>
          <AlertTriangle
            className={`w-5 h-5 ${
              metrics.criticalOpenAlerts > 0 ? 'text-[#d94b4b]' : 'text-[#d49b28]'
            }`}
            aria-hidden="true"
          />
        </div>
        <div className="text-2xl lg:text-3xl font-black text-[#253835] font-mono-code">
          {isLoading ? '...' : isUnavailable ? '—' : metrics.openAlertsCount}
        </div>
        <div className="text-[11px] text-[#6c8582] font-medium mt-2">
          {metrics.openAlertsInWindow} in last {metrics.alertWindowMinutes}m ·{' '}
          <span className="font-bold text-[#a61b1b]">{metrics.criticalOpenAlerts} CRIT</span> ·{' '}
          <span className="font-bold text-[#8a5d0b]">{metrics.highOpenAlerts} HIGH</span> ·{' '}
          {metrics.mitigatedAlertsCount} mitigated
        </div>
      </div>

      {/* Card 3: Throughput & Flows */}
      <div className="bg-white p-5 rounded-2xl border border-[#d4deda] shadow-xs">
        <div className="flex justify-between items-start mb-3">
          <div className="text-[11px] font-bold text-[#6c8582] uppercase tracking-wider">
            Throughput & Flows
          </div>
          <Zap className="w-5 h-5 text-[#d49b28]" aria-hidden="true" />
        </div>
        <div className="text-2xl lg:text-3xl font-black text-[#253835] font-mono-code">
          {isLoading
            ? '...'
            : isUnavailable || metrics.latestThroughputGbps === null
            ? '—'
            : metrics.latestThroughputGbps.toFixed(3)}
          <span className="text-xs font-sans font-semibold text-[#6c8582] ml-1.5">Gbps</span>
        </div>
        <div className="text-[11px] text-[#6c8582] font-medium mt-2">
          {metrics.activeFlows !== null ? `${metrics.activeFlows.toLocaleString()} flows` : 'No flow samples'}{' '}
          · {formatDelta(metrics.throughputDeltaPct)}
        </div>
      </div>

      {/* Card 4: Latest Event & Collector Freshness */}
      <div className="bg-white p-5 rounded-2xl border border-[#d4deda] shadow-xs">
        <div className="flex justify-between items-start mb-3">
          <div className="text-[11px] font-bold text-[#6c8582] uppercase tracking-wider">
            Latest Event Timestamp
          </div>
          <Clock className="w-5 h-5 text-[#2d9d78]" aria-hidden="true" />
        </div>
        <div
          title={metrics.latestEventTimestamp || 'No events recorded'}
          className="text-xl lg:text-2xl font-black text-[#253835] font-mono-code truncate"
        >
          {isLoading ? '...' : latestTimeFormatted}
        </div>
        <div className="text-[11px] text-[#6c8582] font-medium mt-2">
          {formatRelativeAge(serviceHealth.latestEventAgeSeconds)} · Collector:{' '}
          <span className="font-bold text-[#334d4a]">{serviceHealth.collector}</span>
        </div>
      </div>

      {/* Card 5: Alerts per Incident */}
      <div className="bg-white p-5 rounded-2xl border border-[#d4deda] shadow-xs">
        <div className="flex justify-between items-start mb-3">
          <div className="text-[11px] font-bold text-[#6c8582] uppercase tracking-wider">
            Alerts / Incident
          </div>
          <Layers className="w-5 h-5 text-[#2d9d78]" aria-hidden="true" />
        </div>
        <div className="text-2xl lg:text-3xl font-black text-[#253835] font-mono-code">
          {isLoading
            ? '...'
            : isUnavailable || metrics.alertsPerIncident === null
            ? '—'
            : metrics.alertsPerIncident.toFixed(2)}
        </div>
        <div className="text-[11px] text-[#6c8582] font-medium mt-2">
          {metrics.incidentCount > 0
            ? `${metrics.incidentCount} grouped incident${metrics.incidentCount === 1 ? '' : 's'} in DB`
            : 'No grouped incidents recorded'}
        </div>
      </div>

      {/* Card 6: Mean Time to Detect (MTTD) */}
      <div className="bg-white p-5 rounded-2xl border border-[#d4deda] shadow-xs">
        <div className="flex justify-between items-start mb-3">
          <div className="text-[11px] font-bold text-[#6c8582] uppercase tracking-wider">
            MTTD (Mean Time to Detect)
          </div>
          <Timer className="w-5 h-5 text-[#d49b28]" aria-hidden="true" />
        </div>
        <div className="text-2xl lg:text-3xl font-black text-[#253835] font-mono-code">
          {isLoading
            ? '...'
            : isUnavailable
            ? '—'
            : formatDurationSeconds(metrics.mttdSeconds)}
        </div>
        <div className="text-[11px] text-[#6c8582] font-medium mt-2">
          {metrics.mttdSeconds !== null
            ? 'Computed from DB first_seen → created_at'
            : 'Awaiting detection timestamp pairs'}
        </div>
      </div>

      {/* Card 7: Mean Time to Respond (MTTR) */}
      <div className="bg-white p-5 rounded-2xl border border-[#d4deda] shadow-xs sm:col-span-2 lg:col-span-2">
        <div className="flex justify-between items-start mb-3">
          <div className="text-[11px] font-bold text-[#6c8582] uppercase tracking-wider">
            MTTR (Mean Time to Respond)
          </div>
          <ShieldCheck className="w-5 h-5 text-[#2d9d78]" aria-hidden="true" />
        </div>
        <div className="text-2xl lg:text-3xl font-black text-[#253835] font-mono-code">
          {isLoading
            ? '...'
            : isUnavailable
            ? '—'
            : formatDurationSeconds(metrics.mttrSeconds)}
        </div>
        <div className="text-[11px] text-[#6c8582] font-medium mt-2">
          {metrics.mttrSeconds !== null
            ? `${metrics.resolvedIncidentsCount} resolved incident${metrics.resolvedIncidentsCount === 1 ? '' : 's'} · DB first_seen → updated_at`
            : 'No resolved or mitigated incidents yet'}
        </div>
      </div>
    </section>
  );
};
