import React, { useState } from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from 'recharts';
import { RefreshCw, Zap, WifiOff, AlertTriangle } from 'lucide-react';
import { RealtimeConnectionState } from '../lib/realtimeStream';
import {
  TrafficAnalyticsBucket,
  TrafficAnalyticsResult,
  TrafficTimeRange,
  TrafficWindowAnchor,
} from '../lib/trafficAnalytics';

export type TrafficMetricMode = 'throughputMbps' | 'packetCount' | 'flowsVsEvents' | 'alertCount';

interface TrafficVelocityCardProps {
  analytics: TrafficAnalyticsResult;
  onRangeChange?: (range: TrafficTimeRange) => void;
  onAnchorChange?: (anchor: TrafficWindowAnchor) => void;
  onToggleLive: () => void;
  isLive: boolean;
  loading?: boolean;
  connectionState?: RealtimeConnectionState;
  error?: string | null;
  stale?: boolean;
}

const METRIC_METADATA: Record<
  TrafficMetricMode,
  { label: string; unit: string; description: string; color: string }
> = {
  throughputMbps: {
    label: 'Mbps',
    unit: 'Mbps',
    description: 'Bit rate = (bytes_in + bytes_out) × 8 / (bucket_s × 10⁶)',
    color: '#d49b28',
  },
  packetCount: {
    label: 'Packets',
    unit: 'packets',
    description: 'Sum of valid packets_in + packets_out per bucket',
    color: '#334d4a',
  },
  flowsVsEvents: {
    label: 'Flows vs EVE',
    unit: 'records',
    description: 'Flow records (event_type=flow) vs total EVE events',
    color: '#2d9d78',
  },
  alertCount: {
    label: 'Alerts',
    unit: 'alerts',
    description: 'Security alerts detected in each UTC bucket',
    color: '#d94b4b',
  },
};

export const TrafficVelocityCard: React.FC<TrafficVelocityCardProps> = ({
  analytics,
  onRangeChange,
  onAnchorChange,
  onToggleLive,
  isLive,
  loading = false,
  connectionState = 'connected',
  error = null,
  stale = false,
}) => {
  const [metricMode, setMetricMode] = useState<TrafficMetricMode>('throughputMbps');
  const meta = METRIC_METADATA[metricMode];
  const hasAnyActiveBuckets = analytics.totals.activeBuckets > 0;

  return (
    <div className="bg-white rounded-2xl p-6 border border-[#d4deda] shadow-xs flex flex-col justify-between h-full">
      <div className="flex flex-wrap justify-between items-start gap-3 mb-4">
        <div>
          <h2 className="font-display text-lg font-extrabold text-[#253835] tracking-tight m-0">
            Traffic Analytics ({analytics.timezone})
          </h2>
          <p className="text-xs text-[#6c8582] mt-0.5 m-0">
            {analytics.config.label} · {meta.description}
            {stale ? ' · Stale data' : ''}
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {/* Time Range Selector */}
          {onRangeChange && (
            <div
              role="group"
              aria-label="Traffic time window"
              className="bg-[#f0f5f3] p-1 rounded-full flex gap-1 text-[11px] font-bold border border-[#d4deda]"
            >
              {(['5m', '1h', '24h'] as TrafficTimeRange[]).map((r) => (
                <button
                  key={r}
                  onClick={() => onRangeChange(r)}
                  className={`px-2.5 py-1 rounded-full border-none cursor-pointer transition-colors ${
                    analytics.range === r
                      ? 'bg-[#334d4a] text-white'
                      : 'bg-transparent text-[#6c8582] hover:text-[#253835]'
                  }`}
                >
                  {r}
                </button>
              ))}
            </div>
          )}

          {/* Metric Mode Tabs */}
          <div
            role="group"
            aria-label="Traffic chart metric"
            className="bg-[#dce3e0] p-1 rounded-full flex gap-1 text-[11px] font-bold"
          >
            {(['throughputMbps', 'packetCount', 'flowsVsEvents', 'alertCount'] as TrafficMetricMode[]).map(
              (mode) => (
                <button
                  key={mode}
                  onClick={() => setMetricMode(mode)}
                  className={`px-2.5 py-1 rounded-full border-none cursor-pointer transition-colors ${
                    metricMode === mode
                      ? mode === 'alertCount'
                        ? 'bg-[#d94b4b] text-white'
                        : 'bg-white text-[#253835] shadow-xs'
                      : 'bg-transparent text-[#6c8582] hover:text-[#253835]'
                  }`}
                >
                  {METRIC_METADATA[mode].label}
                </button>
              )
            )}
          </div>

          <button
            onClick={onToggleLive}
            title={isLive ? 'Pause Live Stream' : 'Resume Live Stream'}
            className={`px-3 py-1.5 rounded-full text-[11px] font-bold border-none cursor-pointer flex items-center gap-1.5 transition-colors ${
              isLive ? 'bg-[#dce3e0] text-[#253835]' : 'bg-[#d49b28] text-white'
            }`}
          >
            <RefreshCw className="w-3 h-3" aria-hidden="true" />
            <span>{isLive ? 'STREAMING' : 'PAUSED'}</span>
          </button>
        </div>
      </div>

      {/* Distinct Counters: Packets vs Flow Records vs EVE Events */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 mb-3 text-xs">
        <div className="bg-[#f8faf9] border border-[#d4deda] rounded-xl px-3 py-2">
          <span className="text-[10px] font-bold text-[#6c8582] uppercase block">Packets</span>
          <span className="font-mono-code font-extrabold text-[#253835]">
            {analytics.totals.totalPackets.toLocaleString()} pkts
          </span>
        </div>
        <div className="bg-[#f8faf9] border border-[#d4deda] rounded-xl px-3 py-2">
          <span className="text-[10px] font-bold text-[#6c8582] uppercase block">Flow Records</span>
          <span className="font-mono-code font-extrabold text-[#253835]">
            {analytics.totals.totalFlowRecords.toLocaleString()} flows
          </span>
        </div>
        <div className="bg-[#f8faf9] border border-[#d4deda] rounded-xl px-3 py-2">
          <span className="text-[10px] font-bold text-[#6c8582] uppercase block">EVE Events</span>
          <span className="font-mono-code font-extrabold text-[#253835]">
            {analytics.totals.totalEveEvents.toLocaleString()} events
          </span>
        </div>
        <div className="bg-[#f8faf9] border border-[#d4deda] rounded-xl px-3 py-2">
          <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
            Bucket Coverage
          </span>
          <span className="font-mono-code font-extrabold text-[#334d4a]">
            {analytics.totals.activeBuckets}/{analytics.config.bucketCount} active
          </span>
        </div>
      </div>

      <div className="h-[220px] w-full mt-1">
        {loading && !hasAnyActiveBuckets ? (
          <div className="h-full w-full flex flex-col items-center justify-center bg-[#f8faf9] rounded-xl border border-[#d4deda] p-6 text-center">
            <p className="text-xs font-bold text-[#6c8582] m-0">
              Loading {analytics.config.label} telemetry...
            </p>
          </div>
        ) : !hasAnyActiveBuckets &&
          (connectionState === 'offline' || connectionState === 'error') ? (
          <div className="h-full w-full flex flex-col items-center justify-center bg-[#fdf3e1]/50 rounded-xl border border-[#f0cf8e] p-6 text-center">
            {connectionState === 'offline' ? (
              <WifiOff className="w-7 h-7 text-[#8a5d0b] mb-2" aria-hidden="true" />
            ) : (
              <AlertTriangle className="w-7 h-7 text-[#a61b1b] mb-2" aria-hidden="true" />
            )}
            <p className="text-xs font-bold text-[#253835] m-0">
              {connectionState === 'offline'
                ? 'Traffic Metrics Offline'
                : 'Traffic Query Error'}
            </p>
            <p className="text-[11px] text-[#6c8582] mt-1 m-0 max-w-md">
              {error || 'Unable to query persisted traffic_metrics or network_events.'}
            </p>
          </div>
        ) : !hasAnyActiveBuckets ? (
          <div className="h-full w-full flex flex-col items-center justify-center bg-[#f8faf9] rounded-xl border border-dashed border-[#c2d1cc] p-6 text-center">
            <Zap className="w-7 h-7 text-[#9cb1ae] mb-2" aria-hidden="true" />
            <p className="text-xs font-bold text-[#334d4a] m-0">
              No Traffic Telemetry in {analytics.config.label}
            </p>
            <p className="text-[11px] text-[#6c8582] mt-1 m-0 max-w-md">
              {analytics.quality.hasDataOutsideLiveWindow && analytics.quality.latestPersistedTimestamp
                ? `Persisted telemetry exists outside this live window (latest: ${analytics.quality.latestPersistedTimestamp}).`
                : 'Connected to Supabase. Empty intervals are never interpolated or fabricated.'}
            </p>
            {analytics.quality.hasDataOutsideLiveWindow && onAnchorChange && (
              <button
                onClick={() => onAnchorChange('latest_telemetry')}
                className="mt-3 px-3.5 py-1.5 rounded-full bg-[#334d4a] hover:bg-[#253835] text-white text-[11px] font-bold border-none cursor-pointer"
              >
                Anchor to Latest Persisted Telemetry
              </button>
            )}
          </div>
        ) : (
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart
              data={analytics.buckets}
              margin={{ top: 10, right: 10, left: -10, bottom: 0 }}
            >
              <CartesianGrid strokeDasharray="3 3" stroke="#edf2f0" vertical={false} />
              <XAxis
                dataKey="label"
                stroke="#6c8582"
                fontSize={10}
                tickLine={false}
                axisLine={false}
              />
              <YAxis
                stroke="#6c8582"
                fontSize={10}
                tickLine={false}
                axisLine={false}
                allowDecimals={metricMode === 'throughputMbps'}
              />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#334d4a',
                  borderColor: '#d49b28',
                  borderRadius: '12px',
                  color: '#ffffff',
                  fontSize: '12px',
                  fontWeight: '600',
                }}
                labelStyle={{ color: '#d49b28' }}
                formatter={(value: any, name?: string | number) => {
                  const nameStr = String(name ?? '');
                  if (value === null || value === undefined) {
                    return ['No telemetry collected', nameStr];
                  }
                  if (nameStr === 'throughputMbps') return [`${value} Mbps`, 'Throughput'];
                  if (nameStr === 'packetCount') return [`${value} pkts`, 'Packets'];
                  if (nameStr === 'flowCount') return [`${value} flows`, 'Flow Records'];
                  if (nameStr === 'eveEventCount') return [`${value} events`, 'EVE Events'];
                  if (nameStr === 'alertCount') return [`${value} alerts`, 'Alerts'];
                  return [String(value), nameStr];
                }}
                labelFormatter={(label: React.ReactNode, payload?: readonly any[]) => {
                  const row = payload?.[0]?.payload as TrafficAnalyticsBucket | undefined;
                  return row
                    ? `${String(label ?? '')} UTC${row.hasData ? '' : ' · Missing interval'}`
                    : `${String(label ?? '')} UTC`;
                }}
              />
              {metricMode === 'flowsVsEvents' ? (
                <>
                  <Area
                    type="monotone"
                    dataKey="eveEventCount"
                    name="eveEventCount"
                    stroke="#334d4a"
                    strokeWidth={2}
                    fillOpacity={0.14}
                    fill="#334d4a"
                    connectNulls={false}
                  />
                  <Area
                    type="monotone"
                    dataKey="flowCount"
                    name="flowCount"
                    stroke="#2d9d78"
                    strokeWidth={2.5}
                    fillOpacity={0.2}
                    fill="#2d9d78"
                    connectNulls={false}
                  />
                </>
              ) : (
                <Area
                  type="monotone"
                  dataKey={metricMode}
                  name={metricMode}
                  stroke={meta.color}
                  strokeWidth={2.5}
                  fillOpacity={0.18}
                  fill={meta.color}
                  connectNulls={false}
                />
              )}
            </AreaChart>
          </ResponsiveContainer>
        )}
      </div>

      {/* Footer Transparency Line */}
      <div className="mt-3 pt-2.5 border-t border-[#edf2f0] flex flex-wrap justify-between items-center gap-2 text-[11px] text-[#6c8582]">
        <span>
          Source: <b className="text-[#334d4a]">{analytics.dataSource}</b> · Anchor:{' '}
          <b className="text-[#334d4a]">
            {analytics.anchorMode === 'latest_telemetry' ? 'Latest Telemetry' : 'Live UTC'}
          </b>
          {analytics.quality.malformedRecordsIgnored > 0 &&
            ` · ${analytics.quality.malformedRecordsIgnored} malformed ignored`}
          {analytics.quality.duplicateRecordsIgnored > 0 &&
            ` · ${analytics.quality.duplicateRecordsIgnored} duplicates ignored`}
        </span>
        {analytics.anchorMode === 'latest_telemetry' && onAnchorChange && (
          <button
            onClick={() => onAnchorChange('live')}
            className="text-[11px] font-bold text-[#334d4a] underline bg-transparent border-none cursor-pointer"
          >
            Return to Live UTC Window
          </button>
        )}
      </div>
    </div>
  );
};
