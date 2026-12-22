import React, { useState } from 'react';
import { Globe, ChevronDown, ChevronUp } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { MetricsBar } from '../components/MetricsBar';
import { ServiceHealthStrip } from '../components/ServiceHealthStrip';
import { TrafficVelocityCard } from '../components/TrafficVelocityCard';
import { ThreatVectorRadar } from '../components/ThreatVectorRadar';
import { PriorityTriageStream } from '../components/PriorityTriageStream';
import { OrbitCopilotCard } from '../components/OrbitCopilotCard';
import { LiveEventPreviewCard } from '../components/LiveEventPreviewCard';
import { LiveGeoAttackMap } from '../components/LiveGeoAttackMap';
import { ThreatVector, AnomalyEvent, ChatMessage, AlertStatusType } from '../types';
import { AlertTransitionResult } from '../lib/alertWorkflow';
import { NetworkEvent } from '../types/network';
import { SocDashboardMetrics, SocServiceHealth } from '../lib/socMetrics';
import {
  TrafficAnalyticsResult,
  TrafficTimeRange,
  TrafficWindowAnchor,
} from '../lib/trafficAnalytics';
import { RealtimeConnectionState } from '../lib/realtimeStream';

interface OverviewViewProps {
  metrics: SocDashboardMetrics;
  serviceHealth: SocServiceHealth;
  trafficAnalytics: TrafficAnalyticsResult;
  onTrafficRangeChange: (range: TrafficTimeRange) => void;
  onTrafficAnchorChange: (anchor: TrafficWindowAnchor) => void;
  isLive: boolean;
  onToggleLive: () => void;
  trafficLoading: boolean;
  trafficConnectionState: RealtimeConnectionState;
  trafficError: string | null;
  trafficStale: boolean;
  networkEvents: NetworkEvent[];
  eventsLoading: boolean;
  eventsConnectionState: RealtimeConnectionState;
  eventsError: string | null;
  eventsStale: boolean;
  onViewAllTraffic: () => void;
  threatVector: ThreatVector | null;
  onIsolateVector: () => void;
  threatLoading: boolean;
  threatConnectionState: RealtimeConnectionState;
  threatError: string | null;
  threatStale: boolean;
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
  alertsLoading: boolean;
  alertsConnectionState: RealtimeConnectionState;
  alertsError: string | null;
  alertsStale: boolean;
  chatMessages: ChatMessage[];
  onSendMessage: (text: string) => void;
  isCopilotLoading: boolean;
  overallConnectionState: RealtimeConnectionState;
  onInspectEntity?: (target: string) => void;
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  metrics,
  serviceHealth,
  trafficAnalytics,
  onTrafficRangeChange,
  onTrafficAnchorChange,
  isLive,
  onToggleLive,
  trafficLoading,
  trafficConnectionState,
  trafficError,
  trafficStale,
  networkEvents,
  eventsLoading,
  eventsConnectionState,
  eventsError,
  eventsStale,
  onViewAllTraffic,
  threatVector,
  onIsolateVector,
  threatLoading,
  threatConnectionState,
  threatError,
  threatStale,
  anomalies,
  onReviewAnomaly,
  onAnalyzePayload,
  onTransitionStatus,
  onReloadAlerts,
  onTriggerToast,
  alertsLoading,
  alertsConnectionState,
  alertsError,
  alertsStale,
  chatMessages,
  onSendMessage,
  isCopilotLoading,
  overallConnectionState,
  onInspectEntity,
}) => {
  const { role } = useAuth();
  const [showGeoMap, setShowGeoMap] = useState(false);

  const triageSection = (
    <section className="grid grid-cols-1 lg:grid-cols-3 gap-5">
      <div className="lg:col-span-2">
        <PriorityTriageStream
          anomalies={anomalies}
          onReviewAnomaly={onReviewAnomaly}
          onAnalyzePayload={onAnalyzePayload}
          onTransitionStatus={onTransitionStatus}
          onReloadAlerts={onReloadAlerts}
          onTriggerToast={onTriggerToast}
          loading={alertsLoading}
          connectionState={alertsConnectionState}
          error={alertsError}
          stale={alertsStale}
          onInspectEntity={onInspectEntity}
        />
      </div>
      <div className="lg:col-span-1">
        <OrbitCopilotCard
          messages={chatMessages}
          onSendMessage={onSendMessage}
          isLoading={isCopilotLoading}
        />
      </div>
    </section>
  );

  const trafficAndVectorSection = (
    <section className="grid grid-cols-1 lg:grid-cols-3 gap-5">
      <div className="lg:col-span-2">
        <TrafficVelocityCard
          analytics={trafficAnalytics}
          onRangeChange={onTrafficRangeChange}
          onAnchorChange={onTrafficAnchorChange}
          onToggleLive={onToggleLive}
          isLive={isLive}
          loading={trafficLoading}
          connectionState={trafficConnectionState}
          error={trafficError}
          stale={trafficStale}
        />
      </div>
      <div className="lg:col-span-1">
        <ThreatVectorRadar
          vector={threatVector}
          onIsolateVector={onIsolateVector}
          loading={threatLoading}
          connectionState={threatConnectionState}
          error={threatError}
          stale={threatStale}
        />
      </div>
    </section>
  );

  const secondaryGeoSection = (
    <div className="bg-white rounded-2xl border border-[#d4deda] p-4 shadow-xs">
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-xs font-bold text-[#334d4a]">
          <Globe className="w-4 h-4 text-[#d49b28]" />
          <span>Secondary Telemetry: Live Geo-Attack Arc Map</span>
          <span className="text-[10px] font-normal text-[#6c8582]">
            (contextual only — source IP geolocation may reflect VPNs/CDNs)
          </span>
        </div>
        <button
          type="button"
          onClick={() => setShowGeoMap((prev) => !prev)}
          className="px-3 py-1 rounded-full border border-[#d4deda] bg-[#f8faf9] hover:bg-[#edf2f0] text-[11px] font-bold text-[#334d4a] cursor-pointer flex items-center gap-1"
        >
          {showGeoMap ? (
            <>
              <ChevronUp className="w-3.5 h-3.5" /> Hide Geo Map
            </>
          ) : (
            <>
              <ChevronDown className="w-3.5 h-3.5" /> Show Geo Map
            </>
          )}
        </button>
      </div>
      {showGeoMap && (
        <div className="mt-4">
          <LiveGeoAttackMap anomalies={anomalies} onInspectEntity={onInspectEntity} />
        </div>
      )}
    </div>
  );

  if (role === 'VIEWER') {
    return (
      <div className="flex flex-col gap-5" data-testid="role-home-viewer">
        <div className="bg-white rounded-2xl border border-[#d4deda] px-5 py-3.5 flex flex-wrap items-center justify-between gap-2 shadow-xs">
          <div>
            <span className="text-[10px] font-extrabold uppercase tracking-wider text-[#d49b28]">
              Executive Security Summary
            </span>
            <p className="text-xs text-[#334d4a] m-0">
              High-level posture, traffic velocity, and primary threat vectors (read-only view).
            </p>
          </div>
          <span className="text-[10px] font-mono-code font-bold px-2.5 py-1 rounded-full bg-[#edf2f0] text-[#334d4a]">
            ROLE: VIEWER
          </span>
        </div>
        <MetricsBar
          metrics={metrics}
          serviceHealth={serviceHealth}
          connectionState={overallConnectionState}
        />
        {trafficAndVectorSection}
        <ServiceHealthStrip health={serviceHealth} />
        {secondaryGeoSection}
      </div>
    );
  }

  if (role === 'ADMIN') {
    return (
      <div className="flex flex-col gap-5" data-testid="role-home-admin">
        <ServiceHealthStrip health={serviceHealth} />
        <MetricsBar
          metrics={metrics}
          serviceHealth={serviceHealth}
          connectionState={overallConnectionState}
        />
        {trafficAndVectorSection}
        <LiveEventPreviewCard
          events={networkEvents}
          loading={eventsLoading}
          connectionState={eventsConnectionState}
          error={eventsError}
          stale={eventsStale}
          onViewAll={onViewAllTraffic}
          onInspectEntity={onInspectEntity}
        />
        {triageSection}
        {secondaryGeoSection}
      </div>
    );
  }

  // Default: ANALYST & SOC_LEAD land queue-first on ranked triage stream
  return (
    <div className="flex flex-col gap-5" data-testid="role-home-analyst">
      {triageSection}
      <MetricsBar
        metrics={metrics}
        serviceHealth={serviceHealth}
        connectionState={overallConnectionState}
      />
      {trafficAndVectorSection}
      <LiveEventPreviewCard
        events={networkEvents}
        loading={eventsLoading}
        connectionState={eventsConnectionState}
        error={eventsError}
        stale={eventsStale}
        onViewAll={onViewAllTraffic}
        onInspectEntity={onInspectEntity}
      />
      <ServiceHealthStrip health={serviceHealth} />
      {secondaryGeoSection}
    </div>
  );
};
