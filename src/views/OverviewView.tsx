import React from 'react';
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
  return (
    <div className="flex flex-col gap-5">
      {/* Service & Telemetry Freshness Strip */}
      <ServiceHealthStrip health={serviceHealth} />

      {/* Real-Time Metrics Row */}
      <MetricsBar
        metrics={metrics}
        serviceHealth={serviceHealth}
        connectionState={overallConnectionState}
      />

      {/* Row Main: Traffic Velocity + Primary Threat Vector */}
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

      {/* Live Geo-Attack Arc Map */}
      <LiveGeoAttackMap anomalies={anomalies} onInspectEntity={onInspectEntity} />

      {/* Live Network Events Preview */}
      <LiveEventPreviewCard
        events={networkEvents}
        loading={eventsLoading}
        connectionState={eventsConnectionState}
        error={eventsError}
        stale={eventsStale}
        onViewAll={onViewAllTraffic}
        onInspectEntity={onInspectEntity}
      />

      {/* Row Bottom: Priority Triage Stream + Orbit AI Copilot */}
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
    </div>
  );
};
