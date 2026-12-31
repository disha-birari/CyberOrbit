import React, { useState, useEffect, useMemo, Suspense, lazy } from 'react';
import { Sidebar } from './components/Sidebar';
import { TopHeader } from './components/TopHeader';
import { Toast } from './components/Toast';
import { LoginFormModal } from './components/LoginFormModal';
import { UserProfileModal } from './components/UserProfileModal';
import { EntityDossierDrawer } from './components/EntityDossierDrawer';
import { clearIpHoverPreviewCache } from './components/IpHoverPreview';
import { AuthProvider, useAuth } from './context/AuthContext';
import { TimezoneProvider } from './context/TimezoneContext';
import {
  NavigationTab,
  AnomalyEvent,
  SecurityRule,
  ThreatVector,
  TrafficPoint,
  ChatMessage,
} from './types';

import { useRealtimeAlerts } from './hooks/useRealtimeAlerts';
import { useRealtimeNetworkEvents } from './hooks/useRealtimeNetworkEvents';
import { useRealtimeRules } from './hooks/useRealtimeRules';
import { useRealtimeThreatIntel } from './hooks/useRealtimeThreatIntel';
import { useRealtimeIncidents } from './hooks/useRealtimeIncidents';
import { RealtimeStatusBanner } from './components/RealtimeStatusBanner';
import { supabase } from './lib/supabase';
import { parseShareableLocation } from './lib/shareableLinks';
import { authorizedFetch } from './lib/apiClient';
import { RealtimeConnectionState } from './lib/realtimeStream';
import {
  computeSocMetrics,
  evaluateServiceHealth,
} from './lib/socMetrics';
import {
  computeTrafficAnalytics,
  getRangeStartIso,
  TrafficTimeRange,
  TrafficWindowAnchor,
} from './lib/trafficAnalytics';

import { OverviewView } from './views/OverviewView';

const IncidentsView = lazy(() =>
  import('./views/IncidentsView').then((m) => ({ default: m.IncidentsView }))
);
const LiveTrafficView = lazy(() =>
  import('./views/LiveTrafficView').then((m) => ({ default: m.LiveTrafficView }))
);
const ThreatIntelView = lazy(() =>
  import('./views/ThreatIntelView').then((m) => ({ default: m.ThreatIntelView }))
);
const AlertsConsoleView = lazy(() =>
  import('./views/AlertsConsoleView').then((m) => ({ default: m.AlertsConsoleView }))
);
const RulesEngineView = lazy(() =>
  import('./views/RulesEngineView').then((m) => ({ default: m.RulesEngineView }))
);
const SensorsView = lazy(() =>
  import('./views/SensorsView').then((m) => ({ default: m.SensorsView }))
);
const MlOpsView = lazy(() =>
  import('./views/MlOpsView').then((m) => ({ default: m.MlOpsView }))
);
const AttackReplayView = lazy(() =>
  import('./views/AttackReplayView').then((m) => ({ default: m.AttackReplayView }))
);
const AuditLogsView = lazy(() =>
  import('./views/AuditLogsView').then((m) => ({ default: m.AuditLogsView }))
);
const ReportsView = lazy(() =>
  import('./views/ReportsView').then((m) => ({ default: m.ReportsView }))
);
const AssetsView = lazy(() =>
  import('./views/AssetsView').then((m) => ({ default: m.AssetsView }))
);

function CyberOrbitApp() {
  const [activeTab, setActiveTab] = useState<NavigationTab>(() => {
    if (typeof window === 'undefined') return 'overview';
    return parseShareableLocation(window.location.search).tab || 'overview';
  });
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const [inspectedEntity, setInspectedEntity] = useState<string | null>(null);

  const {
    isLoginModalOpen,
    setIsLoginModalOpen,
    isProfileModalOpen,
    setIsProfileModalOpen,
    permissions,
    role,
    profile,
    user,
  } = useAuth();

  // Simulation & Stream Control
  const [isSimulating, setIsSimulating] = useState(false);
  const [isLiveTraffic, setIsLiveTraffic] = useState(true);
  const [trafficRange, setTrafficRange] = useState<TrafficTimeRange>('1h');
  const [trafficAnchorMode, setTrafficAnchorMode] =
    useState<TrafficWindowAnchor>('live');
  const [clockNowMs, setClockNowMs] = useState(() => Date.now());

  useEffect(() => {
    clearIpHoverPreviewCache();
  }, [profile?.id, profile?.orgId, user?.id]);

  useEffect(() => {
    if (activeTab !== 'overview' || !isLiveTraffic) return;
    const timer = setInterval(() => {
      setClockNowMs(Date.now());
    }, 10000);
    return () => clearInterval(timer);
  }, [activeTab, isLiveTraffic]);

  // Copilot Chat State
  const [chatMessages, setChatMessages] = useState<ChatMessage[]>(() => [
    {
      id: 'msg-0',
      sender: 'bot',
      text: 'CyberOrbit SOC Assistant active. Realtime database telemetry monitoring engaged.',
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    },
  ]);
  const [isCopilotLoading, setIsCopilotLoading] = useState(false);

  // Toast Helper
  const triggerToast = (msg: string) => {
    setToastMessage(msg);
    setTimeout(() => {
      setToastMessage(null);
    }, 2500);
  };

  // Tab Handler with Toast
  const handleTabChange = (tab: NavigationTab) => {
    setActiveTab(tab);
    const labels: Record<NavigationTab, string> = {
      overview: 'Overview',
      incidents: 'Incidents Center',
      traffic: 'Live Traffic',
      threats: 'Threat Intel',
      alerts: 'Alerts Console',
      rules: 'Rules Engine',
      sensors: 'Sensors & Heartbeat',
      assets: 'Asset Inventory',
      mlops: 'ML Model Ops',
      replay: 'Attack Replay',
      audit: 'Audit Trail',
      reports: 'Reports',
    };
    triggerToast(`${labels[tab]} loaded`);
  };

  // Realtime Supabase Data Hooks (scoped strictly to the active tab/data needed)
  const alertsStream = useRealtimeAlerts({ enabled: activeTab !== 'alerts', pageSize: 50 });
  const { alerts: anomalies, setAlerts: setAnomalies } = alertsStream;

  const querySinceIso = useMemo(
    () =>
      trafficAnchorMode === 'live'
        ? getRangeStartIso(trafficRange, clockNowMs)
        : undefined,
    [trafficRange, trafficAnchorMode, clockNowMs]
  );

  const metricsStream = useRealtimeNetworkEvents({
    includeEvents: activeTab === 'overview' || activeTab === 'reports',
    includeMetrics: activeTab === 'overview' || activeTab === 'reports',
    eventsPageSize: trafficRange === '5m' ? 120 : 250,
    metricsPageSize: 200,
    filters: querySinceIso ? { sinceIso: querySinceIso } : undefined,
    metricsFilters: querySinceIso ? { sinceIso: querySinceIso } : undefined,
  });
  const { networkEvents, trafficMetrics } = metricsStream;

  const rulesStream = useRealtimeRules({
    enabled: activeTab === 'rules',
    pageSize: 100,
  });
  const { rules, toggleRuleStatus, addRule, updateRule, deleteRule, reorderRule } = rulesStream;

  const threatStream = useRealtimeThreatIntel({
    enabled: activeTab === 'overview',
    pageSize: 20,
  });
  const { primaryVector, primaryVectorId, isolateThreatVector } = threatStream;

  const notificationsStream = useRealtimeIncidents({
    enabled: Boolean(user),
    includeNotifications: true,
    pageSize: 1,
  });

  const activeConnectionStates: RealtimeConnectionState[] = [
    alertsStream.connectionState,
    ...(activeTab === 'overview' ? [metricsStream.connectionState, threatStream.connectionState] : []),
    ...(activeTab === 'rules' ? [rulesStream.connectionState] : []),
  ];
  const globalConnectionState: RealtimeConnectionState = activeConnectionStates.includes('offline')
    ? 'offline'
    : activeConnectionStates.includes('error')
      ? 'error'
      : activeConnectionStates.includes('reconnecting')
        ? 'reconnecting'
        : activeConnectionStates.includes('loading')
          ? 'loading'
          : activeConnectionStates.includes('stale')
            ? 'stale'
            : 'connected';
  const globalIsStale =
    alertsStream.stale ||
    (activeTab === 'overview' && (metricsStream.stale || threatStream.stale)) ||
    (activeTab === 'rules' && rulesStream.stale);
  const globalError =
    alertsStream.error ||
    (activeTab === 'overview' ? metricsStream.error || threatStream.error : null) ||
    (activeTab === 'rules' ? rulesStream.error : null);
  const globalLastSynced =
    alertsStream.lastSyncedAt || metricsStream.lastSyncedAt || threatStream.lastSyncedAt || rulesStream.lastSyncedAt;

  const handleGlobalRetry = () => {
    void alertsStream.reload();
    if (activeTab === 'overview') {
      void metricsStream.reload();
      void threatStream.reload();
    }
    if (activeTab === 'rules') {
      void rulesStream.reload();
    }
  };

  // Derive deterministic traffic analytics, service health, and windowed SOC KPIs
  const trafficAnalytics = useMemo(
    () =>
      computeTrafficAnalytics({
        range: trafficRange,
        trafficMetrics,
        networkEvents,
        alerts: anomalies,
        anchorMode: trafficAnchorMode,
        nowMs: clockNowMs,
      }),
    [
      trafficRange,
      trafficMetrics,
      networkEvents,
      anomalies,
      trafficAnchorMode,
      clockNowMs,
    ]
  );

  const trafficData: TrafficPoint[] = useMemo(
    () =>
      trafficAnalytics.buckets
        .filter((bucket) => bucket.hasData)
        .map((bucket) => ({
          time: bucket.label,
          throughputGbps:
            bucket.throughputMbps !== null
              ? Number((bucket.throughputMbps / 1000).toFixed(4))
              : 0,
          activeFlows: bucket.flowCount ?? 0,
          threatRequests: bucket.alertCount ?? 0,
          synPackets: bucket.packetCount ?? 0,
        })),
    [trafficAnalytics]
  );

  const socMetrics = useMemo(
    () =>
      computeSocMetrics({
        networkEvents,
        totalPersistedEvents: metricsStream.eventsTotalCount,
        trafficMetrics,
        alerts: anomalies,
        incidents: notificationsStream.incidents,
        trafficSeries: trafficData,
        rollingWindowSeconds: 60,
        eventWindowMinutes: 15,
        alertWindowMinutes: 60,
        nowMs: clockNowMs,
      }),
    [
      networkEvents,
      metricsStream.eventsTotalCount,
      trafficMetrics,
      anomalies,
      notificationsStream.incidents,
      trafficData,
      clockNowMs,
    ]
  );

  const serviceHealth = useMemo(
    () =>
      evaluateServiceHealth({
        connectionState: globalConnectionState,
        error: globalError,
        networkEvents,
        trafficMetrics,
        alerts: anomalies,
        nowMs: clockNowMs,
      }),
    [
      globalConnectionState,
      globalError,
      networkEvents,
      trafficMetrics,
      anomalies,
      clockNowMs,
    ]
  );

  const throughput =
    socMetrics.latestThroughputGbps !== null
      ? socMetrics.latestThroughputGbps.toFixed(3)
      : '0.000';
  const activeFlows = socMetrics.activeFlows ?? 0;
  const threatsCount = socMetrics.openAlertsCount;
  const mitigatedCount = socMetrics.mitigatedAlertsCount;

  const threatVector: ThreatVector | null = primaryVector
    ? {
      origin: primaryVector.origin,
      target: primaryVector.target,
      originCode: primaryVector.originCode,
      targetCode: primaryVector.targetCode,
      riskScore: primaryVector.riskScore,
      riskLabel: primaryVector.riskLabel,
      attackType: primaryVector.attackType,
      isIsolated: primaryVector.isIsolated,
    }
    : null;

  // Run Simulation Handler (single attack or 4-stage correlated kill-chain)
  const handleRunSimulation = async (mode: 'single' | 'kill_chain' = 'single') => {
    if (!permissions.canTriageAlerts) {
      triggerToast('Permission Denied: Read-Only VIEWER role cannot run attack simulations.');
      return;
    }

    setIsSimulating(true);
    triggerToast(
      mode === 'kill_chain'
        ? '4-Stage Kill-Chain campaign initiated (spaced over ~4.5s)'
        : 'Synthetic simulation initiated'
    );

    const persistSimulatedStage = async (stagePayload: any, stageMeta?: { stage: number; tactic: string; mitre_id: string }) => {
      const nowIso = new Date().toISOString();
      const alertUuid =
        typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
          ? crypto.randomUUID()
          : '00000000-0000-4000-8000-' + Date.now().toString(16).padStart(12, '0');

      const anom = stagePayload.anomaly;
      if (supabase && user) {
        const { error: insertErr } = await supabase.from('alerts').insert([
          {
            id: alertUuid,
            owner_id: user.id,
            severity: anom.severity || 'CRITICAL',
            event: anom.event || 'Synthetic Attack Surge',
            ip: anom.ip || 'unknown-ip',
            asset: anom.asset || 'unassigned-asset',
            timestamp: nowIso,
            detected_at: nowIso,
            status: 'UNREVIEWED',
            confidence: anom.confidence || 95,
            payload_snippet: anom.payloadSnippet || 'GET /api/v2/products?query=DDoS HTTP/2',
            geo_origin: stagePayload.vector?.origin || 'UNKNOWN',
            attack_vector: stagePayload.scenarioName || 'Layer 7 Flood',
            rule_id: stageMeta ? `MITRE-${stageMeta.mitre_id}` : undefined,
            rule_name: stageMeta ? `${stageMeta.tactic} (${stageMeta.mitre_id})` : undefined,
            source: 'simulation',
          },
        ]);
        if (insertErr) throw insertErr;
      } else {
        const newAnom: AnomalyEvent = {
          id: alertUuid,
          severity: anom.severity || 'CRITICAL',
          event: anom.event || 'Synthetic Attack Surge',
          ip: anom.ip || 'unknown-ip',
          asset: anom.asset || 'unassigned-asset',
          timestamp: nowIso,
          status: 'UNREVIEWED',
          confidence: anom.confidence || 95,
          payloadSnippet: anom.payloadSnippet || 'GET /api/v2/products?query=DDoS HTTP/2',
          geoOrigin: stagePayload.vector?.origin || 'UNKNOWN',
          attackVector: stagePayload.scenarioName || 'Layer 7 Flood',
        };
        setAnomalies((prev) => [newAnom, ...prev]);
      }

      setChatMessages((prev) => [
        ...prev,
        {
          id: `msg-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
          sender: 'bot',
          text: stageMeta
            ? `[KILL-CHAIN STAGE ${stageMeta.stage}/4 · ${stageMeta.mitre_id}] ${anom.event} (${anom.ip} -> ${anom.asset}). Mitigation: ${anom.mitigationRule}`
            : `[SIMULATION] Detected ${anom.event} from ${anom.ip}. Recommended mitigation: ${anom.mitigationRule}`,
          timestamp: nowIso.slice(11, 16),
        },
      ]);
    };

    try {
      const res = await authorizedFetch('/api/simulate-attack', {
        method: 'POST',
        body: JSON.stringify({ mode }),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.error || `HTTP ${res.status} starting simulation`);
      }
      const data = await res.json();

      if (data.mode === 'kill_chain' && Array.isArray(data.stages)) {
        for (let i = 0; i < data.stages.length; i += 1) {
          const st = data.stages[i];
          if (i > 0) {
            await new Promise((r) => setTimeout(r, 1500));
          }
          await persistSimulatedStage(st, {
            stage: st.stage,
            tactic: st.tactic,
            mitre_id: st.mitre_id,
          });
          triggerToast(`Kill-Chain Stage ${st.stage}/4: ${st.scenarioName}`);
        }
        if (supabase && user) {
          const nowIso = new Date().toISOString();
          await supabase.from('incidents').insert([
            {
              id: `inc-${Date.now()}`,
              owner_id: user.id,
              title: `Correlated 4-Stage Kill-Chain from ${data.attacker_ip}`,
              severity: 'CRITICAL',
              status: 'OPEN',
              source_ip: data.attacker_ip,
              target_asset: data.target_asset || data.stages?.[data.stages.length - 1]?.anomaly?.asset || 'target-asset',
              attack_vector: 'Port Scan -> Credential Stuffing -> SQLi -> Exfiltration',
              confidence: 98,
              risk_score: 96,
              alert_count: 4,
              rule_ids: ['MITRE-T1046', 'MITRE-T1110', 'MITRE-T1190', 'MITRE-T1041'],
              summary: 'Multi-stage correlated campaign progressing from external reconnaissance to database exfiltration.',
              first_seen_at: nowIso,
              last_seen_at: nowIso,
            },
          ]);
        }
      } else if (data.anomaly) {
        await persistSimulatedStage(data);
        if (supabase && user) {
          triggerToast('Simulated alert persisted to database');
        }
      }
    } catch (err: any) {
      triggerToast(err?.message || 'Simulation failed');
    } finally {
      setIsSimulating(false);
    }
  };

  // Isolate Threat Vector Handler
  const handleIsolateVector = async () => {
    if (!permissions.canApproveResponseActions) {
      triggerToast('Permission Denied: Only SOC_LEAD or ADMIN roles can isolate vectors.');
      return;
    }

    const res = await isolateThreatVector(primaryVectorId ?? undefined);
    triggerToast(res.ok ? 'Target threat vector isolated' : res.error || 'Failed to isolate threat vector');
  };

  // Review & Confirm Anomaly
  const handleReviewAnomaly = async (id: string) => {
    if (!permissions.canTriageAlerts) {
      triggerToast('Permission Denied: Read-Only VIEWER role cannot modify alert status.');
      return;
    }

    const res = await alertsStream.transitionAlertStatus({
      alertId: id,
      newStatus: 'CONFIRMED',
      actor: {
        role,
        email: profile?.email,
        name: profile?.name,
      },
    });
    triggerToast(res.ok ? 'Alert confirmed' : res.error || 'Failed to update alert status');
  };

  // Analyze Packet Payload with Gemini
  const handleAnalyzePayload = async (anomaly: AnomalyEvent) => {
    if (!permissions.canTriggerAIAnalysis) {
      triggerToast('Permission Denied: Read-Only VIEWER role cannot trigger AI analysis.');
      return;
    }

    setActiveTab('overview');
    triggerToast(`Analyzing ${anomaly.event}...`);
    setIsCopilotLoading(true);

    try {
      const res = await authorizedFetch('/api/analyze-packet', {
        method: 'POST',
        body: JSON.stringify({ anomaly }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || `HTTP ${res.status} analyzing payload`);
      }

      setChatMessages((prev) => [
        ...prev,
        {
          id: `msg-usr-${Date.now()}`,
          sender: 'user',
          text: `Analyze payload snippet for ${anomaly.event} (${anomaly.ip})`,
          timestamp: 'Just now',
        },
        {
          id: `msg-bot-${Date.now()}`,
          sender: 'bot',
          text: data.analysis || 'Analysis complete. Recommended action: Add IP to WAF blocklist.',
          timestamp: 'Just now',
        },
      ]);
    } catch {
      setChatMessages((prev) => [
        ...prev,
        {
          id: `msg-bot-${Date.now()}`,
          sender: 'bot',
          text: `Analysis for ${anomaly.event}: Suspected malicious scanning payload from ${anomaly.ip}. Recommended action: Block IP in WAF rules.`,
          timestamp: 'Just now',
        },
      ]);
    } finally {
      setIsCopilotLoading(false);
    }
  };

  // Send Message to Orbit AI Copilot
  const handleSendMessage = async (text: string) => {
    const userMsg: ChatMessage = {
      id: `msg-user-${Date.now()}`,
      sender: 'user',
      text,
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    };

    setChatMessages((prev) => [...prev, userMsg]);
    setIsCopilotLoading(true);

    try {
      const res = await authorizedFetch('/api/copilot', {
        method: 'POST',
        body: JSON.stringify({
          message: text,
          context: {
            throughput,
            activeFlows,
            threatsCount,
            mitigatedCount,
          },
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || `HTTP ${res.status} querying Orbit AI Copilot`);
      }

      const botMsg: ChatMessage = {
        id: `msg-bot-${Date.now()}`,
        sender: 'bot',
        text: data.reply || 'Orbit AI completed analysis.',
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        recommendedAction: data.recommendedAction,
        ...(Array.isArray(data.cited_event_ids) ? { citedEventIds: data.cited_event_ids } : {}),
        ...(typeof data.confidence === 'number' ? { confidence: data.confidence } : {}),
        ...(typeof data.insufficient_evidence === 'boolean'
          ? { insufficientEvidence: data.insufficient_evidence }
          : {}),
      };

      setChatMessages((prev) => [...prev, botMsg]);
    } catch {
      const errorMsg: ChatMessage = {
        id: `msg-bot-${Date.now()}`,
        sender: 'bot',
        text: 'Unable to reach Orbit AI Copilot API (/api/copilot). Check backend server connectivity.',
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      };
      setChatMessages((prev) => [...prev, errorMsg]);
    } finally {
      setIsCopilotLoading(false);
    }
  };

  // Security Rule Toggle & Add Handlers
  const handleToggleRule = async (id: string) => {
    if (!permissions.canManageSecurityRules) {
      triggerToast('Permission Denied: Only SOC_LEAD or ADMIN roles can modify firewall rules.');
      return;
    }
    const res = await toggleRuleStatus(id);
    triggerToast(res.ok ? 'Toggled security rule status' : res.error || 'Failed to toggle rule');
  };

  const handleAddRule = async (
    newRule: Omit<SecurityRule, 'id' | 'matchesCount' | 'lastTriggered'> & { id?: string }
  ): Promise<{ ok: boolean; error?: string; rule?: SecurityRule }> => {
    if (!permissions.canManageSecurityRules) {
      const msg = 'Permission Denied: Only SOC_LEAD or ADMIN roles can add new firewall rules.';
      triggerToast(msg);
      return { ok: false, error: msg };
    }

    const ruleUuid =
      newRule.id ||
      (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? crypto.randomUUID()
        : '00000000-0000-4000-8000-' + Date.now().toString(16).padStart(12, '0'));

    const created: SecurityRule = {
      ...newRule,
      id: ruleUuid,
      matchesCount: 0,
      lastTriggered: 'Never',
    };
    const res = await addRule(created);
    triggerToast(
      res.ok ? `Created new security rule ${created.name}` : res.error || 'Failed to create rule'
    );
    return { ...res, rule: created };
  };

  const filteredAnomalies = anomalies.filter(
    (a) =>
      a.event.toLowerCase().includes(searchQuery.toLowerCase()) ||
      a.ip.toLowerCase().includes(searchQuery.toLowerCase()) ||
      a.asset.toLowerCase().includes(searchQuery.toLowerCase())
  );

  return (
    <div className="flex bg-[#e8eceb] text-[#253835] font-sans antialiased min-h-screen">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-4 focus:left-4 focus:z-[100] focus:bg-[#334d4a] focus:text-white focus:px-4 focus:py-2 focus:rounded-full focus:text-xs focus:font-bold focus:shadow-lg"
      >
        Skip to main content
      </a>

      {/* Sidebar Navigation */}
      <Sidebar
        activeTab={activeTab}
        onTabChange={handleTabChange}
        onOpenRoleModal={() => setIsProfileModalOpen(true)}
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
      />

      {/* Main Content Area */}
      <main id="main-content" tabIndex={-1} className="flex-1 p-4 sm:p-8 md:p-10 max-w-[1600px] w-full mx-auto overflow-x-hidden outline-none">
        <TopHeader
          activeTab={activeTab}
          searchQuery={searchQuery}
          onSearchChange={setSearchQuery}
          connectionState={globalConnectionState}
          isStale={globalIsStale}
          dataSourceMode={isSimulating ? 'simulated' : supabase && user ? 'live' : 'demo'}
          notifications={notificationsStream.notifications}
          onMarkNotificationRead={notificationsStream.markNotificationRead}
          onOpenMobileMenu={() => setMobileNavOpen(true)}
        />

        {(activeTab === 'overview' || activeTab === 'alerts' || activeTab === 'rules') && (
          <div className="mb-4">
            <RealtimeStatusBanner
              connectionState={globalConnectionState}
              error={globalError}
              stale={globalIsStale}
              lastSyncedAt={globalLastSynced}
              onRetry={handleGlobalRetry}
              sourceName="SOC Telemetry"
            />
          </div>
        )}

        {/* Tab View Switching */}
        {activeTab === 'overview' && (
          <OverviewView
            metrics={socMetrics}
            serviceHealth={serviceHealth}
            networkEvents={networkEvents}
            eventsLoading={metricsStream.loading}
            eventsConnectionState={metricsStream.connectionState}
            eventsError={metricsStream.error}
            eventsStale={metricsStream.stale}
            onViewAllTraffic={() => handleTabChange('traffic')}
            threatVector={threatVector}
            onIsolateVector={handleIsolateVector}
            threatLoading={threatStream.loading}
            threatConnectionState={threatStream.connectionState}
            threatError={threatStream.error}
            threatStale={threatStream.stale}
            anomalies={filteredAnomalies}
            onReviewAnomaly={handleReviewAnomaly}
            onAnalyzePayload={handleAnalyzePayload}
            onTransitionStatus={(alertId, newStatus, reason) =>
              alertsStream.transitionAlertStatus({
                alertId,
                newStatus,
                reason,
                actor: { role, email: profile?.email, name: profile?.name },
              })
            }
            onReloadAlerts={alertsStream.reload}
            onTriggerToast={triggerToast}
            alertsLoading={alertsStream.loading}
            alertsConnectionState={alertsStream.connectionState}
            alertsError={alertsStream.error}
            alertsStale={alertsStream.stale}
            chatMessages={chatMessages}
            onSendMessage={handleSendMessage}
            isCopilotLoading={isCopilotLoading}
            overallConnectionState={globalConnectionState}
            onInspectEntity={setInspectedEntity}
          />
        )}

        <Suspense
          fallback={
            <div className="py-16 text-center text-xs font-bold text-[#6c8582]">
              Loading module...
            </div>
          }
        >
          {activeTab === 'incidents' && (
            <IncidentsView
              onTriggerToast={triggerToast}
              onInspectEntity={setInspectedEntity}
            />
          )}

          {activeTab === 'traffic' && <LiveTrafficView onInspectEntity={setInspectedEntity} />}

          {activeTab === 'threats' && <ThreatIntelView onInspectEntity={setInspectedEntity} />}

          {activeTab === 'alerts' && (
            <AlertsConsoleView
              onTriggerToast={triggerToast}
              onInspectEntity={setInspectedEntity}
              searchQuery={searchQuery}
            />
          )}

          {activeTab === 'rules' && (
            <RulesEngineView
              rules={rules}
              onToggleRule={handleToggleRule}
              onAddRule={handleAddRule}
              onUpdateRule={updateRule}
              onDeleteRule={deleteRule}
              onReorderRule={reorderRule}
            />
          )}

          {activeTab === 'sensors' && <SensorsView onTriggerToast={triggerToast} />}

          {activeTab === 'assets' && <AssetsView onTriggerToast={triggerToast} />}

          {activeTab === 'mlops' && <MlOpsView onTriggerToast={triggerToast} />}

          {activeTab === 'replay' && (
            <AttackReplayView onInspectEntity={setInspectedEntity} />
          )}

          {activeTab === 'audit' && <AuditLogsView />}

          {activeTab === 'reports' && (
            <ReportsView
              metrics={socMetrics}
              anomalies={anomalies}
              incidents={notificationsStream.incidents}
              trafficAnalytics={trafficAnalytics}
              serviceHealth={serviceHealth}
            />
          )}
        </Suspense>
      </main>

      {/* Login & Sign Up Modal */}
      {isLoginModalOpen && (
        <LoginFormModal
          onClose={() => setIsLoginModalOpen(false)}
          onTriggerToast={triggerToast}
        />
      )}

      {/* User Profile & Role Permissions Modal */}
      {isProfileModalOpen && (
        <UserProfileModal
          onClose={() => setIsProfileModalOpen(false)}
          onTriggerToast={triggerToast}
        />
      )}

      {/* Cross-Entity IP / Host Dossier Drawer */}
      <EntityDossierDrawer
        target={inspectedEntity}
        onClose={() => setInspectedEntity(null)}
        onTriggerToast={triggerToast}
      />

      {/* Bottom Floating Toast */}
      <Toast message={toastMessage} />
    </div>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <TimezoneProvider>
        <CyberOrbitApp />
      </TimezoneProvider>
    </AuthProvider>
  );
}
