import test from 'node:test';
import assert from 'node:assert/strict';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  buildTrafficSeries,
  computeSocMetrics,
  evaluateServiceHealth,
  formatDurationSeconds,
  getAccessibleSeverityMeta,
} from '../socMetrics';
import { computeTrafficAnalytics } from '../trafficAnalytics';
import { MetricsBar } from '../../components/MetricsBar';
import { ServiceHealthStrip } from '../../components/ServiceHealthStrip';
import { TrafficVelocityCard } from '../../components/TrafficVelocityCard';
import { ThreatVectorRadar } from '../../components/ThreatVectorRadar';
import { PriorityTriageStream } from '../../components/PriorityTriageStream';
import { LiveEventPreviewCard } from '../../components/LiveEventPreviewCard';
import { ReportsView } from '../../views/ReportsView';
import { AuthProvider } from '../../context/AuthContext';
import { AnomalyEvent, CyberIncident } from '../../types';
import { NetworkEvent, TrafficMetric } from '../../types/network';

const BASE_NOW = Date.parse('2026-10-30T01:30:00Z');

test('1. Connected database with empty telemetry never reports an active collector', () => {
  const health = evaluateServiceHealth({
    connectionState: 'connected',
    error: null,
    networkEvents: [],
    trafficMetrics: [],
    alerts: [],
    nowMs: BASE_NOW,
  });

  assert.equal(health.database, 'CONNECTED');
  assert.equal(health.realtime, 'SUBSCRIBED');
  assert.equal(health.collector, 'NO_TELEMETRY');
  assert.equal(health.freshness, 'NONE');
  assert.equal(health.latestEventTimestamp, null);

  const series = buildTrafficSeries({
    trafficMetrics: [],
    networkEvents: [],
    alerts: [],
  });
  assert.equal(series.source, 'none');
  assert.equal(series.points.length, 0);

  const metrics = computeSocMetrics({
    networkEvents: [],
    totalPersistedEvents: 0,
    trafficMetrics: [],
    alerts: [],
    trafficSeries: series.points,
    nowMs: BASE_NOW,
  });
  assert.equal(metrics.rollingEventsPerSecond, 0);
  assert.equal(metrics.openAlertsCount, 0);
  assert.equal(metrics.latestThroughputGbps, null);
  assert.equal(metrics.activeFlows, null);
  assert.equal(metrics.latestEventTimestamp, null);
});

test('2. Calculates rolling EPS, windowed counts, and real delta percentages from persisted records', () => {
  const networkEvents: NetworkEvent[] = [
    {
      id: 'ev-1',
      timestamp: '2026-10-30T01:29:50Z', // 10s ago (inside 60s & 15m)
      source_ip: '198.51.100.10',
      source_port: 51234,
      destination_ip: '10.0.0.5',
      destination_port: 443,
      protocol: 'TCP',
      event_type: 'flow',
      bytes_in: 4000,
      bytes_out: 2000,
      packets_in: 10,
      packets_out: 8,
      duration: 1.2,
      application: 'HTTPS',
      source: 'suricata',
      raw_event: null,
      created_at: '2026-10-30T01:29:50Z',
    },
    {
      id: 'ev-2',
      timestamp: '2026-10-30T01:29:30Z', // 30s ago (inside 60s & 15m)
      source_ip: '198.51.100.11',
      source_port: 51235,
      destination_ip: '10.0.0.5',
      destination_port: 80,
      protocol: 'TCP',
      event_type: 'http',
      bytes_in: 1000,
      bytes_out: 500,
      packets_in: 4,
      packets_out: 3,
      duration: 0.4,
      application: 'GET /',
      source: 'suricata',
      raw_event: null,
      created_at: '2026-10-30T01:29:30Z',
    },
    {
      id: 'ev-3',
      timestamp: '2026-10-30T01:20:00Z', // 10m ago (outside 60s, inside 15m)
      source_ip: '198.51.100.12',
      source_port: 51236,
      destination_ip: '10.0.0.8',
      destination_port: 53,
      protocol: 'UDP',
      event_type: 'dns',
      bytes_in: 200,
      bytes_out: 300,
      packets_in: 1,
      packets_out: 1,
      duration: 0.1,
      application: 'DNS A',
      source: 'suricata',
      raw_event: null,
      created_at: '2026-10-30T01:20:00Z',
    },
  ];

  const trafficMetrics: TrafficMetric[] = [
    {
      id: 'tm-1',
      timestamp: '2026-10-30T01:28:00Z',
      throughput_mbps: 1000,
      packets_per_second: 500,
      active_connections: 100,
      inbound_bytes: 100000,
      outbound_bytes: 50000,
      inbound_packets: 200,
      outbound_packets: 100,
      threat_count: 1,
      source: 'suricata',
      created_at: '2026-10-30T01:28:00Z',
    },
    {
      id: 'tm-2',
      timestamp: '2026-10-30T01:29:00Z',
      throughput_mbps: 1500,
      packets_per_second: 750,
      active_connections: 150,
      inbound_bytes: 150000,
      outbound_bytes: 75000,
      inbound_packets: 300,
      outbound_packets: 150,
      threat_count: 2,
      source: 'suricata',
      created_at: '2026-10-30T01:29:00Z',
    },
  ];

  const alerts: AnomalyEvent[] = [
    {
      id: 'al-1',
      severity: 'CRITICAL',
      event: 'SYN Flood',
      ip: '198.51.100.10',
      asset: 'auth-gateway-01',
      timestamp: '2026-10-30T01:29:40Z',
      status: 'UNREVIEWED',
      confidence: 95,
      payloadSnippet: 'SYN burst',
      geoOrigin: 'UNKNOWN',
    },
    {
      id: 'al-2',
      severity: 'HIGH',
      event: 'Port Scan',
      ip: '198.51.100.11',
      asset: 'edge-api-01',
      timestamp: '2026-10-30T00:10:00Z', // outside 60m window, still open
      status: 'CONFIRMED',
      confidence: 88,
      payloadSnippet: 'Ports probed',
      geoOrigin: 'UNKNOWN',
    },
    {
      id: 'al-3',
      severity: 'LOW',
      event: 'Resolved Notice',
      ip: '10.0.0.2',
      asset: 'web-01',
      timestamp: '2026-10-30T01:15:00Z',
      status: 'MITIGATED',
      confidence: 70,
      payloadSnippet: 'Cleared',
      geoOrigin: 'LOCAL',
    },
  ];

  const health = evaluateServiceHealth({
    connectionState: 'connected',
    error: null,
    networkEvents,
    trafficMetrics,
    alerts,
    nowMs: BASE_NOW,
  });
  assert.equal(health.collector, 'ACTIVE');
  assert.equal(health.freshness, 'LIVE');
  assert.equal(health.latestEventAgeSeconds, 10);
  assert.equal(health.latestCollectorSource, 'suricata');

  const series = buildTrafficSeries({ trafficMetrics, networkEvents, alerts, maxPoints: 12 });
  assert.equal(series.source, 'traffic_metrics');
  assert.equal(series.points.length, 2);
  assert.equal(series.points[0].throughputGbps, 1);
  assert.equal(series.points[1].throughputGbps, 1.5);

  const metrics = computeSocMetrics({
    networkEvents,
    totalPersistedEvents: 3,
    trafficMetrics,
    alerts,
    trafficSeries: series.points,
    nowMs: BASE_NOW,
  });

  // 2 events in last 60s -> 2 / 60 = 0.03
  assert.equal(metrics.eventsInRollingWindow, 2);
  assert.equal(metrics.rollingEventsPerSecond, 0.03);
  assert.equal(metrics.eventsInWindow, 3);
  assert.equal(metrics.openAlertsCount, 2);
  assert.equal(metrics.openAlertsInWindow, 1);
  assert.equal(metrics.criticalOpenAlerts, 1);
  assert.equal(metrics.highOpenAlerts, 1);
  assert.equal(metrics.mitigatedAlertsCount, 1);
  assert.equal(metrics.latestThroughputGbps, 1.5);
  assert.equal(metrics.throughputDeltaPct, 50);
  assert.equal(metrics.activeFlows, 150);
});

test('3. Aggregates 1-minute traffic buckets from network_events when traffic_metrics is empty', () => {
  const networkEvents: NetworkEvent[] = [
    {
      id: 'ev-a',
      timestamp: '2026-10-30T01:28:10Z',
      source_ip: '10.0.0.1',
      source_port: 1234,
      destination_ip: '10.0.0.2',
      destination_port: 443,
      protocol: 'TCP',
      event_type: 'flow',
      bytes_in: 6000000,
      bytes_out: 1500000,
      packets_in: 100,
      packets_out: 50,
      duration: 2,
      application: 'TLS',
      source: 'suricata',
      raw_event: null,
      created_at: '2026-10-30T01:28:10Z',
    },
    {
      id: 'ev-b',
      timestamp: '2026-10-30T01:29:15Z',
      source_ip: '10.0.0.3',
      source_port: 5555,
      destination_ip: '10.0.0.2',
      destination_port: 80,
      protocol: 'TCP',
      event_type: 'alert',
      bytes_in: 15000000,
      bytes_out: 0,
      packets_in: 200,
      packets_out: 0,
      duration: 1,
      application: 'HTTP',
      source: 'suricata',
      raw_event: null,
      created_at: '2026-10-30T01:29:15Z',
    },
  ];

  const series = buildTrafficSeries({
    trafficMetrics: [],
    networkEvents,
    alerts: [],
    maxPoints: 12,
  });

  assert.equal(series.source, 'network_events_aggregated');
  assert.equal(series.points.length, 2);
  assert.equal(series.points[0].activeFlows, 1);
  assert.equal(series.points[1].threatRequests, 1);
  assert.ok(series.points[1].throughputGbps > 0);
});

test('4. Dashboard components render explicit empty states and never fabricate numbers', () => {
  const emptyHealth = evaluateServiceHealth({
    connectionState: 'connected',
    error: null,
    networkEvents: [],
    trafficMetrics: [],
    alerts: [],
    nowMs: BASE_NOW,
  });
  const emptyMetrics = computeSocMetrics({
    networkEvents: [],
    totalPersistedEvents: 0,
    trafficMetrics: [],
    alerts: [],
    trafficSeries: [],
    nowMs: BASE_NOW,
  });

  const html = renderToStaticMarkup(
    React.createElement(
      AuthProvider,
      null,
      React.createElement(
        'div',
        null,
        React.createElement(ServiceHealthStrip, { health: emptyHealth }),
        React.createElement(MetricsBar, {
          metrics: emptyMetrics,
          serviceHealth: emptyHealth,
          connectionState: 'connected',
        }),
        React.createElement(TrafficVelocityCard, {
          analytics: computeTrafficAnalytics({
            range: '1h',
            trafficMetrics: [],
            networkEvents: [],
            alerts: [],
            nowMs: BASE_NOW,
          }),
          onRangeChange: () => {},
          onAnchorChange: () => {},
          onToggleLive: () => {},
          isLive: true,
          connectionState: 'connected',
        }),
        React.createElement(ThreatVectorRadar, {
          vector: null,
          onIsolateVector: () => {},
          connectionState: 'connected',
        }),
        React.createElement(LiveEventPreviewCard, {
          events: [],
          loading: false,
          connectionState: 'connected',
          error: null,
          stale: false,
          onViewAll: () => {},
        }),
        React.createElement(PriorityTriageStream, {
          anomalies: [],
          onReviewAnomaly: () => {},
          onAnalyzePayload: () => {},
          connectionState: 'connected',
        })
      )
    )
  );

  assert.match(html, /NO_TELEMETRY/);
  assert.match(html, /No Traffic Telemetry/);
  assert.match(html, /No Active Threat Vectors/);
  assert.match(html, /No Network Events Ingested/);
  assert.match(html, /No Alerts Recorded/);
  assert.doesNotMatch(html, /98\.2/);
  assert.doesNotMatch(html, /8\.3%/);
});

test('5. Dashboard components render explicit failed query & offline states without fallback data', () => {
  const errorHealth = evaluateServiceHealth({
    connectionState: 'error',
    error: 'permission denied for table alerts',
    networkEvents: [],
    trafficMetrics: [],
    alerts: [],
    nowMs: BASE_NOW,
  });
  const emptyMetrics = computeSocMetrics({
    networkEvents: [],
    totalPersistedEvents: null,
    trafficMetrics: [],
    alerts: [],
    trafficSeries: [],
    nowMs: BASE_NOW,
  });

  const errorHtml = renderToStaticMarkup(
    React.createElement(
      AuthProvider,
      null,
      React.createElement(
        'div',
        null,
        React.createElement(ServiceHealthStrip, { health: errorHealth }),
        React.createElement(MetricsBar, {
          metrics: emptyMetrics,
          serviceHealth: errorHealth,
          connectionState: 'error',
        }),
        React.createElement(TrafficVelocityCard, {
          analytics: computeTrafficAnalytics({
            range: '1h',
            trafficMetrics: [],
            networkEvents: [],
            alerts: [],
            nowMs: BASE_NOW,
          }),
          onRangeChange: () => {},
          onAnchorChange: () => {},
          onToggleLive: () => {},
          isLive: false,
          connectionState: 'error',
          error: 'permission denied for table traffic_metrics',
        }),
        React.createElement(ThreatVectorRadar, {
          vector: null,
          onIsolateVector: () => {},
          connectionState: 'error',
          error: 'permission denied for table threat_indicators',
        }),
        React.createElement(LiveEventPreviewCard, {
          events: [],
          loading: false,
          connectionState: 'error',
          error: 'permission denied for table network_events',
          stale: false,
          onViewAll: () => {},
        }),
        React.createElement(PriorityTriageStream, {
          anomalies: [],
          onReviewAnomaly: () => {},
          onAnalyzePayload: () => {},
          connectionState: 'error',
          error: 'permission denied for table alerts',
        })
      )
    )
  );

  assert.match(errorHtml, /QUERY_ERROR/);
  assert.match(errorHtml, /Traffic Query Error/);
  assert.match(errorHtml, /Threat Feed Query Error/);
  assert.match(errorHtml, /Failed to Query Network Events/);
  assert.match(errorHtml, /Failed to Query Alerts/);
  assert.match(errorHtml, /permission denied for table alerts/);

  // Accessible severity metadata check
  const crit = getAccessibleSeverityMeta('CRITICAL');
  assert.equal(crit.ariaLabel, 'Critical severity alert');
  assert.equal(crit.label, 'CRITICAL');

  // Verify ReportsView never renders fabricated legacy KPIs when empty
  const reportsHtml = renderToStaticMarkup(
    React.createElement(
      AuthProvider,
      null,
      React.createElement(ReportsView, {
        metrics: emptyMetrics,
        anomalies: [],
        serviceHealth: errorHealth,
      })
    )
  );
  assert.doesNotMatch(reportsHtml, /1\.84 Gbps/);
  assert.doesNotMatch(reportsHtml, /24 IPs/);
  assert.doesNotMatch(reportsHtml, /185\.220\.101\.42/);
  assert.match(reportsHtml, /No Confirmed or Mitigated Alerts Recorded Yet/);
});

test('6. Computes real database-backed Alerts/Incident, MTTD, and MTTR and renders them in MetricsBar', () => {
  // Empty DB returns null (never fabricated numbers)
  const empty = computeSocMetrics({
    networkEvents: [],
    trafficMetrics: [],
    alerts: [],
    incidents: [],
    trafficSeries: [],
    nowMs: BASE_NOW,
  });
  assert.equal(empty.alertsPerIncident, null);
  assert.equal(empty.mttdSeconds, null);
  assert.equal(empty.mttrSeconds, null);
  assert.equal(formatDurationSeconds(null), '—');

  const incidents: CyberIncident[] = [
    {
      id: 'inc-1',
      title: 'SSH Brute Force Campaign',
      severity: 'HIGH',
      status: 'RESOLVED',
      source_ip: '203.0.113.10',
      target_asset: 'auth-gw-01',
      attack_vector: 'Brute Force',
      confidence: 92,
      risk_score: 85,
      alert_count: 6,
      first_seen_at: '2026-10-30T01:00:00Z',
      last_seen_at: '2026-10-30T01:02:00Z',
      created_at: '2026-10-30T01:00:30Z', // 30s detection delay
      updated_at: '2026-10-30T01:05:00Z', // 300s (5m) resolution time from first_seen_at
    },
    {
      id: 'inc-2',
      title: 'Port Scan',
      severity: 'MEDIUM',
      status: 'OPEN',
      source_ip: '198.51.100.22',
      target_asset: 'edge-01',
      attack_vector: 'Recon',
      confidence: 78,
      risk_score: 60,
      alert_count: 4,
      first_seen_at: '2026-10-30T01:10:00Z',
      last_seen_at: '2026-10-30T01:10:20Z',
      created_at: '2026-10-30T01:10:10Z', // 10s detection delay
      updated_at: '2026-10-30T01:10:10Z',
    },
  ];

  const metrics = computeSocMetrics({
    networkEvents: [],
    trafficMetrics: [],
    alerts: [],
    incidents,
    trafficSeries: [],
    nowMs: BASE_NOW,
  });

  assert.equal(metrics.incidentCount, 2);
  assert.equal(metrics.alertsPerIncident, 5); // (6 + 4) / 2
  assert.equal(metrics.mttdSeconds, 20); // (30 + 10) / 2
  assert.equal(metrics.mttrSeconds, 300); // 5m
  assert.equal(metrics.resolvedIncidentsCount, 1);

  const health = evaluateServiceHealth({
    connectionState: 'connected',
    error: null,
    networkEvents: [],
    trafficMetrics: [],
    alerts: [],
    nowMs: BASE_NOW,
  });

  const barHtml = renderToStaticMarkup(
    React.createElement(MetricsBar, {
      metrics,
      serviceHealth: health,
      connectionState: 'connected',
    })
  );
  assert.match(barHtml, /Alerts \/ Incident/);
  assert.match(barHtml, /5\.00/);
  assert.match(barHtml, /MTTD/);
  assert.match(barHtml, /20s/);
  assert.match(barHtml, /MTTR/);
  assert.match(barHtml, /5m/);
});
