import test from 'node:test';
import assert from 'node:assert/strict';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  buildReplayTimeline,
  classifyMitreStage,
  fetchAttackReplayDataset,
} from '../attackReplay';
import {
  aggregateEntityDossier,
  fetchEntityDossier,
} from '../entityDossier';
import { AuthProvider } from '../../context/AuthContext';
import { EntityDossierDrawer } from '../../components/EntityDossierDrawer';
import { AttackReplayView } from '../../views/AttackReplayView';
import { NetworkEvent } from '../../types/network';
import { SupabaseClientLike } from '../realtimeStream';

test('1. Classifies MITRE ATT&CK stages and sorts chronological replay across all 4 tables', () => {
  const networkEvents: NetworkEvent[] = [
    {
      id: 'ne-1',
      timestamp: '2026-10-30T10:00:05Z',
      source_ip: '203.0.113.50',
      source_port: 44100,
      destination_ip: '10.0.0.10',
      destination_port: 53,
      protocol: 'UDP',
      event_type: 'dns',
      bytes_in: 120,
      bytes_out: 240,
      packets_in: 1,
      packets_out: 1,
      duration: 0.1,
      application: 'DNS A recon.internal',
      source: 'suricata',
      raw_event: null,
      created_at: '2026-10-30T10:00:05Z',
    },
  ];

  const alerts = [
    {
      id: 'al-1',
      severity: 'CRITICAL',
      event: 'ET EXPLOIT SQL Injection Attempt',
      ip: '203.0.113.50',
      dest_ip: '10.0.0.10',
      asset: 'auth-gateway-01',
      rule_id: 'RL-1001',
      attack_vector: 'SQL Injection',
      detected_at: '2026-10-30T10:00:12Z',
      status: 'CONFIRMED',
    },
  ];

  const statusHistory = [
    {
      id: 'hist-1',
      alert_id: 'al-1',
      previous_status: 'UNREVIEWED',
      new_status: 'CONFIRMED',
      changed_by: 'alex@cyberorbit.sec',
      reason: 'Verified payload',
      created_at: '2026-10-30T10:00:25Z',
    },
  ];

  const responseActions = [
    {
      id: 'act-1',
      action: 'BLOCK_IP',
      target: '203.0.113.50',
      status: 'SIMULATED',
      approved_by: 'sarah.chen@cyberorbit.sec',
      timestamp: '2026-10-30T10:00:40Z',
    },
  ];

  const dataset = buildReplayTimeline({
    networkEvents,
    alerts,
    statusHistory,
    responseActions,
    targetLabel: 'inc-1 · SQLi',
    sourceIp: '203.0.113.50',
    targetAsset: 'auth-gateway-01',
    windowStartIso: '2026-10-30T10:00:00Z',
    windowEndIso: '2026-10-30T10:01:00Z',
  });

  assert.equal(dataset.events.length, 4);
  assert.equal(dataset.events[0].sourceTable, 'network_events');
  assert.equal(dataset.events[0].stage, 'RECONNAISSANCE');
  assert.equal(dataset.events[0].offsetSeconds, 0);

  assert.equal(dataset.events[1].sourceTable, 'alerts');
  assert.equal(dataset.events[1].stage, 'EXECUTION');
  assert.equal(dataset.events[1].offsetSeconds, 7);

  assert.equal(dataset.events[2].sourceTable, 'alert_status_history');
  assert.equal(dataset.events[2].stage, 'DETECTION_TRIAGE');

  assert.equal(dataset.events[3].sourceTable, 'response_actions');
  assert.equal(dataset.events[3].stage, 'CONTAINMENT');
  assert.equal(dataset.events[3].offsetSeconds, 35);
  assert.equal(dataset.durationSeconds, 35);
  assert.deepEqual(dataset.stagesObserved, [
    'RECONNAISSANCE',
    'EXECUTION',
    'DETECTION_TRIAGE',
    'CONTAINMENT',
  ]);

  assert.equal(classifyMitreStage('response_actions', {}), 'CONTAINMENT');
});

test('2. Aggregates Entity Dossier flow volume, triggered rules, and real threat intel without faking scores', () => {
  const dossier = aggregateEntityDossier({
    target: '198.51.100.77',
    events: [
      {
        id: 'ev-1',
        timestamp: '2026-10-30T10:00:00Z',
        source_ip: '198.51.100.77',
        source_port: 50001,
        destination_ip: '10.0.0.5',
        destination_port: 443,
        protocol: 'TCP',
        event_type: 'flow',
        bytes_in: 1024,
        bytes_out: 2048,
        packets_in: 10,
        packets_out: 12,
        duration: 1.5,
        application: 'tls',
        source: 'suricata',
        raw_event: null,
        created_at: '2026-10-30T10:00:00Z',
      },
    ],
    alerts: [
      {
        id: 'a-1',
        severity: 'CRITICAL',
        event: 'SQL Injection',
        ip: '198.51.100.77',
        asset: 'auth-gateway-01',
        timestamp: '2026-10-30T10:00:01Z',
        status: 'UNREVIEWED',
        confidence: 95,
        payloadSnippet: "' OR 1=1",
        geoOrigin: 'UNKNOWN',
        ruleId: 'RL-1001',
        ruleName: 'SQL Injection Guard',
      },
      {
        id: 'a-2',
        severity: 'HIGH',
        event: 'SQL Injection',
        ip: '198.51.100.77',
        asset: 'auth-gateway-01',
        timestamp: '2026-10-30T10:00:02Z',
        status: 'UNREVIEWED',
        confidence: 90,
        payloadSnippet: 'UNION SELECT',
        geoOrigin: 'UNKNOWN',
        ruleId: 'RL-1001',
        ruleName: 'SQL Injection Guard',
      },
    ],
    threatIndicators: [],
    responseActions: [],
  });

  assert.equal(dossier.flowCount, 1);
  assert.equal(dossier.bytesIn, 1024);
  assert.equal(dossier.bytesOut, 2048);
  assert.equal(dossier.packetsIn, 10);
  assert.equal(dossier.packetsOut, 12);
  assert.deepEqual(dossier.protocols, ['TCP']);
  assert.deepEqual(dossier.destinationPorts, [443]);
  assert.equal(dossier.triggeredRules.length, 1);
  assert.equal(dossier.triggeredRules[0].count, 2);
  assert.equal(dossier.triggeredRules[0].maxSeverity, 'CRITICAL');
  // Never fabricates a threat intel score when threat_indicators is empty
  assert.equal(dossier.highestThreatScore, null);
});

test('3. Handles offline Supabase cleanly in fetchAttackReplayDataset, fetchEntityDossier, and UI components', async () => {
  const replay = await fetchAttackReplayDataset({ client: null });
  assert.equal(replay.events.length, 0);
  assert.match(replay.errors[0], /offline/i);

  const dossier = await fetchEntityDossier({ client: null, target: '203.0.113.1' });
  assert.equal(dossier.flowCount, 0);
  assert.match(dossier.errors[0], /offline/i);

  const mockClient: SupabaseClientLike = {
    from: () => ({
      select: () => ({
        eq: () => ({ order: () => ({ limit: () => Promise.resolve({ data: [], error: null }) }) }),
        or: () => ({ order: () => ({ limit: () => Promise.resolve({ data: [], error: null }) }) }),
        order: () => ({
          range: () => Promise.resolve({ data: [], error: null, count: 0 }),
        }),
      }),
    }),
    channel: () => ({
      on() {
        return this;
      },
      subscribe() {
        return this;
      },
    }),
    removeChannel: () => Promise.resolve('ok'),
  };

  const dossierHtml = renderToStaticMarkup(
    React.createElement(
      AuthProvider,
      null,
      React.createElement(EntityDossierDrawer, {
        target: '203.0.113.99',
        onClose: () => {},
        onTriggerToast: () => {},
        client: mockClient,
      })
    )
  );
  assert.match(dossierHtml, /203\.0\.113\.99/);
  assert.match(dossierHtml, /CROSS-ENTITY IP \/ HOST DOSSIER/);

  const replayHtml = renderToStaticMarkup(
    React.createElement(
      AuthProvider,
      null,
      React.createElement(AttackReplayView, { client: mockClient })
    )
  );
  assert.match(replayHtml, /Loading persisted incidents and alerts/);
});
