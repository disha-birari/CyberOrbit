import test from 'node:test';
import assert from 'node:assert/strict';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { groupAlertsIntoIncidentQueue, groupRepeatedAlerts } from '../incidentQueue';
import { AlertsConsoleView } from '../../views/AlertsConsoleView';
import { AuthProvider } from '../../context/AuthContext';
import { AnomalyEvent } from '../../types';

test('1. groupAlertsIntoIncidentQueue groups alerts by entity and 15m time window and ranks by priority', () => {
  const alerts: AnomalyEvent[] = [
    {
      id: 'al-1',
      severity: 'HIGH',
      event: 'SSH Brute Force',
      ip: '203.0.113.10',
      asset: 'auth-gw-01',
      timestamp: '2026-10-30T01:02:00Z',
      status: 'UNREVIEWED',
      confidence: 88,
      payloadSnippet: 'Failed password for root',
      geoOrigin: 'UNKNOWN',
      triage_debate: {
        prosecutor: { malicious_case: 'SSH brute force', mitre_ttps: ['T1110'], prosecutor_confidence: 90 },
        defender: { benign_case: 'Admin typo', false_positive_signals: [], defender_confidence: 15 },
        arbiter: {
          final_verdict: 'ESCALATE',
          calibrated_confidence: 0.91,
          uncertainty_score: 0.1,
          disagreement: false,
          auditable_rationale: 'Corroborated by 2 events',
        },
        claims: [],
        verified_claims: [
          {
            text: 'Multiple failed SSH logins from 203.0.113.10',
            eventIds: ['al-1', 'al-2'],
            verified: true,
            reason: 'Verified against 2 tenant event record(s).',
            resolvedEventIds: ['al-1', 'al-2'],
          },
        ],
        unverified_claims: [
          {
            text: 'Unverified pivot to 10.9.9.9',
            eventIds: ['ev-missing'],
            verified: false,
            reason: 'Unresolved event ID',
            resolvedEventIds: [],
          },
        ],
        verification_rate: 0.5,
      } as any,
    },
    {
      id: 'al-2',
      severity: 'CRITICAL',
      event: 'SSH Root Login Attempt',
      ip: '203.0.113.10',
      asset: 'auth-gw-01',
      timestamp: '2026-10-30T01:05:00Z',
      status: 'UNREVIEWED',
      confidence: 94,
      payloadSnippet: 'root auth attempt',
      geoOrigin: 'UNKNOWN',
    },
    {
      id: 'al-3',
      severity: 'LOW',
      event: 'DNS NXDOMAIN Spike',
      ip: '198.51.100.77',
      asset: 'dns-01',
      timestamp: '2026-10-30T01:40:00Z',
      status: 'UNREVIEWED',
      confidence: 65,
      payloadSnippet: 'nxdomain',
      geoOrigin: 'UNKNOWN',
    },
  ];

  const queue = groupAlertsIntoIncidentQueue(alerts, 15);
  assert.equal(queue.length, 2);

  // Top ranked group is CRITICAL 203.0.113.10 with 2 grouped alerts
  assert.equal(queue[0].entity, '203.0.113.10');
  assert.equal(queue[0].alertCount, 2);
  assert.equal(queue[0].severity, 'CRITICAL');
  assert.equal(queue[0].verdictCard.verdict, 'ESCALATE');
  assert.equal(queue[0].verdictCard.confidencePct, 91);
  assert.equal(queue[0].verdictCard.verifiedEvidence.length, 1);
  assert.equal(queue[0].verdictCard.unverifiedClaims.length, 1);
});

test('2. AlertsConsoleView renders Incident Queue toggle and controls cleanly', () => {
  const html = renderToStaticMarkup(
    React.createElement(
      AuthProvider,
      null,
      React.createElement(AlertsConsoleView, {
        onTriggerToast: () => {},
        client: null,
      })
    )
  );
  assert.match(html, /Incident Queue/);
  assert.match(html, /Raw Alerts/);
  assert.match(html, /Alerts Management Console/);
});

test('3. groupRepeatedAlerts collapses identical repeated events into one row with count', () => {
  const repeated: AnomalyEvent[] = [
    {
      id: 'rep-1',
      severity: 'HIGH',
      event: 'SSH Brute Force',
      ip: '198.51.100.20',
      asset: 'bastion-01',
      timestamp: '2026-12-25T10:00:00Z',
      status: 'UNREVIEWED',
      confidence: 88,
      payloadSnippet: 'Failed password',
      geoOrigin: 'UNKNOWN',
      ruleId: 'SIGMA-SSH-01',
    },
    {
      id: 'rep-2',
      severity: 'HIGH',
      event: 'SSH Brute Force',
      ip: '198.51.100.20',
      asset: 'bastion-01',
      timestamp: '2026-12-25T10:01:00Z',
      status: 'UNREVIEWED',
      confidence: 90,
      payloadSnippet: 'Failed password',
      geoOrigin: 'UNKNOWN',
      ruleId: 'SIGMA-SSH-01',
    },
    {
      id: 'uniq-1',
      severity: 'MEDIUM',
      event: 'DNS Tunneling',
      ip: '10.0.0.8',
      asset: 'dns-01',
      timestamp: '2026-12-25T10:02:00Z',
      status: 'UNREVIEWED',
      confidence: 75,
      payloadSnippet: 'nxdomain',
      geoOrigin: 'UNKNOWN',
    },
  ];

  const grouped = groupRepeatedAlerts(repeated);
  assert.equal(grouped.length, 2);
  assert.equal(grouped[0].count, 2);
  assert.equal(grouped[0].representative.id, 'rep-2');
  assert.deepEqual(grouped[0].alertIds, ['rep-2', 'rep-1']);
  assert.equal(grouped[1].count, 1);
});
