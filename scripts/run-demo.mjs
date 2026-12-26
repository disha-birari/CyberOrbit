#!/usr/bin/env node
/**
 * CyberOrbit One-Command Demo
 * Loads sample telemetry data and replays a 4-stage kill-chain attack
 * against the CyberOrbit API, printing the live accuracy report.
 *
 * Usage:
 *   npm run demo
 *   CYBERORBIT_URL=http://127.0.0.1:3000 npm run demo
 */

import { spawn } from 'node:child_process';

export const SAMPLE_BASELINE_EVENTS = [
  {
    id: 'demo-ev-1',
    timestamp: new Date(Date.now() - 120_000).toISOString(),
    source_ip: '10.0.1.25',
    destination_ip: '8.8.8.8',
    destination_port: 53,
    protocol: 'UDP',
    event_type: 'dns',
    bytes_in: 120,
    bytes_out: 240,
    application: 'DNS A api.github.com',
    source: 'zeek',
  },
  {
    id: 'demo-ev-2',
    timestamp: new Date(Date.now() - 90_000).toISOString(),
    source_ip: '10.0.1.30',
    destination_ip: '10.0.2.10',
    destination_port: 443,
    protocol: 'TCP',
    event_type: 'tls',
    bytes_in: 4200,
    bytes_out: 1800,
    application: 'TLS SNI: internal-api.cyberorbit.local',
    source: 'suricata',
  },
];

export async function runDemoSequence(baseUrl) {
  const headers = { 'Content-Type': 'application/json' };

  // 1. Load baseline sample telemetry
  const baselineRes = await fetch(`${baseUrl}/api/ingest/telemetry`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ network_events: SAMPLE_BASELINE_EVENTS }),
  });
  const baselineBody = await baselineRes.json().catch(() => ({}));

  // 2. Generate 4-stage kill-chain attack campaign
  const simRes = await fetch(`${baseUrl}/api/simulate-attack`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ mode: 'kill_chain' }),
  });
  if (simRes.status === 401) {
    throw new Error('The running server requires login. Stop it and run "npm run demo" again.');
  }
  const campaign = await simRes.json();
  const stages = Array.isArray(campaign.stages) ? campaign.stages : [];

  // 3. Replay each attack stage into telemetry ingestion
  const replayedAlerts = stages.map((s, idx) => ({
    id: `demo-atk-${idx + 1}`,
    severity: s.anomaly?.severity || 'HIGH',
    event: s.anomaly?.event || s.scenarioName,
    ip: s.anomaly?.ip || campaign.attacker_ip || '198.51.100.42',
    asset: s.anomaly?.asset || 'edge-api-01',
    payload_snippet: s.anomaly?.payloadSnippet || '',
    confidence: s.anomaly?.confidence || 90,
    rule_id: s.mitre_id || `STAGE-${s.stage}`,
    source: 'demo-replay',
    timestamp: new Date(Date.now() - (stages.length - idx) * 1000).toISOString(),
  }));

  const atkRes = await fetch(`${baseUrl}/api/ingest/telemetry`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ alerts: replayedAlerts }),
  });
  const atkBody = await atkRes.json().catch(() => ({}));

  // 4. Evaluate accuracy report against the demo's baseline + replayed attack events
  const demoEvalLogs = [
    ...SAMPLE_BASELINE_EVENTS.map((ev) => ({
      id: ev.id,
      label: 0,
      source_ip: ev.source_ip,
      destination_ip: ev.destination_ip,
      destination_port: ev.destination_port,
      protocol: ev.protocol,
      event_type: ev.event_type,
      query: ev.application,
    })),
    ...replayedAlerts.map((alt) => ({
      id: alt.id,
      label: 1,
      source_ip: alt.ip,
      event_type: alt.event,
      payload: alt.payload_snippet,
    })),
  ];

  const evalRes = await fetch(`${baseUrl}/api/eval/run`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ logs: demoEvalLogs, dataset: 'demo_kill_chain_replay' }),
  });
  const evalBody = await evalRes.json().catch(() => ({}));

  return {
    baselineIngested: baselineBody.ingested || { network_events: 0 },
    campaignId: campaign.campaign_id,
    stagesReplayed: replayedAlerts.length,
    alertsIngested: atkBody.ingested || { alerts: 0 },
    accuracyReport: evalBody.accuracy_report || null,
  };
}

async function waitForHealth(baseUrl, timeoutMs = 20_000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const r = await fetch(`${baseUrl}/healthz`);
      if (r.ok) return true;
    } catch {
      // Retry
    }
    await new Promise((r) => setTimeout(r, 400));
  }
  return false;
}

async function main() {
  const targetUrl = (process.env.CYBERORBIT_URL || 'http://127.0.0.1:3000').replace(/\/$/, '');
  let serverProc = null;

  const alreadyUp = await waitForHealth(targetUrl, 1000);
  if (!alreadyUp) {
    console.log('[Demo] Starting local CyberOrbit server in demo mode...');
    serverProc = spawn(process.platform === 'win32' ? 'npx.cmd' : 'npx', ['tsx', 'server.ts'], {
      stdio: 'ignore',
      shell: process.platform === 'win32',
      env: {
        ...process.env,
        REQUIRE_API_AUTH: 'false',
        ALLOW_UNAUTH_LOCAL_DEV: 'true',
        HOST: '127.0.0.1',
      },
    });
    const ready = await waitForHealth(targetUrl, 25_000);
    if (!ready) {
      serverProc.kill();
      console.error('[Demo] Server failed to become healthy within 25s.');
      process.exit(1);
    }
  }

  try {
    console.log(`[Demo] Loading sample data & replaying 4-stage attack against ${targetUrl}...`);
    const summary = await runDemoSequence(targetUrl);
    console.log('[Demo] Complete!');
    console.log(`  - Campaign ID:      ${summary.campaignId}`);
    console.log(`  - Baseline Events:  ${summary.baselineIngested.network_events ?? 0}`);
    console.log(`  - Attack Stages:    ${summary.stagesReplayed}`);
    if (summary.accuracyReport) {
      const r = summary.accuracyReport;
      console.log(
        `  - Accuracy Report:  Caught=${r.attacks_caught} | Missed=${r.attacks_missed} | False Alarms=${r.false_alarms} | Accuracy=${Math.round(r.accuracy * 100)}%`
      );
    }
    console.log(`  - Dashboard URL:    ${targetUrl}`);
  } finally {
    if (serverProc) {
      serverProc.kill();
    }
  }
}

if (import.meta.url === `file://${process.argv[1]?.replace(/\\/g, '/')}` || process.argv[1]?.endsWith('run-demo.mjs')) {
  main().catch((err) => {
    console.error('[Demo] Failed:', err);
    process.exit(1);
  });
}
