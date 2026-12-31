#!/usr/bin/env node
import http from 'node:http';
import https from 'node:https';
/**
 * CyberOrbit Pilot Health Checklist
 * Usage: node scripts/health-checklist.mjs [baseUrl]
 */
const baseUrl = (process.argv[2] || 'http://127.0.0.1:3000').replace(/\/+$/, '');
const grafanaUrl = process.env.GRAFANA_URL || 'http://127.0.0.1:3001';
const authToken = (process.env.CYBERORBIT_AUTH_TOKEN || '').trim();
const authHeaders = authToken ? { Authorization: `Bearer ${authToken}` } : {};

const results = [];

function record(status, name, detail) {
  results.push({ status, name, detail });
  const tag = status === 'PASS' ? '[PASS]' : status === 'WARN' ? '[WARN]' : '[FAIL]';
  console.log(`${tag} ${name} — ${detail}`);
}

async function runChecklist() {
  console.log(`CyberOrbit Health Checklist (${baseUrl})\n${'-'.repeat(56)}`);

  // 1. Web Liveness
  try {
    const res = await fetch(`${baseUrl}/healthz`);
    if (res.ok) record('PASS', 'Web API (/healthz)', `HTTP ${res.status}`);
    else record('FAIL', 'Web API (/healthz)', `HTTP ${res.status}`);
  } catch (err) {
    record('FAIL', 'Web API (/healthz)', err?.message || 'Unreachable');
  }

  // 2. Readiness (Redis, Worker Heartbeat, Supabase)
  try {
    const res = await fetch(`${baseUrl}/readyz`);
    const body = await res.json().catch(() => ({}));
    if (res.ok) {
      record('PASS', 'Pipeline Readiness (/readyz)', `status=${body.status || 'ready'}`);
    } else {
      record('WARN', 'Pipeline Readiness (/readyz)', `HTTP ${res.status}: ${JSON.stringify(body)}`);
    }
  } catch (err) {
    record('FAIL', 'Pipeline Readiness (/readyz)', err?.message || 'Unreachable');
  }

  // 3. SSE Alert Stream
  try {
    const sseResult = await new Promise((resolve) => {
      const target = new URL(`${baseUrl}/api/alerts/stream`);
      const lib = target.protocol === 'https:' ? https : http;
      const req = lib.get(target, { headers: authHeaders }, (res) => {
        const ct = String(res.headers['content-type'] || '');
        if (res.statusCode === 401 && !authToken) {
          res.destroy();
          return resolve({
            status: 'WARN',
            detail: 'HTTP 401 (auth required — pass CYBERORBIT_AUTH_TOKEN or set REQUIRE_API_AUTH=false for isolated local dev)',
          });
        }
        if (res.statusCode !== 200 || !ct.includes('text/event-stream')) {
          res.destroy();
          return resolve({ status: 'FAIL', detail: `HTTP ${res.statusCode} (${ct})` });
        }
        res.once('data', (chunk) => {
          const text = chunk.toString('utf8');
          res.destroy();
          if (text.includes('event: connected')) {
            resolve({ status: 'PASS', detail: 'connected & streaming' });
          } else {
            resolve({ status: 'WARN', detail: 'stream open, no handshake yet' });
          }
        });
      });
      req.setTimeout(4000, () => {
        req.destroy();
        resolve({ status: 'FAIL', detail: 'SSE timeout' });
      });
      req.on('error', (err) => {
        resolve({ status: 'FAIL', detail: err?.message || 'Stream failed' });
      });
    });
    record(sseResult.status, 'SSE Alert Stream (/api/alerts/stream)', sseResult.detail);
  } catch (err) {
    record('FAIL', 'SSE Alert Stream (/api/alerts/stream)', err?.message || 'Stream failed');
  }

  // 4. Advisory-Only Safety Default
  try {
    const res = await fetch(`${baseUrl}/api/policy/autonomy`, { headers: authHeaders });
    if (res.ok) {
      const body = await res.json().catch(() => ({}));
      if (body.advisory_only !== false && body.autonomy !== 'auto') {
        record('PASS', 'Advisory-Only Policy', `autonomy=${body.autonomy}, auto_block=disabled`);
      } else {
        record('WARN', 'Advisory-Only Policy', `autonomy=${body.autonomy} (earned autonomy active)`);
      }
    } else {
      record('WARN', 'Advisory-Only Policy', `HTTP ${res.status} (auth required or offline)`);
    }
  } catch (err) {
    record('WARN', 'Advisory-Only Policy', err?.message || 'Check failed');
  }

  // 5. Prometheus Metrics
  try {
    const metricsToken = process.env.METRICS_TOKEN;
    const res = await fetch(`${baseUrl}/metrics`, {
      headers: metricsToken ? { Authorization: `Bearer ${metricsToken}` } : {},
    });
    record(res.ok ? 'PASS' : 'WARN', 'Prometheus Metrics (/metrics)', `HTTP ${res.status}`);
  } catch (err) {
    record('WARN', 'Prometheus Metrics (/metrics)', err?.message || 'Unreachable');
  }

  // 6. Optional Grafana
  try {
    const res = await fetch(`${grafanaUrl}/api/health`);
    record(res.ok ? 'PASS' : 'WARN', 'Grafana (optional :3001)', `HTTP ${res.status}`);
  } catch {
    record('WARN', 'Grafana (optional :3001)', 'Not running (start with --profile observability)');
  }

  const failed = results.filter((r) => r.status === 'FAIL').length;
  console.log(`${'-'.repeat(56)}\nChecklist complete: ${results.length - failed}/${results.length} non-failing (${failed} failed).`);
  if (failed > 0) process.exitCode = 1;
}

void runChecklist();
