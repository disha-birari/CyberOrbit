import http from 'k6/http';
import { check, sleep } from 'k6';
import { Counter, Trend } from 'k6/metrics';

const BASE_URL = __ENV.K6_BASE_URL || 'http://127.0.0.1:3000';
const COLLECTOR_TOKEN = __ENV.K6_COLLECTOR_TOKEN || '';
const BEARER_TOKEN = __ENV.K6_BEARER_TOKEN || '';

const ingestLatency = new Trend('cyberorbit_ingest_duration_ms');
const rateLimitedCount = new Counter('cyberorbit_rate_limited_429');

http.setResponseCallback(http.expectedStatuses({ min: 200, max: 299 }, 401, 429));

export const options = {
  stages: [
    { duration: '5s', target: 5 },
    { duration: '10s', target: 15 },
    { duration: '5s', target: 0 },
  ],
  thresholds: {
    http_req_duration: ['p(95)<1500'],
    cyberorbit_ingest_duration_ms: ['p(95)<1200'],
  },
};

export default function () {
  const nowIso = new Date().toISOString();
  const ingestHeaders = {
    'Content-Type': 'application/json',
    ...(COLLECTOR_TOKEN ? { 'X-Collector-Token': COLLECTOR_TOKEN } : {}),
    ...(BEARER_TOKEN ? { Authorization: `Bearer ${BEARER_TOKEN}` } : {}),
  };

  const payload = JSON.stringify({
    events: [
      {
        source_ip: `185.220.101.${(__VU % 200) + 10}`,
        destination_ip: '10.0.1.15',
        source_port: 40000 + __ITER,
        destination_port: 443,
        protocol: 'TCP',
        event_type: 'flow',
        bytes_in: 1240,
        bytes_out: 480,
        packets_in: 12,
        packets_out: 6,
        duration: 0.25,
        timestamp: nowIso,
      },
    ],
  });

  const ingestRes = http.post(`${BASE_URL}/api/ingest/telemetry`, payload, {
    headers: ingestHeaders,
  });
  ingestLatency.add(ingestRes.timings.duration);
  if (ingestRes.status === 429) {
    rateLimitedCount.add(1);
  }
  check(ingestRes, {
    'ingest handled cleanly (200/201/401/429)': (r) =>
      [200, 201, 401, 429].includes(r.status),
  });

  const apiHeaders = {
    'Content-Type': 'application/json',
    ...(BEARER_TOKEN ? { Authorization: `Bearer ${BEARER_TOKEN}` } : {}),
  };

  const blastRes = http.post(
    `${BASE_URL}/api/response-actions/blast-radius`,
    JSON.stringify({ target: 'auth-gateway-01', action: 'ISOLATE_HOST' }),
    { headers: apiHeaders }
  );
  if (blastRes.status === 429) {
    rateLimitedCount.add(1);
  }
  check(blastRes, {
    'blast-radius handled cleanly (200/401/429)': (r) =>
      [200, 401, 429].includes(r.status),
  });

  sleep(0.3);
}
