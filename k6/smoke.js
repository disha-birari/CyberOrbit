import http from 'k6/http';
import { check, sleep } from 'k6';

const BASE_URL = __ENV.K6_BASE_URL || 'http://127.0.0.1:3000';
const BEARER_TOKEN = __ENV.K6_BEARER_TOKEN || '';

http.setResponseCallback(http.expectedStatuses({ min: 200, max: 299 }, 401));

export const options = {
  vus: 2,
  duration: '10s',
  thresholds: {
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<1000'],
  },
};

export default function () {
  const healthRes = http.get(`${BASE_URL}/healthz`);
  check(healthRes, {
    'healthz status 200': (r) => r.status === 200,
    'healthz ok': (r) => r.json('status') === 'ok',
  });

  const readyRes = http.get(`${BASE_URL}/readyz`);
  check(readyRes, {
    'readyz status 200': (r) => r.status === 200,
  });

  const metricsRes = http.get(`${BASE_URL}/metrics`);
  check(metricsRes, {
    'metrics status 200': (r) => r.status === 200,
    'metrics has uptime': (r) => r.body && r.body.includes('cyberorbit_uptime_seconds'),
  });

  const headers = BEARER_TOKEN ? { Authorization: `Bearer ${BEARER_TOKEN}` } : {};
  const mlRes = http.get(`${BASE_URL}/api/ml/status`, { headers });
  check(mlRes, {
    'ml status 200 or 401': (r) => r.status === 200 || r.status === 401,
  });

  const pbRes = http.get(`${BASE_URL}/api/playbooks`, { headers });
  check(pbRes, {
    'playbooks status 200 or 401': (r) => r.status === 200 || r.status === 401,
  });

  const sensorsRes = http.get(`${BASE_URL}/api/sensors/heartbeat`, { headers });
  check(sensorsRes, {
    'sensors status 200 or 401': (r) => r.status === 200 || r.status === 401,
  });

  sleep(1.0);
}
