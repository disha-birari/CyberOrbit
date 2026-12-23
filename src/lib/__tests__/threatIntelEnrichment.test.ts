import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import {
  ThreatIntelCache,
  lookupThreatIndicator,
  type FetchLike,
} from '../../../server/lib/threatIntelLookup';

process.env.CYBERORBIT_NO_AUTOSTART = 'true';
process.env.SUPABASE_URL = '';
process.env.SUPABASE_SERVICE_ROLE_KEY = '';
process.env.VITE_SUPABASE_URL = '';
process.env.VITE_SUPABASE_ANON_KEY = '';

test('1. AbuseIPDB enrichment returns hit and caches subsequent lookups in TTL cache', async () => {
  const cache = new ThreatIntelCache();
  let fetchCalls = 0;
  const mockFetch: FetchLike = async (url) => {
    fetchCalls += 1;
    assert.match(url, /api\.abuseipdb\.com\/api\/v2\/check/);
    return {
      ok: true,
      status: 200,
      json: async () => ({
        data: {
          abuseConfidenceScore: 94,
          totalReports: 412,
          usageType: 'Data Center/Web Hosting/Transit',
        },
      }),
    };
  };

  const first = await lookupThreatIndicator({
    indicator: '185.220.101.47',
    ownerId: 'tenant-1',
    fetchImpl: mockFetch,
    cache,
    env: { ABUSEIPDB_API_KEY: 'test-abuse-key' },
  });
  assert.equal(first.status, 'hit');
  assert.equal(first.risk_score, 94);
  assert.equal(first.risk_label, 'CRITICAL');
  assert.equal(first.findings[0].provider, 'AbuseIPDB');
  assert.equal(first.cached, false);
  assert.equal(fetchCalls, 1);

  const second = await lookupThreatIndicator({
    indicator: '185.220.101.47',
    ownerId: 'tenant-1',
    fetchImpl: mockFetch,
    cache,
    env: { ABUSEIPDB_API_KEY: 'test-abuse-key' },
  });
  assert.equal(second.status, 'hit');
  assert.equal(second.risk_score, 94);
  assert.equal(second.cached, true);
  assert.equal(fetchCalls, 1, 'Second lookup must be served from TTL cache');
});

test('2. MISP enrichment queries /attributes/restSearch and returns structured finding', async () => {
  const cache = new ThreatIntelCache();
  const mockFetch: FetchLike = async (url, init) => {
    assert.equal(url, 'https://misp.internal.local/attributes/restSearch');
    assert.equal(init?.method, 'POST');
    return {
      ok: true,
      status: 200,
      json: async () => ({
        response: {
          Attribute: [
            { type: 'ip-src', category: 'Network activity', to_ids: true, value: '203.0.113.88' },
          ],
        },
      }),
    };
  };

  const res = await lookupThreatIndicator({
    indicator: '203.0.113.88',
    ownerId: 'tenant-1',
    fetchImpl: mockFetch,
    cache,
    env: { MISP_URL: 'https://misp.internal.local', MISP_API_KEY: 'misp-secret' },
  });
  assert.equal(res.status, 'hit');
  assert.ok(res.configured_providers.includes('MISP'));
  assert.equal(res.findings[0].provider, 'MISP');
  assert.equal(res.findings[0].risk_score, 85);
});

test('3. Unknown IP returns explicit no_data and null risk_score (never a random score) and caches negative hit', async () => {
  const cache = new ThreatIntelCache();
  let fetchCalls = 0;
  const mockFetch: FetchLike = async () => {
    fetchCalls += 1;
    return {
      ok: true,
      status: 200,
      json: async () => ({ data: { abuseConfidenceScore: 0, totalReports: 0 }, response: { Attribute: [] } }),
    };
  };

  const unknownWithProviders = await lookupThreatIndicator({
    indicator: '198.51.100.250',
    ownerId: 'tenant-1',
    fetchImpl: mockFetch,
    cache,
    env: {
      ABUSEIPDB_API_KEY: 'abuse-key',
      MISP_URL: 'https://misp.internal.local',
      MISP_API_KEY: 'misp-key',
    },
  });
  assert.equal(unknownWithProviders.status, 'no_data');
  assert.equal(unknownWithProviders.risk_score, null);
  assert.equal(unknownWithProviders.risk_label, null);
  assert.equal(unknownWithProviders.findings.length, 0);
  assert.match(unknownWithProviders.message, /No data/i);
  assert.equal(fetchCalls, 2);

  // Cached negative result does not re-query providers
  const cachedNegative = await lookupThreatIndicator({
    indicator: '198.51.100.250',
    ownerId: 'tenant-1',
    fetchImpl: mockFetch,
    cache,
    env: {
      ABUSEIPDB_API_KEY: 'abuse-key',
      MISP_URL: 'https://misp.internal.local',
      MISP_API_KEY: 'misp-key',
    },
  });
  assert.equal(cachedNegative.status, 'no_data');
  assert.equal(cachedNegative.risk_score, null);
  assert.equal(cachedNegative.cached, true);
  assert.equal(fetchCalls, 2);

  // Offline / no providers configured -> still no_data with null score
  const offlineUnknown = await lookupThreatIndicator({
    indicator: '192.0.2.99',
    ownerId: 'tenant-1',
    fetchImpl: mockFetch,
    cache: new ThreatIntelCache(),
    env: {},
  });
  assert.equal(offlineUnknown.status, 'no_data');
  assert.equal(offlineUnknown.risk_score, null);
  assert.match(offlineUnknown.message, /No data/i);
});

test('4. POST /api/threat-intel/lookup returns no_data with null risk_score for unknown IP', async () => {
  const { createApiApp } = await import('../../../server');
  const prevAuth = process.env.REQUIRE_API_AUTH;
  process.env.REQUIRE_API_AUTH = 'false';

  const app = createApiApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const res = await fetch(`${baseUrl}/api/threat-intel/lookup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ indicator: '192.0.2.123' }),
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.status, 'no_data');
    assert.equal(body.risk_score, null);
    assert.equal(body.risk_label, null);
    assert.deepEqual(body.findings, []);
    assert.match(String(body.message || ''), /No data/i);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.REQUIRE_API_AUTH;
    else process.env.REQUIRE_API_AUTH = prevAuth;
  }
});
