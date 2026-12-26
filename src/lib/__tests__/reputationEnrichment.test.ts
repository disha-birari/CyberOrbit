import test from 'node:test';
import assert from 'node:assert/strict';
import { lookupThreatIndicator, ThreatIntelCache } from '../../../server/lib/threatIntelLookup';

test('IP & domain reputation lookup distinguishes malicious, clean, and unknown with caching', async () => {
  const cache = new ThreatIntelCache();
  let calls = 0;

  const mockFetch = async (url: string) => {
    calls += 1;
    if (url.includes('abuseipdb.com')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: { abuseConfidenceScore: 88, totalReports: 42, usageType: 'Data Center/Web Hosting/Transit' },
        }),
      };
    }
    if (url.includes('virustotal.com/api/v3/domains/example.com')) {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          data: { attributes: { last_analysis_stats: { malicious: 0, suspicious: 0, harmless: 65 } } },
        }),
      };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  };

  // 1. Malicious IP via AbuseIPDB
  const ipRes = await lookupThreatIndicator({
    indicator: '185.220.101.99',
    cache,
    fetchImpl: mockFetch,
    env: { ABUSEIPDB_API_KEY: 'test-abuse-key' },
  });
  assert.equal(ipRes.reputation_status, 'malicious');
  assert.equal(ipRes.provider, 'AbuseIPDB');
  assert.equal(ipRes.risk_score, 88);
  assert.ok(ipRes.last_checked);
  assert.ok(ipRes.reference?.includes('abuseipdb.com'));
  assert.equal(calls, 1);

  // 2. Cached lookup avoids external API call
  const cachedRes = await lookupThreatIndicator({
    indicator: '185.220.101.99',
    cache,
    fetchImpl: mockFetch,
    env: { ABUSEIPDB_API_KEY: 'test-abuse-key' },
  });
  assert.equal(cachedRes.cached, true);
  assert.equal(calls, 1);

  // 3. Clean domain via VirusTotal
  const cleanDomain = await lookupThreatIndicator({
    indicator: 'example.com',
    cache,
    fetchImpl: mockFetch,
    env: { VIRUSTOTAL_API_KEY: 'test-vt-key' },
  });
  assert.equal(cleanDomain.reputation_status, 'clean');
  assert.equal(cleanDomain.provider, 'VirusTotal');
  assert.equal(cleanDomain.risk_score, null);
});

test('Rate-limited or timed-out providers return unknown reputation and never label malicious', async () => {
  const cache = new ThreatIntelCache();
  const rateLimitOrTimeoutFetch = async (url: string) => {
    if (url.includes('abuseipdb.com')) {
      return { ok: false, status: 429, json: async () => ({}) };
    }
    const err = new Error('The operation was aborted due to timeout');
    err.name = 'TimeoutError';
    throw err;
  };

  const res = await lookupThreatIndicator({
    indicator: '45.33.32.156',
    cache,
    fetchImpl: rateLimitOrTimeoutFetch,
    env: { ABUSEIPDB_API_KEY: 'test-abuse-key', VIRUSTOTAL_API_KEY: 'test-vt-key' },
  });
  assert.equal(res.status, 'no_data');
  assert.equal(res.reputation_status, 'unknown');
  assert.equal(res.risk_score, null);
  assert.equal(res.provider_errors?.length, 2);
});
