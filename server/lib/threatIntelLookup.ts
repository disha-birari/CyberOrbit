import crypto from 'node:crypto';
import { applyTenantOrOrgFilter, resolveActiveOrgId } from './serverSecurity';

export interface ThreatFinding {
  provider: 'AbuseIPDB' | 'MISP' | 'VirusTotal' | 'AlienVaultOTX' | 'LocalVault';
  risk_score: number;
  attack_type: string;
  evidence: string;
  reference?: string;
}

export interface ThreatLookupResult {
  indicator: string;
  status: 'hit' | 'no_data';
  reputation_status: 'malicious' | 'suspicious' | 'clean' | 'unknown';
  threat_category: string | null;
  provider: string | null;
  last_checked: string;
  reference: string | null;
  risk_score: number | null;
  risk_label: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | null;
  configured_providers: string[];
  findings: ThreatFinding[];
  provider_errors?: Array<{ provider: string; reason: string }>;
  cached: boolean;
  message: string;
}

export type FetchLike = (input: string, init?: RequestInit) => Promise<{
  ok: boolean;
  status: number;
  json: () => Promise<any>;
}>;

const DEFAULT_CACHE_TTL_MS = 10 * 60_000;

export class ThreatIntelCache {
  private store = new Map<string, { expiresAt: number; value: ThreatLookupResult }>();

  get(key: string): ThreatLookupResult | null {
    const entry = this.store.get(key);
    if (!entry) return null;
    if (entry.expiresAt <= Date.now()) {
      this.store.delete(key);
      return null;
    }
    return { ...entry.value, cached: true };
  }

  set(key: string, value: ThreatLookupResult, ttlMs = DEFAULT_CACHE_TTL_MS): void {
    if (this.store.size >= 1000) {
      const oldest = this.store.keys().next().value;
      if (oldest) this.store.delete(oldest);
    }
    this.store.set(key, {
      expiresAt: Date.now() + ttlMs,
      value: { ...value, cached: false },
    });
  }

  clear(): void {
    this.store.clear();
  }
}

export const sharedThreatIntelCache = new ThreatIntelCache();

function scoreToLabel(score: number): 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' {
  if (score >= 85) return 'CRITICAL';
  if (score >= 60) return 'HIGH';
  if (score >= 35) return 'MEDIUM';
  return 'LOW';
}

export async function lookupThreatIndicator(params: {
  indicator: string;
  ownerId?: string | null;
  supabaseClient?: any;
  fetchImpl?: FetchLike;
  cache?: ThreatIntelCache;
  cacheTtlMs?: number;
  env?: Record<string, string | undefined>;
}): Promise<ThreatLookupResult> {
  const indicator = String(params.indicator || '').trim();
  const ownerId = params.ownerId ?? null;
  const cache = params.cache ?? sharedThreatIntelCache;
  const cacheTtlMs = params.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
  const env = params.env ?? process.env;
  const fetchFn: FetchLike = params.fetchImpl ?? (fetch as unknown as FetchLike);

  const cacheKey = `${ownerId || 'anon'}:${indicator.toLowerCase()}`;
  const cachedHit = cache.get(cacheKey);
  if (cachedHit) {
    return cachedHit;
  }

  const isIp = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(indicator);
  const isHash = /^[a-fA-F0-9]{32,128}$/.test(indicator);
  const findings: ThreatFinding[] = [];
  const cleanProviders: string[] = [];
  const providerErrors: Array<{ provider: string; reason: string }> = [];
  const lastChecked = new Date().toISOString();

  // 1. Check tenant-scoped local threat_indicators vault first
  if (params.supabaseClient) {
    try {
      const orgId = ownerId ? await resolveActiveOrgId(params.supabaseClient, ownerId) : null;
      let q = params.supabaseClient
        .from('threat_indicators')
        .select('origin, target, risk_score, attack_type')
        .eq('origin', indicator)
        .limit(5);
      q = applyTenantOrOrgFilter(q, ownerId, orgId);
      const { data } = await q;
      if (Array.isArray(data) && data.length > 0) {
        for (const row of data) {
          findings.push({
            provider: 'LocalVault',
            risk_score: Number(row.risk_score ?? 0),
            attack_type: String(row.attack_type || 'Cached Threat Indicator'),
            evidence: `Matched in tenant vault (${row.target || 'Local'})`,
          });
        }
      }
    } catch {
      // Non-fatal fallback to external providers
    }
  }

  // 2. AbuseIPDB
  const abuseKey = (env.ABUSEIPDB_API_KEY || '').trim();
  if (abuseKey && isIp) {
    try {
      const r = await fetchFn(
        `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(indicator)}&maxAgeInDays=90`,
        {
          headers: { Key: abuseKey, Accept: 'application/json' },
          signal: AbortSignal.timeout(6000),
        }
      );
      if (r.ok) {
        const body = await r.json();
        const score = Number(body?.data?.abuseConfidenceScore || 0);
        const ref = `https://www.abuseipdb.com/check/${encodeURIComponent(indicator)}`;
        if (score > 0) {
          findings.push({
            provider: 'AbuseIPDB',
            risk_score: Math.min(100, Math.max(0, score)),
            attack_type: body?.data?.usageType || 'AbuseIPDB Reported IP',
            evidence: `${body?.data?.totalReports || 0} abuse reports (${score}% confidence)`,
            reference: ref,
          });
        } else {
          cleanProviders.push('AbuseIPDB');
        }
      } else {
        providerErrors.push({
          provider: 'AbuseIPDB',
          reason: r.status === 429 ? 'rate_limited' : `http_${r.status}`,
        });
      }
    } catch (err: any) {
      providerErrors.push({
        provider: 'AbuseIPDB',
        reason: err?.name === 'TimeoutError' || err?.name === 'AbortError' ? 'timeout' : 'unavailable',
      });
    }
  }

  // 3. MISP REST Search (/attributes/restSearch)
  const mispUrl = (env.MISP_URL || '').trim().replace(/\/+$/, '');
  const mispKey = (env.MISP_API_KEY || '').trim();
  if (mispUrl && mispKey) {
    try {
      const r = await fetchFn(`${mispUrl}/attributes/restSearch`, {
        method: 'POST',
        headers: {
          Authorization: mispKey,
          Accept: 'application/json',
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          returnFormat: 'json',
          value: indicator,
          limit: 5,
        }),
        signal: AbortSignal.timeout(6000),
      });
      if (r.ok) {
        const body = await r.json();
        const attrs = Array.isArray(body?.response?.Attribute) ? body.response.Attribute : [];
        if (attrs.length > 0) {
          const first = attrs[0];
          const toIdsCount = attrs.filter((a: any) => Boolean(a?.to_ids)).length;
          const score = Math.min(100, 65 + Math.min(35, toIdsCount * 15 + attrs.length * 5));
          findings.push({
            provider: 'MISP',
            risk_score: score,
            attack_type: String(first?.category || 'MISP Event Attribute'),
            evidence: `${attrs.length} MISP attribute match(es) (type=${first?.type || 'indicator'})`,
          });
        }
      }
    } catch {
      /* non-fatal */
    }
  }

  // 4. VirusTotal
  const vtKey = (env.VIRUSTOTAL_API_KEY || '').trim();
  if (vtKey) {
    try {
      const encodedIndicator = encodeURIComponent(indicator);
      const vtPath = isIp ? `ip_addresses/${encodedIndicator}` : isHash ? `files/${encodedIndicator}` : `domains/${encodedIndicator}`;
      const r = await fetchFn(`https://www.virustotal.com/api/v3/${vtPath}`, {
        headers: { 'x-apikey': vtKey },
        signal: AbortSignal.timeout(6000),
      });
      if (r.ok) {
        const body = await r.json();
        const stats = body?.data?.attributes?.last_analysis_stats || {};
        const mal = Number(stats.malicious || 0);
        const susp = Number(stats.suspicious || 0);
        const harmless = Number(stats.harmless || 0);
        const vtGuiPath = isIp ? `ip-address/${encodeURIComponent(indicator)}` : isHash ? `file/${encodeURIComponent(indicator)}` : `domain/${encodeURIComponent(indicator)}`;
        const ref = `https://www.virustotal.com/gui/${vtGuiPath}`;
        if (mal + susp > 0) {
          findings.push({
            provider: 'VirusTotal',
            risk_score: Math.min(100, mal * 15 + susp * 5),
            attack_type: 'VirusTotal Malicious Indicator',
            evidence: `${mal} malicious / ${susp} suspicious engines`,
            reference: ref,
          });
        } else if (harmless > 0 || Object.keys(stats).length > 0) {
          cleanProviders.push('VirusTotal');
        }
      } else {
        providerErrors.push({
          provider: 'VirusTotal',
          reason: r.status === 429 ? 'rate_limited' : `http_${r.status}`,
        });
      }
    } catch (err: any) {
      providerErrors.push({
        provider: 'VirusTotal',
        reason: err?.name === 'TimeoutError' || err?.name === 'AbortError' ? 'timeout' : 'unavailable',
      });
    }
  }

  // 5. AlienVault OTX
  const otxKey = (env.OTX_API_KEY || '').trim();
  if (otxKey) {
    try {
      const sec = isIp ? 'IPv4' : isHash ? 'file' : 'domain';
      const r = await fetchFn(
        `https://otx.alienvault.com/api/v1/indicators/${sec}/${encodeURIComponent(indicator)}/general`,
        {
          headers: { 'X-OTX-API-KEY': otxKey },
          signal: AbortSignal.timeout(6000),
        }
      );
      if (r.ok) {
        const body = await r.json();
        const pulses = Number(body?.pulse_info?.count || 0);
        if (pulses > 0) {
          findings.push({
            provider: 'AlienVaultOTX',
            risk_score: Math.min(100, 45 + pulses * 8),
            attack_type: 'AlienVault OTX Pulse Match',
            evidence: `${pulses} OTX threat pulse(s)`,
          });
        }
      }
    } catch {
      /* non-fatal */
    }
  }

  const configuredProviders = [
    ...(abuseKey ? ['AbuseIPDB'] : []),
    ...(mispUrl && mispKey ? ['MISP'] : []),
    ...(vtKey ? ['VirusTotal'] : []),
    ...(otxKey ? ['AlienVaultOTX'] : []),
  ];

  if (findings.length > 0) {
    const sorted = [...findings].sort((a, b) => b.risk_score - a.risk_score);
    const top = sorted[0];
    const riskScore = Math.min(100, Math.max(0, top.risk_score));
    const riskLabel = scoreToLabel(riskScore);

    if (params.supabaseClient && top.provider !== 'LocalVault') {
      const idSeed = `${ownerId || ''}:EXT:${indicator}`;
      const hash = crypto.createHash('sha256').update(idSeed).digest('hex');
      const uuid = `${hash.slice(0, 8)}-${hash.slice(8, 12)}-4${hash.slice(13, 16)}-8${hash.slice(17, 20)}-${hash.slice(20, 32)}`;
      try {
        await params.supabaseClient.from('threat_indicators').upsert(
          [
            {
              id: uuid,
              ...(ownerId ? { owner_id: ownerId } : {}),
              origin: indicator,
              target: top.provider,
              origin_code: isIp ? 'IP' : isHash ? 'HASH' : 'DOM',
              target_code: 'EXT',
              risk_score: riskScore,
              risk_label: riskLabel,
              attack_type: `${top.attack_type} (${top.evidence})`.slice(0, 160),
              is_isolated: false,
              last_updated: new Date().toISOString(),
            },
          ],
          { onConflict: 'id' }
        );
      } catch {
        /* non-fatal */
      }
    }

    const reputationStatus: 'malicious' | 'suspicious' =
      riskScore >= 60 ? 'malicious' : 'suspicious';
    const result: ThreatLookupResult = {
      indicator,
      status: 'hit',
      reputation_status: reputationStatus,
      threat_category: top.attack_type,
      provider: top.provider,
      last_checked: lastChecked,
      reference: top.reference || null,
      risk_score: riskScore,
      risk_label: riskLabel,
      configured_providers: configuredProviders,
      findings: sorted,
      ...(providerErrors.length > 0 ? { provider_errors: providerErrors } : {}),
      cached: false,
      message: `Matched ${sorted.length} threat intel finding(s) for "${indicator}".`,
    };
    cache.set(cacheKey, result, cacheTtlMs);
    return result;
  }

  // Distinguish explicit CLEAN (provider returned 0 threats) from UNKNOWN (unconfigured / error / rate-limited)
  const isClean = cleanProviders.length > 0 && providerErrors.length === 0;
  const noDataResult: ThreatLookupResult = {
    indicator,
    status: 'no_data',
    reputation_status: isClean ? 'clean' : 'unknown',
    threat_category: null,
    provider: isClean ? cleanProviders.join(', ') : null,
    last_checked: lastChecked,
    reference: isClean && isIp
      ? `https://www.abuseipdb.com/check/${encodeURIComponent(indicator)}`
      : isClean && !isHash
        ? `https://www.virustotal.com/gui/domain/${encodeURIComponent(indicator)}`
        : null,
    risk_score: null,
    risk_label: null,
    configured_providers: configuredProviders,
    findings: [],
    ...(providerErrors.length > 0 ? { provider_errors: providerErrors } : {}),
    cached: false,
    message: isClean
      ? `No data: clean reputation — ${cleanProviders.join(', ')} returned 0 malicious reports for "${indicator}".`
      : configuredProviders.length > 0
        ? `No data: ${configuredProviders.join(', ')} returned 0 threat hits for "${indicator}".`
        : `No data: no external threat intel providers configured and "${indicator}" is not in the local vault.`,
  };
  cache.set(cacheKey, noDataResult, cacheTtlMs);
  return noDataResult;
}
