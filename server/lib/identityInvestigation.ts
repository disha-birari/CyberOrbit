export type IdentityProvider = 'ENTRA_ID' | 'OKTA' | 'AWS_IAM' | 'LOCAL_AUDIT';

export interface IdentityEventInput {
  id?: string;
  owner_id?: string | null;
  org_id?: string | null;
  provider: IdentityProvider;
  principal: string; // email / username / IAM ARN
  action: string; // LOGIN, MFA_FAILED, ROLE_CHANGED, AttachUserPolicy, AssumeRole, etc.
  outcome?: 'SUCCESS' | 'FAILURE';
  timestamp: string;
  source_ip?: string;
  country?: string;
  city?: string;
  lat?: number;
  lon?: number;
  device_id?: string;
  device_name?: string;
  device_os?: string;
  privilege_target?: string;
  old_role?: string;
  new_role?: string;
  details?: Record<string, any>;
}

export interface IdentityFinding {
  kind: 'IMPOSSIBLE_TRAVEL' | 'LOGIN_ANOMALY' | 'PRIVILEGE_CHANGE';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  mitre_id: string;
  timestamp: string;
  summary: string;
  evidence: Record<string, any>;
}

export interface UserDeviceLink {
  device_id: string;
  device_name: string;
  device_os: string;
  ips: string[];
  providers: IdentityProvider[];
  first_seen: string;
  last_seen: string;
  event_count: number;
}

const PRIVILEGE_ACTION_RE =
  /(role_change|attach.*policy|put.*policy|add.*group|admin|privilege|createaccesskey|assumerole|sudo|escalat)/i;

function haversineKm(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const toRad = (d: number) => (d * Math.PI) / 180;
  const R = 6371;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(a));
}

export function analyzeIdentityTimeline(
  principal: string,
  events: IdentityEventInput[]
) {
  const cleanPrincipal = principal.trim().toLowerCase();
  const sorted = [...events]
    .filter((e) => e.principal && e.principal.trim().toLowerCase() === cleanPrincipal)
    .sort((a, b) => Date.parse(a.timestamp || '') - Date.parse(b.timestamp || ''));

  const findings: IdentityFinding[] = [];
  const deviceMap = new Map<string, UserDeviceLink>();
  const seenIps = new Set<string>();
  const seenCountries = new Set<string>();

  let prevGeoLogin: { tsMs: number; lat: number; lon: number; country?: string; city?: string; ip?: string } | null =
    null;

  for (const ev of sorted) {
    const tsMs = Date.parse(ev.timestamp || '') || Date.now();
    const isLogin = /login|signin|sign_in|authenticate|session|assumerole/i.test(ev.action);
    const isPrivilege = PRIVILEGE_ACTION_RE.test(ev.action) || Boolean(ev.new_role && ev.new_role !== ev.old_role);

    // 1. Track user-to-device relationships
    if (ev.device_id || ev.device_name) {
      const devId = String(ev.device_id || ev.device_name).trim();
      const existing = deviceMap.get(devId);
      if (existing) {
        if (ev.source_ip && !existing.ips.includes(ev.source_ip)) existing.ips.push(ev.source_ip);
        if (!existing.providers.includes(ev.provider)) existing.providers.push(ev.provider);
        existing.last_seen = ev.timestamp;
        existing.event_count += 1;
      } else {
        deviceMap.set(devId, {
          device_id: devId,
          device_name: String(ev.device_name || devId),
          device_os: String(ev.device_os || 'Unknown OS'),
          ips: ev.source_ip ? [ev.source_ip] : [],
          providers: [ev.provider],
          first_seen: ev.timestamp,
          last_seen: ev.timestamp,
          event_count: 1,
        });
      }
    }

    // 2. Privilege changes (Entra ID / Okta / AWS IAM / SOC audit)
    if (isPrivilege) {
      findings.push({
        kind: 'PRIVILEGE_CHANGE',
        severity: /admin|owner|administratoraccess/i.test(`${ev.new_role || ''} ${ev.privilege_target || ''} ${ev.action}`)
          ? 'HIGH'
          : 'MEDIUM',
        mitre_id: 'T1098',
        timestamp: ev.timestamp,
        summary: `${ev.provider}: ${ev.action}${ev.old_role || ev.new_role ? ` (${ev.old_role || 'unknown'} -> ${ev.new_role || 'updated'})` : ''}${ev.privilege_target ? ` on ${ev.privilege_target}` : ''}`,
        evidence: {
          provider: ev.provider,
          action: ev.action,
          old_role: ev.old_role || null,
          new_role: ev.new_role || null,
          privilege_target: ev.privilege_target || null,
          source_ip: ev.source_ip || null,
        },
      });
    }

    // 3. Login anomalies & Impossible Travel
    if (isLogin) {
      if (ev.outcome === 'FAILURE') {
        findings.push({
          kind: 'LOGIN_ANOMALY',
          severity: 'MEDIUM',
          mitre_id: 'T1110',
          timestamp: ev.timestamp,
          summary: `${ev.provider} failed authentication from ${ev.source_ip || 'unknown IP'}${ev.country ? ` (${ev.country})` : ''}`,
          evidence: { provider: ev.provider, source_ip: ev.source_ip || null, country: ev.country || null },
        });
      } else {
        if (seenIps.size > 0 && ev.source_ip && !seenIps.has(ev.source_ip)) {
          const newCountry = Boolean(ev.country && seenCountries.size > 0 && !seenCountries.has(ev.country));
          findings.push({
            kind: 'LOGIN_ANOMALY',
            severity: newCountry ? 'HIGH' : 'MEDIUM',
            mitre_id: 'T1078',
            timestamp: ev.timestamp,
            summary: `New ${newCountry ? `country (${ev.country}) & ` : ''}IP (${ev.source_ip}) login on ${ev.provider}`,
            evidence: {
              provider: ev.provider,
              source_ip: ev.source_ip,
              country: ev.country || null,
              prior_countries: Array.from(seenCountries),
            },
          });
        }
        if (ev.source_ip) seenIps.add(ev.source_ip);
        if (ev.country) seenCountries.add(ev.country);

        if (typeof ev.lat === 'number' && typeof ev.lon === 'number') {
          if (prevGeoLogin) {
            const distKm = haversineKm(prevGeoLogin.lat, prevGeoLogin.lon, ev.lat, ev.lon);
            const elapsedHours = Math.max(0.01, (tsMs - prevGeoLogin.tsMs) / 3_600_000);
            const speedKmh = distKm / elapsedHours;
            if (distKm >= 500 && speedKmh > 900) {
              findings.push({
                kind: 'IMPOSSIBLE_TRAVEL',
                severity: 'CRITICAL',
                mitre_id: 'T1078',
                timestamp: ev.timestamp,
                summary: `Impossible travel detected: ${Math.round(distKm)} km in ${elapsedHours.toFixed(2)}h (${Math.round(speedKmh)} km/h) from ${prevGeoLogin.country || prevGeoLogin.ip} to ${ev.country || ev.source_ip}`,
                evidence: {
                  distance_km: Math.round(distKm),
                  elapsed_hours: Number(elapsedHours.toFixed(2)),
                  implied_speed_kmh: Math.round(speedKmh),
                  from: prevGeoLogin,
                  to: { country: ev.country, city: ev.city, ip: ev.source_ip },
                },
              });
            }
          }
          prevGeoLogin = { tsMs, lat: ev.lat, lon: ev.lon, country: ev.country, city: ev.city, ip: ev.source_ip };
        }
      }
    }
  }

  const riskScore = Math.min(
    100,
    findings.reduce(
      (acc, f) => acc + (f.severity === 'CRITICAL' ? 45 : f.severity === 'HIGH' ? 25 : 12),
      0
    )
  );

  return {
    principal,
    event_count: sorted.length,
    risk_score: riskScore,
    providers_seen: Array.from(new Set(sorted.map((e) => e.provider))),
    findings,
    devices: Array.from(deviceMap.values()),
    timeline: sorted,
  };
}
