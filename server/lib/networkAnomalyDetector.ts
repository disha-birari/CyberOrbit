import { tenantScopedUuid } from './helpers';

export interface NetworkEventInput {
  id?: string;
  timestamp?: string;
  source_ip?: string;
  destination_ip?: string;
  source_port?: number | null;
  destination_port?: number | null;
  protocol?: string;
  application?: string;
  bytes_in?: number;
  bytes_out?: number;
  packets_in?: number;
  packets_out?: number;
  duration?: number;
  conn_state?: string;
  event_type?: string;
  source?: string;
  owner_id?: string | null;
  org_id?: string | null;
}

export interface AnomalyFeatureDriver {
  feature: string;
  value: number;
  z_score: number;
}

export interface NetworkAnomalyResult {
  isAnomaly: boolean;
  anomalyScore: number;
  kind: 'VOLUME_SPIKE' | 'PORT_SCAN' | 'SUSPICIOUS_PORT' | 'NONE';
  drivers: AnomalyFeatureDriver[];
  summary: string;
}

interface TenantBaseline {
  bytesOutSamples: number[];
  bytesInSamples: number[];
  // source_ip -> list of { tsMs, dstPort, dstIp, failed }
  scanWindows: Map<string, Array<{ tsMs: number; dstPort: number | null; dstIp: string; failed: boolean }>>;
}

const MAX_BASELINE_SAMPLES = 200;
const SCAN_WINDOW_MS = 60_000;
const SUSPICIOUS_C2_PORTS = new Set([4444, 5555, 6667, 1337, 31337, 9001, 12345]);
const FAILED_CONN_STATES = new Set(['S0', 'REJ', 'RSTO', 'RSTR', 'SH', 'OTH']);

function meanAndStd(samples: number[]): { mean: number; std: number } {
  if (samples.length === 0) return { mean: 0, std: 0 };
  const mean = samples.reduce((a, b) => a + b, 0) / samples.length;
  const variance = samples.reduce((sum, v) => sum + (v - mean) ** 2, 0) / samples.length;
  return { mean, std: Math.sqrt(variance) };
}

/**
 * Stateful per-tenant real-time network anomaly detector.
 * Evaluates incoming network_events using rolling Z-scores, 60s port-scan/fan-out windows,
 * and known C2/backdoor port heuristics without blocking the ingest path.
 */
export class RealtimeNetworkAnomalyDetector {
  private readonly baselines = new Map<string, TenantBaseline>();

  private getTenantState(tenantKey: string): TenantBaseline {
    let state = this.baselines.get(tenantKey);
    if (!state) {
      state = {
        bytesOutSamples: [],
        bytesInSamples: [],
        scanWindows: new Map(),
      };
      this.baselines.set(tenantKey, state);
      if (this.baselines.size > 200) {
        const oldestKey = this.baselines.keys().next().value;
        if (oldestKey) this.baselines.delete(oldestKey);
      }
    }
    return state;
  }

  evaluateEvent(ev: NetworkEventInput, tenantKey = 'global'): NetworkAnomalyResult {
    const state = this.getTenantState(tenantKey);
    const bytesOut = Math.max(0, Number(ev.bytes_out ?? 0) || 0);
    const bytesIn = Math.max(0, Number(ev.bytes_in ?? 0) || 0);
    const dstPort = ev.destination_port != null ? Number(ev.destination_port) : null;
    const srcIp = String(ev.source_ip || '0.0.0.0');
    const dstIp = String(ev.destination_ip || '0.0.0.0');
    const tsMs = ev.timestamp ? Date.parse(ev.timestamp) || Date.now() : Date.now();
    const failed = FAILED_CONN_STATES.has(String(ev.conn_state || '').toUpperCase());

    // 1. Update and check 60s sliding port-scan / host-sweep window
    const history = state.scanWindows.get(srcIp) || [];
    const cutoff = tsMs - SCAN_WINDOW_MS;
    const recent = history.filter((item) => item.tsMs >= cutoff);
    recent.push({ tsMs, dstPort, dstIp, failed });
    if (recent.length > 500) recent.splice(0, recent.length - 500);
    state.scanWindows.set(srcIp, recent);
    if (state.scanWindows.size > 2_000) {
      for (const [ipKey, entries] of state.scanWindows.entries()) {
        if (entries.length === 0 || entries[entries.length - 1].tsMs < cutoff) {
          state.scanWindows.delete(ipKey);
        }
      }
      while (state.scanWindows.size > 2_500) {
        const oldestIp = state.scanWindows.keys().next().value;
        if (!oldestIp) break;
        state.scanWindows.delete(oldestIp);
      }
    }

    const distinctPorts = new Set(recent.map((r) => r.dstPort).filter((p): p is number => p !== null && p > 0));
    const distinctHosts = new Set(recent.map((r) => r.dstIp).filter((ip) => ip && ip !== '0.0.0.0'));
    const failedCount = recent.filter((r) => r.failed).length;

    if (distinctPorts.size >= 15 || distinctHosts.size >= 10 || failedCount >= 12) {
      const score = Math.min(0.99, 0.78 + Math.min(0.2, (distinctPorts.size + distinctHosts.size) * 0.006));
      return {
        isAnomaly: true,
        anomalyScore: Number(score.toFixed(2)),
        kind: 'PORT_SCAN',
        drivers: [
          { feature: 'distinct_dst_ports_60s', value: distinctPorts.size, z_score: Number((distinctPorts.size / 3).toFixed(2)) },
          { feature: 'distinct_dst_hosts_60s', value: distinctHosts.size, z_score: Number((distinctHosts.size / 2).toFixed(2)) },
          { feature: 'failed_connections_60s', value: failedCount, z_score: Number((failedCount / 3).toFixed(2)) },
        ],
        summary: `Real-time scan/sweep detected from ${srcIp} (${distinctPorts.size} ports, ${distinctHosts.size} hosts in 60s)`,
      };
    }

    // 2. Check known C2 / backdoor destination ports
    if (dstPort !== null && SUSPICIOUS_C2_PORTS.has(dstPort)) {
      return {
        isAnomaly: true,
        anomalyScore: 0.86,
        kind: 'SUSPICIOUS_PORT',
        drivers: [{ feature: 'destination_port', value: dstPort, z_score: 4.0 }],
        summary: `Suspicious C2/backdoor port ${dstPort} accessed by ${srcIp} -> ${dstIp}`,
      };
    }

    // 3. Check rolling Z-score on bytes_out / bytes_in before recording normal baseline
    let volumeAnomaly: NetworkAnomalyResult | null = null;
    if (state.bytesOutSamples.length >= 10) {
      const outStats = meanAndStd(state.bytesOutSamples);
      const inStats = meanAndStd(state.bytesInSamples);
      const outZ = outStats.std > 0 ? (bytesOut - outStats.mean) / outStats.std : (bytesOut > outStats.mean * 10 && bytesOut >= 100_000 ? 5.0 : 0);
      const inZ = inStats.std > 0 ? (bytesIn - inStats.mean) / inStats.std : (bytesIn > inStats.mean * 10 && bytesIn >= 100_000 ? 5.0 : 0);
      const maxZ = Math.max(outZ, inZ);
      if (maxZ >= 3.0 && Math.max(bytesOut, bytesIn) >= 100_000) {
        const score = Math.min(0.98, 0.72 + Math.min(0.25, (maxZ - 3.0) * 0.04));
        volumeAnomaly = {
          isAnomaly: true,
          anomalyScore: Number(score.toFixed(2)),
          kind: 'VOLUME_SPIKE',
          drivers: [
            { feature: 'bytes_out', value: bytesOut, z_score: Number(outZ.toFixed(2)) },
            { feature: 'bytes_in', value: bytesIn, z_score: Number(inZ.toFixed(2)) },
          ],
          summary: `Anomalous traffic volume spike (${Math.round(Math.max(bytesOut, bytesIn) / 1024)} KB, ${maxZ.toFixed(1)}σ above baseline) ${srcIp} -> ${dstIp}`,
        };
      }
    } else if (bytesOut >= 10_000_000) {
      // Cold-start guard for massive outbound transfer (>10 MB)
      volumeAnomaly = {
        isAnomaly: true,
        anomalyScore: 0.88,
        kind: 'VOLUME_SPIKE',
        drivers: [{ feature: 'bytes_out', value: bytesOut, z_score: 5.0 }],
        summary: `Large outbound transfer (${Math.round(bytesOut / (1024 * 1024))} MB) from ${srcIp} -> ${dstIp}`,
      };
    }

    if (volumeAnomaly) {
      return volumeAnomaly;
    }

    // Record non-anomalous sample into rolling baseline
    state.bytesOutSamples.push(bytesOut);
    state.bytesInSamples.push(bytesIn);
    if (state.bytesOutSamples.length > MAX_BASELINE_SAMPLES) state.bytesOutSamples.shift();
    if (state.bytesInSamples.length > MAX_BASELINE_SAMPLES) state.bytesInSamples.shift();

    return {
      isAnomaly: false,
      anomalyScore: 0,
      kind: 'NONE',
      drivers: [],
      summary: '',
    };
  }

  /** Evaluates a batch of normalized network_events and returns alert rows ready for persistence & SSE. */
  detectBatch(
    events: NetworkEventInput[],
    ownerId: string | null | undefined,
    orgId: string | null | undefined
  ): Array<Record<string, any>> {
    const tenantKey = orgId ? `org:${orgId}` : ownerId ? `owner:${ownerId}` : 'global';
    const alerts: Array<Record<string, any>> = [];

    for (let idx = 0; idx < events.length; idx++) {
      const ev = events[idx];
      const result = this.evaluateEvent(ev, tenantKey);
      if (!result.isAnomaly) continue;

      const ts = typeof ev.timestamp === 'string' && ev.timestamp ? ev.timestamp : new Date().toISOString();
      const seed = `rt-anomaly|${ownerId || ''}|${ev.id || idx}|${result.kind}|${ts}`;
      const severity =
        result.anomalyScore >= 0.9 ? 'CRITICAL' : result.anomalyScore >= 0.8 ? 'HIGH' : 'MEDIUM';

      alerts.push({
        id: tenantScopedUuid(ownerId, undefined, seed),
        ...(ownerId ? { owner_id: ownerId } : {}),
        ...(orgId ? { org_id: orgId } : {}),
        severity,
        event:
          result.kind === 'PORT_SCAN'
            ? 'Real-Time Port Scan / Host Sweep'
            : result.kind === 'SUSPICIOUS_PORT'
              ? 'Real-Time Suspicious C2 Port Activity'
              : 'Real-Time Network Volume Anomaly',
        ip: String(ev.source_ip || '0.0.0.0'),
        dest_ip: ev.destination_ip ? String(ev.destination_ip) : null,
        source_port: ev.source_port ?? null,
        destination_port: ev.destination_port ?? null,
        protocol: ev.protocol ? String(ev.protocol).toUpperCase() : 'TCP',
        asset: String(ev.destination_ip || 'internal-asset'),
        attack_vector: `Real-Time Anomaly (${result.kind})`,
        rule_id: `RT-${result.kind}`,
        rule_name: `Real-Time Network Anomaly (${result.kind})`,
        status: 'UNREVIEWED',
        confidence: Math.round(result.anomalyScore * 100),
        risk_score: Math.round(result.anomalyScore * 100),
        payload_snippet: `${result.summary} | drivers=${result.drivers.map((d) => `${d.feature}=${d.value}(${d.z_score}σ)`).join(', ')}`.slice(0, 400),
        source: 'realtime-network-anomaly',
        timestamp: ts,
        detected_at: ts,
      });
    }

    return alerts;
  }
}
