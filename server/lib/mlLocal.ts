import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

const MODEL_DIR = path.resolve(process.cwd(), 'backend', 'ml', 'models');
const REGISTRY_PATH = path.join(MODEL_DIR, 'registry.json');
const BASELINE_PATH = path.join(MODEL_DIR, 'baseline_stats.json');

const FEATURE_NAMES = [
  'packets_per_second',
  'bytes_per_second',
  'connection_duration',
  'destination_port',
  'unique_destination_count',
  'failed_connection_count',
  'dns_request_count',
] as const;

/** Local registry file for one tenant; the shared default is used only when there is no signed-in user. */
export function registryPathFor(ownerId?: string | null): string {
  if (!ownerId) return REGISTRY_PATH;
  const dir = crypto.createHash('sha256').update(ownerId).digest('hex').slice(0, 24);
  return path.join(MODEL_DIR, 'tenants', dir, 'registry.json');
}

export interface ModelRegistryRecord {
  id: string;
  version: string;
  model_type: string;
  status: string;
  metrics_json: Record<string, any>;
  threshold: number;
  artifact_path: string;
  gate_reason: string;
  promoted_by: string;
  promoted_at: string;
  created_at: string;
}

async function ensureRegistryRecords(registryPath = REGISTRY_PATH): Promise<ModelRegistryRecord[]> {
  try {
    const raw = await fs.readFile(registryPath, 'utf8');
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) return parsed;
  } catch {
    // Initialize default baseline record if file does not exist yet
  }

  const now = new Date().toISOString();
  const initial: ModelRegistryRecord[] = [
    {
      id: crypto.randomUUID(),
      version: '1.0.0',
      model_type: 'isolation_forest',
      status: 'active',
      metrics_json: { pr_auc: 0.72, recall: 0.85, sanity_fp_rate: 0.01 },
      threshold: 0.5,
      artifact_path: path.join(path.dirname(registryPath), 'isolation_forest.pkl'),
      gate_reason: 'Initial baseline model',
      promoted_by: 'system',
      promoted_at: now,
      created_at: now,
    },
  ];
  await fs.mkdir(path.dirname(registryPath), { recursive: true });
  await fs.writeFile(registryPath, JSON.stringify(initial, null, 2), 'utf8');
  return initial;
}

const registryLocks = new Map<string, Promise<unknown>>();

async function withRegistryLock<T>(registryPath: string, fn: () => Promise<T>): Promise<T> {
  const key = path.resolve(registryPath);
  const prev = registryLocks.get(key) || Promise.resolve();
  const next = prev.then(fn, fn);
  registryLocks.set(
    key,
    next.finally(() => {
      if (registryLocks.get(key) === next) {
        registryLocks.delete(key);
      }
    })
  );
  return next;
}

async function saveRegistryRecords(records: ModelRegistryRecord[], registryPath = REGISTRY_PATH) {
  return withRegistryLock(registryPath, async () => {
    const dir = path.dirname(registryPath);
    await fs.mkdir(dir, { recursive: true });
    const tmpPath = path.join(dir, `.registry-${crypto.randomUUID()}.tmp`);
    await fs.writeFile(tmpPath, JSON.stringify(records, null, 2), 'utf8');
    await fs.rename(tmpPath, registryPath);
  });
}

export async function listRegistryModels(registryPath = REGISTRY_PATH): Promise<ModelRegistryRecord[]> {
  const records = await ensureRegistryRecords(registryPath);
  return [...records].sort((a, b) => String(b.created_at || '').localeCompare(String(a.created_at || '')));
}

export async function promoteRegistryModel(
  candidateId: string,
  actor = 'system',
  registryPath = REGISTRY_PATH
): Promise<Record<string, any>> {
  const records = await ensureRegistryRecords(registryPath);
  const cand = records.find((r) => r.id === candidateId);
  if (!cand) {
    return { ok: false, error: 'Candidate model not found.', models: await listRegistryModels(registryPath) };
  }

  const active = records.find((r) => r.status === 'active');
  const candMetrics = cand.metrics_json || {};
  const actMetrics = active?.metrics_json || null;
  const sanityFp = Number(candMetrics.sanity_fp_rate ?? 0);
  const candPrAuc = Number(candMetrics.pr_auc ?? 0);
  const candRecall = Number(candMetrics.recall ?? 0);

  let approved = true;
  let reason = `Approved: PR-AUC ${candPrAuc.toFixed(3)}, recall ${candRecall.toFixed(3)}, sanity FP ${sanityFp.toFixed(3)}`;

  if (sanityFp > 0.05) {
    approved = false;
    reason = `Rejected: sanity FP rate ${sanityFp.toFixed(3)} exceeds 0.050`;
  } else if (actMetrics) {
    const actPrAuc = Number(actMetrics.pr_auc ?? 0);
    const actRecall = Number(actMetrics.recall ?? 0);
    if (candPrAuc < actPrAuc - 0.01) {
      approved = false;
      reason = `Rejected: candidate PR-AUC ${candPrAuc.toFixed(3)} regressed below active ${actPrAuc.toFixed(3)}`;
    } else if (candRecall < actRecall - 0.05) {
      approved = false;
      reason = `Rejected: candidate recall ${candRecall.toFixed(3)} dropped >5% below active ${actRecall.toFixed(3)} (possible label poisoning)`;
    }
  }

  const gate = { approved, reason };
  if (!approved) {
    cand.status = 'rejected';
    cand.gate_reason = reason;
    await saveRegistryRecords(records, registryPath);
    return { ok: false, promoted: false, gate, candidate: cand, models: await listRegistryModels(registryPath) };
  }

  if (active && active.id !== cand.id) {
    active.status = 'archived';
  }
  cand.status = 'active';
  cand.gate_reason = reason;
  cand.promoted_by = actor;
  cand.promoted_at = new Date().toISOString();
  await saveRegistryRecords(records, registryPath);
  return { ok: true, promoted: true, gate, active: cand, models: await listRegistryModels(registryPath) };
}

export async function rollbackRegistryModel(
  actor = 'system',
  registryPath = REGISTRY_PATH
): Promise<Record<string, any>> {
  const records = await ensureRegistryRecords(registryPath);
  const archived = records
    .filter((r) => r.status === 'archived')
    .sort((a, b) => {
      const p = String(b.promoted_at || '').localeCompare(String(a.promoted_at || ''));
      return p !== 0 ? p : String(b.created_at || '').localeCompare(String(a.created_at || ''));
    });

  if (archived.length === 0) {
    return { ok: false, error: 'No archived model available for rollback.', models: await listRegistryModels(registryPath) };
  }

  const target = archived[0];
  for (const r of records) {
    if (r.status === 'active') r.status = 'archived';
  }
  target.status = 'active';
  target.gate_reason = `Rolled back by ${actor}`;
  target.promoted_by = actor;
  target.promoted_at = new Date().toISOString();
  await saveRegistryRecords(records, registryPath);
  return { ok: true, active: target, models: await listRegistryModels(registryPath) };
}

export async function recordCalibrationFeedback(
  params: {
    verdict: 'CONFIRMED_ANOMALY' | 'FALSE_POSITIVE';
    tuningReason?: string;
    actor?: string;
  },
  registryPath = REGISTRY_PATH
): Promise<{
  active_version: string;
  previous_threshold: number;
  new_threshold: number;
  feedback_confirmed: number;
  feedback_false_positive: number;
  observed_fp_rate: number;
}> {
  const records = await ensureRegistryRecords(registryPath);
  const active = records.find((r) => r.status === 'active') || records[0];
  const prevThreshold = Number(active.threshold ?? 0.5);
  const metrics = { ...(active.metrics_json || {}) };

  const prevConfirmed = Number(metrics.feedback_confirmed || 0);
  const prevFp = Number(metrics.feedback_false_positive || 0);
  const confirmed = prevConfirmed + (params.verdict === 'CONFIRMED_ANOMALY' ? 1 : 0);
  const fp = prevFp + (params.verdict === 'FALSE_POSITIVE' ? 1 : 0);
  const total = confirmed + fp;
  const fpRate = total > 0 ? Number((fp / total).toFixed(4)) : 0;

  let nextThreshold = prevThreshold;
  if (params.verdict === 'FALSE_POSITIVE' && fpRate >= 0.2) {
    nextThreshold = Number(Math.min(0.85, prevThreshold + 0.02).toFixed(3));
  } else if (params.verdict === 'CONFIRMED_ANOMALY' && fpRate < 0.2) {
    nextThreshold = Number(Math.max(0.35, prevThreshold - 0.01).toFixed(3));
  }

  active.threshold = nextThreshold;
  active.metrics_json = {
    ...metrics,
    feedback_confirmed: confirmed,
    feedback_false_positive: fp,
    observed_fp_rate: fpRate,
    last_tuning_reason: params.tuningReason || null,
    last_calibrated_by: params.actor || 'analyst',
    last_calibrated_at: new Date().toISOString(),
  };
  await saveRegistryRecords(records, registryPath);

  return {
    active_version: active.version,
    previous_threshold: prevThreshold,
    new_threshold: nextThreshold,
    feedback_confirmed: confirmed,
    feedback_false_positive: fp,
    observed_fp_rate: fpRate,
  };
}

function extractFeatures(ev: Record<string, any>): number[] {
  const rawEv = ev.raw_event && typeof ev.raw_event === 'object' ? ev.raw_event : {};
  const flow = rawEv.flow && typeof rawEv.flow === 'object' ? rawEv.flow : {};

  const duration = Math.max(0, Number(ev.duration ?? flow.age ?? rawEv.duration ?? 0) || 0);
  const pktsIn = Math.max(0, Number(ev.packets_in ?? flow.pkts_toserver ?? 0) || 0);
  const pktsOut = Math.max(0, Number(ev.packets_out ?? flow.pkts_toclient ?? 0) || 0);
  const totalPkts = pktsIn + pktsOut;
  const bytesIn = Math.max(0, Number(ev.bytes_in ?? flow.bytes_toserver ?? 0) || 0);
  const bytesOut = Math.max(0, Number(ev.bytes_out ?? flow.bytes_toclient ?? 0) || 0);
  const totalBytes = bytesIn + bytesOut;

  const effDur = duration > 0 ? duration : 1.0;
  const pps = totalPkts > 0 ? totalPkts / effDur : 0;
  const bps = totalBytes > 0 ? totalBytes / effDur : 0;
  const dstPort = Math.max(0, Number(ev.destination_port ?? rawEv.dest_port ?? 0) || 0);
  const proto = String(ev.protocol || '').toUpperCase();
  const isDns = proto === 'DNS' || dstPort === 53 ? 1 : 0;

  return [pps, bps, duration, dstPort, 1, 0, isDns];
}

function computePsi(expected: number[], actual: number[], bins = 10): number {
  if (expected.length === 0 || actual.length === 0) return 0;
  const expVals = [...expected].sort((a, b) => a - b);
  const actMin = Math.min(...actual);
  const actMax = Math.max(...actual);
  if (
    Math.abs(expVals[0] - expVals[expVals.length - 1]) < 1e-9 &&
    Math.abs(actMin - actMax) < 1e-9 &&
    Math.abs(expVals[0] - actMin) < 1e-9
  ) {
    return 0;
  }

  const uniqueVals = Array.from(new Set(expVals));
  const edges: number[] = [];
  if (uniqueVals.length <= 20) {
    const nBins = Math.max(2, Math.min(bins, uniqueVals.length >= 4 ? Math.floor(uniqueVals.length / 2) : uniqueVals.length));
    for (let b = 1; b < nBins; b++) {
      const pos = Math.min(uniqueVals.length - 2, Math.max(0, Math.floor((b * uniqueVals.length) / nBins)));
      edges.push((uniqueVals[pos] + uniqueVals[pos + 1]) / 2);
    }
  } else {
    for (let b = 1; b < bins; b++) {
      const pos = Math.min(expVals.length - 2, Math.max(0, Math.floor((b * expVals.length) / bins)));
      edges.push((expVals[pos] + expVals[pos + 1]) / 2);
    }
  }

  const uniqueEdges: number[] = [];
  for (const e of edges) {
    if (uniqueEdges.length === 0 || e > uniqueEdges[uniqueEdges.length - 1]) {
      uniqueEdges.push(e);
    }
  }

  const buckets = uniqueEdges.length + 1;
  const expCounts = new Array(buckets).fill(0);
  const actCounts = new Array(buckets).fill(0);
  const bucketOf = (v: number) => {
    for (let i = 0; i < uniqueEdges.length; i++) {
      if (v <= uniqueEdges[i]) return i;
    }
    return buckets - 1;
  };
  for (const v of expVals) expCounts[bucketOf(v)] += 1;
  for (const v of actual) actCounts[bucketOf(v)] += 1;

  const eps = 1e-4;
  let psi = 0;
  for (let i = 0; i < buckets; i++) {
    const pExp = Math.max(eps, expCounts[i] / expVals.length);
    const pAct = Math.max(eps, actCounts[i] / actual.length);
    psi += (pAct - pExp) * Math.log(pAct / pExp);
  }
  return Number(Math.max(0, psi).toFixed(4));
}

function computeKsStat(expected: number[], actual: number[]): number {
  if (expected.length === 0 || actual.length === 0) return 0;
  const s1 = [...expected].sort((a, b) => a - b);
  const s2 = [...actual].sort((a, b) => a - b);
  const combined = Array.from(new Set([...s1, ...s2])).sort((a, b) => a - b);
  let i = 0;
  let j = 0;
  let maxDiff = 0;
  for (const v of combined) {
    while (i < s1.length && s1[i] <= v) i++;
    while (j < s2.length && s2[j] <= v) j++;
    const diff = Math.abs(i / s1.length - j / s2.length);
    if (diff > maxDiff) maxDiff = diff;
  }
  return Number(maxDiff.toFixed(4));
}

export async function evaluateConceptDriftFast(
  events: any[],
  baselinePath = BASELINE_PATH,
  psiDriftThreshold = 0.25,
  ksDriftThreshold = 0.30
) {
  let baselineData: Record<string, any> = {};
  try {
    baselineData = JSON.parse(await fs.readFile(baselinePath, 'utf8'));
  } catch {
    baselineData = {};
  }

  const baselineFeatures: Record<string, number[]> = baselineData.features || {};
  const liveVectors = (Array.isArray(events) ? events : [])
    .filter((e) => e && typeof e === 'object')
    .map(extractFeatures);

  if (Object.keys(baselineFeatures).length === 0 || liveVectors.length === 0) {
    return {
      model_version: baselineData.model_version || 'v1.0.0',
      status: 'HEALTHY',
      overall_psi: 0,
      overall_ks: 0,
      sample_count: liveVectors.length,
      baseline_sample_count: baselineData.sample_count || 0,
      drifted_features: [],
      per_feature: [],
      evaluated_at: new Date().toISOString(),
    };
  }

  const perFeature: Array<Record<string, any>> = [];
  const driftedFeatures: string[] = [];

  for (let idx = 0; idx < FEATURE_NAMES.length; idx++) {
    const featName = FEATURE_NAMES[idx];
    const expCol = Array.isArray(baselineFeatures[featName]) ? baselineFeatures[featName] : [];
    const actCol = liveVectors.map((v) => v[idx]);
    const psi = computePsi(expCol, actCol);
    const ks = computeKsStat(expCol, actCol);
    const drifted = psi >= psiDriftThreshold || ks >= ksDriftThreshold;
    if (drifted) driftedFeatures.push(featName);

    const expMean = expCol.length > 0 ? expCol.reduce((a, b) => a + b, 0) / expCol.length : 0;
    const actMean = actCol.length > 0 ? actCol.reduce((a, b) => a + b, 0) / actCol.length : 0;
    perFeature.push({
      feature: featName,
      psi,
      ks_stat: ks,
      baseline_mean: Number(expMean.toFixed(3)),
      live_mean: Number(actMean.toFixed(3)),
      drifted,
    });
  }

  const overallPsi = perFeature.length > 0 ? Math.max(...perFeature.map((f) => f.psi)) : 0;
  const overallKs = perFeature.length > 0 ? Math.max(...perFeature.map((f) => f.ks_stat)) : 0;
  const status =
    driftedFeatures.length > 0
      ? 'DRIFTED'
      : overallPsi >= 0.1 || overallKs >= 0.2
        ? 'MODERATE'
        : 'HEALTHY';

  return {
    model_version: baselineData.model_version || 'v1.0.0',
    status,
    overall_psi: overallPsi,
    overall_ks: overallKs,
    sample_count: liveVectors.length,
    baseline_sample_count: baselineData.sample_count || 0,
    drifted_features: driftedFeatures,
    per_feature: perFeature,
    evaluated_at: new Date().toISOString(),
  };
}
