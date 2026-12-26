import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BarChart3,
  CheckCircle2,
  Cpu,
  Gauge,
  RefreshCw,
  ShieldOff,
  Sparkles,
} from 'lucide-react';
import { authorizedFetch } from '../lib/apiClient';
import { useAuth } from '../context/AuthContext';

interface BenchmarkModelRow {
  model_name: string;
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  roc_auc: number;
  training_time_sec: number;
  inference_time_sec: number;
}

interface MlAlertRecord {
  id: string;
  event: string;
  ip: string;
  asset: string;
  severity: string;
  status: string;
  confidence: number;
  payload_snippet?: string;
  timestamp: string;
  raw_event?: Record<string, any>;
  shap_attributions?: Array<{ feature: string; value: number; z_score: number; shap_value: number }>;
}

interface DriftFeatureMetric {
  feature: string;
  psi: number;
  ks_stat: number;
  baseline_mean: number;
  live_mean: number;
  drifted: boolean;
}

interface DriftEvaluation {
  model_version: string;
  status: 'HEALTHY' | 'MODERATE' | 'DRIFTED';
  overall_psi: number;
  overall_ks: number;
  sample_count: number;
  baseline_sample_count: number;
  drifted_features: string[];
  per_feature: DriftFeatureMetric[];
  evaluated_at?: string;
}

interface RegistryModelRow {
  id: string;
  version: string;
  model_type: string;
  status: 'shadow' | 'active' | 'archived' | 'rejected';
  metrics_json?: Record<string, any>;
  gate_reason?: string;
  promoted_by?: string | null;
  created_at?: string;
}

interface MlOpsViewProps {
  onTriggerToast?: (msg: string) => void;
}

export const MlOpsView: React.FC<MlOpsViewProps> = ({ onTriggerToast }) => {
  const { permissions } = useAuth();
  const [metadata, setMetadata] = useState<Record<string, any>>({});
  const [benchmarks, setBenchmarks] = useState<BenchmarkModelRow[]>([]);
  const [mlAlerts, setMlAlerts] = useState<MlAlertRecord[]>([]);
  const [drift, setDrift] = useState<DriftEvaluation | null>(null);
  const [simulatingDrift, setSimulatingDrift] = useState(false);
  const [loading, setLoading] = useState(true);
  const [retraining, setRetraining] = useState(false);
  const [feedbackBusyId, setFeedbackBusyId] = useState<string | null>(null);
  const [tuningReasons, setTuningReasons] = useState<Record<string, string>>({});
  const [autoSuppressMap, setAutoSuppressMap] = useState<Record<string, boolean>>({});
  const [researchBenchmark, setResearchBenchmark] = useState<Record<string, any> | null>(null);
  const [registryModels, setRegistryModels] = useState<RegistryModelRow[]>([]);
  const [registryBusy, setRegistryBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadMlStatus = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [res, driftRes, regRes] = await Promise.all([
        authorizedFetch('/api/ml/status'),
        authorizedFetch('/api/ml/drift'),
        authorizedFetch('/api/ml/registry'),
      ]);
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setMetadata(data.metadata || {});
      setBenchmarks(Array.isArray(data.benchmark_models) ? data.benchmark_models : []);
      setResearchBenchmark(data.research_benchmark || null);
      setMlAlerts(Array.isArray(data.recent_ml_alerts) ? data.recent_ml_alerts : []);

      if (driftRes.ok) {
        const driftData = await driftRes.json().catch(() => null);
        if (driftData) setDrift(driftData);
      }
      if (regRes.ok) {
        const regData = await regRes.json().catch(() => null);
        if (Array.isArray(regData?.models)) setRegistryModels(regData.models);
      }
    } catch (err: any) {
      setError(err?.message || 'Failed to load ML Ops status.');
    } finally {
      setLoading(false);
    }
  }, []);

  const handlePromoteCandidate = async (candidateId: string) => {
    setRegistryBusy(true);
    setError(null);
    try {
      const res = await authorizedFetch('/api/ml/promote', {
        method: 'POST',
        body: JSON.stringify({ candidate_id: candidateId }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      if (Array.isArray(data.models)) setRegistryModels(data.models);
      onTriggerToast?.(
        data.promoted
          ? `Model promoted: ${data.gate?.reason || 'Gate approved'}`
          : `Promotion blocked: ${data.gate?.reason || 'Gate rejected'}`
      );
    } catch (err: any) {
      setError(err?.message || 'Failed to evaluate promotion gate.');
    } finally {
      setRegistryBusy(false);
    }
  };

  const handleRollbackModel = async () => {
    setRegistryBusy(true);
    setError(null);
    try {
      const res = await authorizedFetch('/api/ml/rollback', { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      if (Array.isArray(data.models)) setRegistryModels(data.models);
      onTriggerToast?.(`Rolled back active model to ${data.active?.version || 'previous'}`);
    } catch (err: any) {
      setError(err?.message || 'Failed to roll back model.');
    } finally {
      setRegistryBusy(false);
    }
  };

  useEffect(() => {
    void loadMlStatus();
  }, [loadMlStatus]);

  const handleSimulateDrift = async () => {
    setSimulatingDrift(true);
    setError(null);
    try {
      const res = await authorizedFetch('/api/ml/simulate-drift', { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setDrift(data);
      onTriggerToast?.(`Concept drift detected (PSI ${data.overall_psi}, status: ${data.status})`);
    } catch (err: any) {
      setError(err?.message || 'Failed to simulate concept drift.');
    } finally {
      setSimulatingDrift(false);
    }
  };

  const extractShapAttributions = (alert: MlAlertRecord) => {
    const raw = alert.raw_event || {};
    const list =
      alert.shap_attributions ||
      raw.shap_attributions ||
      raw.ml_explanation?.shap_attributions ||
      [];
    return Array.isArray(list) ? list.slice(0, 5) : [];
  };

  const handleRetrain = async () => {
    setRetraining(true);
    setError(null);
    try {
      const res = await authorizedFetch('/api/ml/retrain', { method: 'POST' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      await loadMlStatus();
      onTriggerToast?.('IsolationForest model retrained on tenant telemetry');
    } catch (err: any) {
      setError(err?.message || 'Model retraining failed.');
    } finally {
      setRetraining(false);
    }
  };

  const handleFeedback = async (
    alertId: string,
    verdict: 'FALSE_POSITIVE' | 'CONFIRMED_ANOMALY'
  ) => {
    setFeedbackBusyId(alertId);
    setError(null);
    const tuningReason = (tuningReasons[alertId] || '').trim();
    const createSuppression = verdict === 'FALSE_POSITIVE' && Boolean(autoSuppressMap[alertId]);
    try {
      const res = await authorizedFetch('/api/ml/feedback', {
        method: 'POST',
        body: JSON.stringify({
          alert_id: alertId,
          verdict,
          tuning_reason: tuningReason || undefined,
          create_suppression_rule: createSuppression,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setMlAlerts((prev) =>
        prev.map((a) =>
          a.id === alertId
            ? { ...a, status: verdict === 'FALSE_POSITIVE' ? 'DISMISSED' : 'CONFIRMED' }
            : a
        )
      );
      const calMsg = data.calibration
        ? ` · calibration threshold=${data.calibration.new_threshold}`
        : '';
      const supMsg = data.suppression_rule ? ' · suppression rule created' : '';
      onTriggerToast?.(
        (verdict === 'FALSE_POSITIVE'
          ? 'Marked as False Positive'
          : 'Confirmed anomaly detection') +
          calMsg +
          supMsg
      );
    } catch (err: any) {
      setError(err?.message || 'Failed to submit ML feedback.');
    } finally {
      setFeedbackBusyId(null);
    }
  };

  const extractFeatures = (alert: MlAlertRecord) => {
    const raw = alert.raw_event || {};
    const mlFeatures = raw.ml_features || raw.feature_contributions || raw;
    const keys = [
      'bytes_in',
      'bytes_out',
      'packets_in',
      'packets_out',
      'duration',
      'destination_port',
      'anomaly_score',
    ];
    return keys
      .filter((k) => mlFeatures[k] !== undefined && mlFeatures[k] !== null)
      .map((k) => ({ key: k, value: mlFeatures[k] }));
  };

  return (
    <div className="flex flex-col gap-5">
      {/* Header & Model Ops Controls */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm flex flex-wrap justify-between items-center gap-4">
        <div>
          <h2 className="font-display text-lg font-extrabold text-[#253835] flex items-center gap-2 m-0">
            <Cpu className="w-5 h-5 text-[#d49b28]" />
            <span>ML Model Ops & Explainability</span>
          </h2>
          <p className="text-xs text-[#6c8582] mt-0.5 m-0">
            IsolationForest anomaly detector telemetry, multi-model benchmark metrics, and analyst false-positive feedback loop.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void loadMlStatus()}
            disabled={loading}
            className="bg-[#f0f5f3] hover:bg-[#dce3e0] text-[#334d4a] px-4 py-2 rounded-full font-bold text-xs border border-[#d4deda] cursor-pointer flex items-center gap-1.5"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            onClick={() => void handleRetrain()}
            disabled={retraining || !permissions.canManageSecurityRules}
            className="bg-[#334d4a] hover:bg-[#253835] text-white px-5 py-2 rounded-full font-bold text-xs border-none cursor-pointer flex items-center gap-1.5 disabled:opacity-40"
          >
            <Sparkles className="w-3.5 h-3.5 text-[#d49b28]" />
            <span>{retraining ? 'Retraining...' : 'Retrain IsolationForest'}</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="bg-[#fde8e8] text-[#d94b4b] p-3 rounded-xl text-xs font-semibold border border-[#f8b4b4]">
          {error}
        </div>
      )}

      {/* Active Model Metadata Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white rounded-[24px] p-4 border border-[#d4deda] shadow-xs">
          <div className="text-[10px] font-bold text-[#6c8582] uppercase">Active Model</div>
          <div className="text-base font-extrabold text-[#253835] mt-1">
            {metadata.model_type || 'IsolationForest'}
          </div>
          <div className="text-[11px] text-[#6c8582] mt-0.5">
            Version {metadata.version || '1.0.0'}
          </div>
        </div>
        <div className="bg-white rounded-[24px] p-4 border border-[#d4deda] shadow-xs">
          <div className="text-[10px] font-bold text-[#6c8582] uppercase">Contamination</div>
          <div className="text-base font-extrabold text-[#253835] mt-1">
            {metadata.contamination ?? '0.05'}
          </div>
          <div className="text-[11px] text-[#6c8582] mt-0.5">Expected anomaly ratio</div>
        </div>
        <div className="bg-white rounded-[24px] p-4 border border-[#d4deda] shadow-xs">
          <div className="text-[10px] font-bold text-[#6c8582] uppercase">Training Samples</div>
          <div className="text-base font-extrabold text-[#253835] mt-1">
            {metadata.samples ?? metadata.n_samples ?? '1000'}
          </div>
          <div className="text-[11px] text-[#6c8582] mt-0.5">Excludes dismissed FPs</div>
        </div>
        <div className="bg-white rounded-[24px] p-4 border border-[#d4deda] shadow-xs">
          <div className="text-[10px] font-bold text-[#6c8582] uppercase">Last Trained</div>
          <div className="text-sm font-extrabold text-[#253835] mt-1">
            {metadata.trained_at
              ? new Date(metadata.trained_at).toLocaleString()
              : 'Baseline Pre-trained'}
          </div>
        </div>
      </div>

      {/* Live Concept Drift Monitor (PSI & KS-Test) */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm space-y-4">
        <div className="flex flex-wrap justify-between items-center gap-3">
          <div className="flex items-center gap-2">
            <Gauge className="w-5 h-5 text-[#d49b28]" />
            <div>
              <h3 className="font-display text-base font-extrabold text-[#253835] m-0">
                Live Concept Drift Detector (PSI &amp; Kolmogorov-Smirnov)
              </h3>
              <p className="text-xs text-[#6c8582] m-0">
                Compares live flow feature distributions against the training baseline to catch silent model decay.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {drift && (
              <span
                className={`text-[10px] font-extrabold px-3 py-1 rounded-full uppercase border ${
                  drift.status === 'DRIFTED'
                    ? 'bg-[#fde8e8] text-[#d94b4b] border-[#f8b4b4]'
                    : drift.status === 'MODERATE'
                    ? 'bg-[#fdf3e1] text-[#b8821a] border-[#f6d79b]'
                    : 'bg-[#e8f5e9] text-[#2d9d78] border-[#a5d6a7]'
                }`}
              >
                {drift.status} · PSI {drift.overall_psi.toFixed(3)} · KS {drift.overall_ks.toFixed(3)}
                {(drift as any).simulated ? ' · SIMULATED DRIFT' : ''}
              </span>
            )}
            <button
              type="button"
              onClick={() => void handleSimulateDrift()}
              disabled={simulatingDrift || !permissions.canTriageAlerts}
              className="px-3.5 py-1.5 rounded-full bg-[#fdf3e1] hover:bg-[#fae7c2] text-[#b8821a] border border-[#f6d79b] text-xs font-bold cursor-pointer disabled:opacity-40"
            >
              {simulatingDrift ? 'Injecting...' : 'Simulate Traffic Drift'}
            </button>
          </div>
        </div>

        {drift?.status === 'DRIFTED' && (
          <div className="bg-[#fde8e8] border border-[#f8b4b4] rounded-2xl p-3 flex flex-wrap justify-between items-center gap-2 text-xs text-[#a61b1b]">
            <div className="flex items-center gap-2 font-semibold">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>
                Distribution shift detected in: <b>{drift.drifted_features.join(', ') || 'multiple features'}</b>. Retrain to adapt baseline.
              </span>
            </div>
            <button
              type="button"
              onClick={() => void handleRetrain()}
              disabled={retraining || !permissions.canManageSecurityRules}
              className="px-3.5 py-1 rounded-full bg-[#d94b4b] text-white text-[11px] font-bold border-none cursor-pointer disabled:opacity-40"
            >
              {retraining ? 'Adapting...' : 'Adapt Model Now'}
            </button>
          </div>
        )}

        {drift && drift.per_feature.length > 0 ? (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {drift.per_feature.map((feat) => {
              const barPct = Math.min(100, Math.round((feat.psi / 0.5) * 100));
              return (
                <div
                  key={feat.feature}
                  className="bg-[#f8faf9] p-3 rounded-2xl border border-[#d4deda] space-y-1.5"
                >
                  <div className="flex justify-between items-center text-xs">
                    <span className="font-mono-code font-bold text-[#253835]">{feat.feature}</span>
                    <span
                      className={`font-mono-code text-[11px] font-bold ${
                        feat.drifted ? 'text-[#d94b4b]' : 'text-[#2d9d78]'
                      }`}
                    >
                      PSI {feat.psi.toFixed(3)} · KS {feat.ks_stat.toFixed(3)}
                    </span>
                  </div>
                  <div className="w-full h-2 bg-[#e8eceb] rounded-full overflow-hidden">
                    <div
                      className={`h-full rounded-full transition-all ${
                        feat.drifted ? 'bg-[#d94b4b]' : feat.psi >= 0.1 ? 'bg-[#d49b28]' : 'bg-[#2d9d78]'
                      }`}
                      style={{ width: `${Math.max(4, barPct)}%` }}
                    />
                  </div>
                  <div className="flex justify-between text-[10px] text-[#6c8582] font-mono-code">
                    <span>Baseline mean: {feat.baseline_mean}</span>
                    <span>Live mean: {feat.live_mean}</span>
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <p className="text-xs text-[#6c8582] m-0">
            Ingest live network telemetry or click <b>Simulate Traffic Drift</b> to evaluate PSI &amp; KS feature drift.
          </p>
        )}
      </div>

      {/* Benchmark Comparison Table (from backend/ml/reports/model_comparison.csv) */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm">
        <div className="flex items-center gap-2 mb-4">
          <BarChart3 className="w-5 h-5 text-[#2d9d78]" />
          <div>
            <h3 className="font-display text-base font-extrabold text-[#253835] m-0">
              Detection Model Benchmark Comparison
            </h3>
            <p className="text-xs text-[#6c8582] m-0">
              Evaluation metrics from `backend/ml/reports/model_comparison.csv`
            </p>
          </div>
        </div>

        {benchmarks.length === 0 ? (
          <p className="text-xs text-[#6c8582] m-0">No benchmark CSV records available.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#d4deda] text-left text-[10px] font-bold text-[#6c8582] uppercase tracking-wider">
                  <th className="py-3 px-3">MODEL</th>
                  <th className="py-3 px-3">ACCURACY</th>
                  <th className="py-3 px-3">PRECISION</th>
                  <th className="py-3 px-3">RECALL</th>
                  <th className="py-3 px-3">F1 SCORE</th>
                  <th className="py-3 px-3">ROC-AUC</th>
                  <th className="py-3 px-3">INFERENCE (s)</th>
                </tr>
              </thead>
              <tbody>
                {benchmarks.map((row) => (
                  <tr key={row.model_name} className="border-b border-[#edf2f0] hover:bg-[#f0f5f3]">
                    <td className="py-3 px-3 font-bold text-[#253835]">
                      {row.model_name}
                      {row.model_name === 'Isolation Forest' && (
                        <span className="ml-2 text-[9px] font-extrabold px-2 py-0.5 rounded-full bg-[#e8f5e9] text-[#2d9d78]">
                          PRODUCTION
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-3 font-mono-code">{(row.accuracy * 100).toFixed(1)}%</td>
                    <td className="py-3 px-3 font-mono-code">{(row.precision * 100).toFixed(1)}%</td>
                    <td className="py-3 px-3 font-mono-code">{(row.recall * 100).toFixed(1)}%</td>
                    <td className="py-3 px-3 font-mono-code font-bold text-[#334d4a]">
                      {(row.f1_score * 100).toFixed(1)}%
                    </td>
                    <td className="py-3 px-3 font-mono-code">{row.roc_auc.toFixed(4)}</td>
                    <td className="py-3 px-3 font-mono-code text-[#6c8582]">
                      {row.inference_time_sec.toFixed(4)}s
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Quantitative Research Benchmark Suite (from backend/ml/reports/research_benchmark.json) */}
      {researchBenchmark && (
        <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm space-y-4">
          <div className="flex flex-wrap justify-between items-center gap-2">
            <div>
              <h3 className="font-display text-base font-extrabold text-[#253835] m-0">
                Quantitative Research Benchmark Suite
              </h3>
              <p className="text-xs text-[#6c8582] m-0">
                Empirical results from `backend/ml/benchmark_research.py` (`research_benchmark.json`)
              </p>
            </div>
            {researchBenchmark.generated_at && (
              <span className="text-[10px] font-mono-code text-[#6c8582]">
                Generated: {new Date(researchBenchmark.generated_at).toLocaleString()}
              </span>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {researchBenchmark.experiment_1_debate && (
              <div className="bg-[#f8faf9] p-4 rounded-2xl border border-[#d4deda] space-y-2 text-xs">
                <div className="font-extrabold text-[#334d4a]">
                  Exp 1: {researchBenchmark.experiment_1_debate.name}
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div className="bg-white p-2.5 rounded-xl border border-[#d4deda]">
                    <div className="text-[10px] text-[#6c8582] font-bold">Single-Pass FP Rate</div>
                    <div className="text-base font-extrabold text-[#d94b4b]">
                      {Math.round((researchBenchmark.experiment_1_debate.single_pass_fp_rate || 0) * 100)}%
                    </div>
                  </div>
                  <div className="bg-white p-2.5 rounded-xl border border-[#d4deda]">
                    <div className="text-[10px] text-[#6c8582] font-bold">3-Agent Debate FP Rate</div>
                    <div className="text-base font-extrabold text-[#2d9d78]">
                      {Math.round((researchBenchmark.experiment_1_debate.debate_fp_rate || 0) * 100)}%
                    </div>
                  </div>
                  <div className="bg-white p-2.5 rounded-xl border border-[#d4deda]">
                    <div className="text-[10px] text-[#6c8582] font-bold">FP Reduction</div>
                    <div className="text-base font-extrabold text-[#253835]">
                      {researchBenchmark.experiment_1_debate.false_positive_reduction_pct}%
                    </div>
                  </div>
                  <div className="bg-white p-2.5 rounded-xl border border-[#d4deda]">
                    <div className="text-[10px] text-[#6c8582] font-bold">Disagreement Catch</div>
                    <div className="text-base font-extrabold text-[#253835]">
                      {researchBenchmark.experiment_1_debate.disagreement_catch_rate_pct}%
                    </div>
                  </div>
                </div>
              </div>
            )}

            {researchBenchmark.experiment_2_drift && (
              <div className="bg-[#f8faf9] p-4 rounded-2xl border border-[#d4deda] space-y-2 text-xs">
                <div className="font-extrabold text-[#334d4a]">
                  Exp 2: {researchBenchmark.experiment_2_drift.name}
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div className="bg-white p-2.5 rounded-xl border border-[#d4deda]">
                    <div className="text-[10px] text-[#6c8582] font-bold">F1 Before Adaptation</div>
                    <div className="text-base font-extrabold text-[#b8821a]">
                      {researchBenchmark.experiment_2_drift.f1_before_adaptation}
                    </div>
                  </div>
                  <div className="bg-white p-2.5 rounded-xl border border-[#d4deda]">
                    <div className="text-[10px] text-[#6c8582] font-bold">F1 After Retraining</div>
                    <div className="text-base font-extrabold text-[#2d9d78]">
                      {researchBenchmark.experiment_2_drift.f1_after_retraining}
                    </div>
                  </div>
                  <div className="bg-white p-2.5 rounded-xl border border-[#d4deda]">
                    <div className="text-[10px] text-[#6c8582] font-bold">F1 Recovery Delta</div>
                    <div className="text-base font-extrabold text-[#2d9d78]">
                      +{researchBenchmark.experiment_2_drift.f1_recovery_delta}
                    </div>
                  </div>
                  <div className="bg-white p-2.5 rounded-xl border border-[#d4deda]">
                    <div className="text-[10px] text-[#6c8582] font-bold">Detected Drift PSI</div>
                    <div className="text-base font-extrabold text-[#253835]">
                      {researchBenchmark.experiment_2_drift.overall_psi}
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Recent ML Detections & Feature Contributions + False Positive Feedback */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm">
        <div className="flex items-center gap-2 mb-4">
          <Activity className="w-5 h-5 text-[#d49b28]" />
          <div>
            <h3 className="font-display text-base font-extrabold text-[#253835] m-0">
              Recent ML Anomaly Detections & Feature Explainability
            </h3>
            <p className="text-xs text-[#6c8582] m-0">
              Inspect contributing flow features and mark false positives to refine future retraining runs.
            </p>
          </div>
        </div>

        {mlAlerts.length === 0 ? (
          <div className="py-10 text-center bg-[#f8faf9] rounded-2xl border border-dashed border-[#c2d1cc]">
            <CheckCircle2 className="w-7 h-7 text-[#2d9d78] mx-auto mb-2 opacity-70" />
            <p className="text-xs font-bold text-[#334d4a] m-0">No ML Anomalies Queued</p>
            <p className="text-[11px] text-[#6c8582] m-0 mt-1">
              Events flagged by `stream-worker-ml` appear here with feature contributions.
            </p>
          </div>
        ) : (
          <div className="space-y-3">
            {mlAlerts.map((alert) => {
              const features = extractFeatures(alert);
              return (
                <div
                  key={alert.id}
                  className="bg-[#f8faf9] p-4 rounded-2xl border border-[#d4deda] flex flex-wrap justify-between items-start gap-4"
                >
                  <div className="space-y-1.5 min-w-[240px] flex-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-bold text-xs text-[#253835]">{alert.event}</span>
                      <span className="text-[10px] font-extrabold px-2 py-0.5 rounded-full bg-[#fdf3e1] text-[#b8821a]">
                        {alert.severity} · {Math.round(Number(alert.confidence || 0) * 100)}% conf
                      </span>
                      <span className="text-[10px] font-bold px-2 py-0.5 rounded-full bg-white border border-[#d4deda] text-[#334d4a]">
                        {alert.status}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono-code text-[#6c8582]">
                      Source: {alert.ip} → Asset: {alert.asset} · {new Date(alert.timestamp).toLocaleString()}
                    </div>
                    {features.length > 0 && (
                      <div className="flex flex-wrap gap-1.5 pt-1">
                        {features.map((f) => (
                          <span
                            key={f.key}
                            className="text-[10px] font-mono-code bg-white px-2 py-0.5 rounded-lg border border-[#d4deda] text-[#253835]"
                          >
                            {f.key}: <b>{String(f.value)}</b>
                          </span>
                        ))}
                      </div>
                    )}
                    {(() => {
                      const shaps = extractShapAttributions(alert);
                      if (shaps.length === 0) return null;
                      const maxShap = Math.max(...shaps.map((s: any) => Math.abs(Number(s.shap_value || 0))), 0.01);
                      return (
                        <div className="pt-2 space-y-1">
                          <div className="text-[10px] font-bold text-[#6c8582] uppercase">
                            SHAP Feature Attributions
                          </div>
                          {shaps.map((s: any) => {
                            const val = Number(s.shap_value || 0);
                            const pct = Math.min(100, Math.round((Math.abs(val) / maxShap) * 100));
                            return (
                              <div key={s.feature} className="flex items-center gap-2 text-[10px] font-mono-code">
                                <span className="w-40 truncate text-[#334d4a]">{s.feature}</span>
                                <div className="flex-1 h-1.5 bg-[#e8eceb] rounded-full overflow-hidden">
                                  <div
                                    className="h-full bg-[#d49b28] rounded-full"
                                    style={{ width: `${Math.max(5, pct)}%` }}
                                  />
                                </div>
                                <span className="w-16 text-right font-bold text-[#253835]">
                                  +{val.toFixed(3)}
                                </span>
                              </div>
                            );
                          })}
                        </div>
                      );
                    })()}
                  </div>

                  <div className="flex flex-col gap-2 shrink-0 min-w-[230px]">
                    <input
                      type="text"
                      value={tuningReasons[alert.id] || ''}
                      onChange={(e) =>
                        setTuningReasons((prev) => ({ ...prev, [alert.id]: e.target.value }))
                      }
                      placeholder="Tuning reason (e.g. backup job)"
                      className="px-3 py-1.5 rounded-xl border border-[#d4deda] text-[11px] text-[#253835] bg-white"
                    />
                    <label className="flex items-center gap-1.5 text-[11px] text-[#6c8582] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={Boolean(autoSuppressMap[alert.id])}
                        onChange={(e) =>
                          setAutoSuppressMap((prev) => ({ ...prev, [alert.id]: e.target.checked }))
                        }
                      />
                      <span>Auto-suppress FP (7d)</span>
                    </label>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={feedbackBusyId === alert.id || alert.status === 'CONFIRMED'}
                        onClick={() => void handleFeedback(alert.id, 'CONFIRMED_ANOMALY')}
                        className="px-3 py-1.5 rounded-full text-[11px] font-bold border border-[#b7e4c7] bg-white text-[#2d9d78] hover:bg-[#eafaf1] cursor-pointer disabled:opacity-40"
                      >
                        Confirm Anomaly
                      </button>
                      <button
                        type="button"
                        disabled={feedbackBusyId === alert.id || alert.status === 'DISMISSED'}
                        onClick={() => void handleFeedback(alert.id, 'FALSE_POSITIVE')}
                        className="px-3 py-1.5 rounded-full text-[11px] font-bold border border-[#f8b4b4] bg-white text-[#d94b4b] hover:bg-[#fde8e8] cursor-pointer flex items-center gap-1 disabled:opacity-40"
                      >
                        <ShieldOff className="w-3.5 h-3.5" />
                        <span>Mark False Positive</span>
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Quantitative Research Benchmark Suite (from backend/ml/reports/research_benchmark.json) */}
      {researchBenchmark && (
        <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm space-y-4">
          <div className="flex flex-wrap justify-between items-center gap-2">
            <div>
              <h3 className="font-display text-base font-extrabold text-[#253835] m-0">
                Quantitative Research Benchmark Suite
              </h3>
              <p className="text-xs text-[#6c8582] m-0">
                Empirical results from `backend/ml/benchmark_research.py` (`research_benchmark.json`)
              </p>
            </div>
            {researchBenchmark.generated_at && (
              <span className="text-[10px] font-mono-code text-[#6c8582]">
                Generated: {new Date(researchBenchmark.generated_at).toLocaleString()}
              </span>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {researchBenchmark.experiment_1_debate && (
              <div className="bg-[#f8faf9] p-4 rounded-2xl border border-[#d4deda] space-y-2 text-xs">
                <div className="font-extrabold text-[#334d4a]">
                  Exp 1: {researchBenchmark.experiment_1_debate.name}
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div className="bg-white p-2.5 rounded-xl border border-[#d4deda]">
                    <div className="text-[10px] text-[#6c8582] font-bold">Single-Pass FP Rate</div>
                    <div className="text-base font-extrabold text-[#d94b4b]">
                      {Math.round((researchBenchmark.experiment_1_debate.single_pass_fp_rate || 0) * 100)}%
                    </div>
                  </div>
                  <div className="bg-white p-2.5 rounded-xl border border-[#d4deda]">
                    <div className="text-[10px] text-[#6c8582] font-bold">3-Agent Debate FP Rate</div>
                    <div className="text-base font-extrabold text-[#2d9d78]">
                      {Math.round((researchBenchmark.experiment_1_debate.debate_fp_rate || 0) * 100)}%
                    </div>
                  </div>
                  <div className="bg-white p-2.5 rounded-xl border border-[#d4deda]">
                    <div className="text-[10px] text-[#6c8582] font-bold">FP Reduction</div>
                    <div className="text-base font-extrabold text-[#253835]">
                      {researchBenchmark.experiment_1_debate.false_positive_reduction_pct}%
                    </div>
                  </div>
                  <div className="bg-white p-2.5 rounded-xl border border-[#d4deda]">
                    <div className="text-[10px] text-[#6c8582] font-bold">Disagreement Catch</div>
                    <div className="text-base font-extrabold text-[#253835]">
                      {researchBenchmark.experiment_1_debate.disagreement_catch_rate_pct}%
                    </div>
                  </div>
                </div>
              </div>
            )}

            {researchBenchmark.experiment_2_drift && (
              <div className="bg-[#f8faf9] p-4 rounded-2xl border border-[#d4deda] space-y-2 text-xs">
                <div className="font-extrabold text-[#334d4a]">
                  Exp 2: {researchBenchmark.experiment_2_drift.name}
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <div className="bg-white p-2.5 rounded-xl border border-[#d4deda]">
                    <div className="text-[10px] text-[#6c8582] font-bold">F1 Before Adaptation</div>
                    <div className="text-base font-extrabold text-[#b8821a]">
                      {researchBenchmark.experiment_2_drift.f1_before_adaptation}
                    </div>
                  </div>
                  <div className="bg-white p-2.5 rounded-xl border border-[#d4deda]">
                    <div className="text-[10px] text-[#6c8582] font-bold">F1 After Retraining</div>
                    <div className="text-base font-extrabold text-[#2d9d78]">
                      {researchBenchmark.experiment_2_drift.f1_after_retraining}
                    </div>
                  </div>
                  <div className="bg-white p-2.5 rounded-xl border border-[#d4deda]">
                    <div className="text-[10px] text-[#6c8582] font-bold">F1 Recovery Delta</div>
                    <div className="text-base font-extrabold text-[#2d9d78]">
                      +{researchBenchmark.experiment_2_drift.f1_recovery_delta}
                    </div>
                  </div>
                  <div className="bg-white p-2.5 rounded-xl border border-[#d4deda]">
                    <div className="text-[10px] text-[#6c8582] font-bold">Detected Drift PSI</div>
                    <div className="text-base font-extrabold text-[#253835]">
                      {researchBenchmark.experiment_2_drift.overall_psi}
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Model Registry, Shadow Scoring & Promotion Gate */}
      <div className="bg-white rounded-3xl border border-[#d4deda] p-6 shadow-xs space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="font-display font-extrabold text-base text-[#253835] m-0">
              Model Registry, Shadow Gate &amp; Rollback
            </h3>
            <p className="text-xs text-[#6c8582] m-0">
              Retrained candidates enter <code>shadow</code> mode and must pass PR-AUC, recall, and benign sanity FP gates before promotion.
            </p>
          </div>
          {permissions.canManageSecurityRules &&
            registryModels.some((m) => m.status === 'archived') && (
              <button
                type="button"
                disabled={registryBusy}
                onClick={() => void handleRollbackModel()}
                className="px-4 py-1.5 rounded-full bg-[#334d4a] hover:bg-[#253835] text-white text-xs font-bold border-none cursor-pointer disabled:opacity-50"
              >
                Rollback to Previous Active
              </button>
            )}
        </div>

        {registryModels.length === 0 ? (
          <p className="text-xs text-[#6c8582] m-0">No registered model versions yet.</p>
        ) : (
          <div className="space-y-2">
            {registryModels.slice(0, 6).map((m) => (
              <div
                key={m.id}
                className="flex flex-wrap items-center justify-between gap-3 p-3 rounded-2xl bg-[#f8faf9] border border-[#d4deda] text-xs"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono-code font-extrabold text-[#253835]">
                      v{m.version}
                    </span>
                    <span className="text-[10px] font-mono-code text-[#6c8582]">
                      ({m.model_type})
                    </span>
                    <span
                      className={`text-[10px] font-extrabold uppercase px-2 py-0.5 rounded-full ${
                        m.status === 'active'
                          ? 'bg-[#e8f5e9] text-[#1b5e20]'
                          : m.status === 'shadow'
                          ? 'bg-[#fdf3e1] text-[#8a5d0a]'
                          : m.status === 'rejected'
                          ? 'bg-[#fde8e8] text-[#a61b1b]'
                          : 'bg-[#edf2f0] text-[#6c8582]'
                      }`}
                    >
                      {m.status}
                    </span>
                  </div>
                  {m.gate_reason && (
                    <div className="text-[11px] text-[#6c8582] mt-0.5">{m.gate_reason}</div>
                  )}
                </div>
                {m.status === 'shadow' && permissions.canManageSecurityRules && (
                  <button
                    type="button"
                    disabled={registryBusy}
                    onClick={() => void handlePromoteCandidate(m.id)}
                    className="px-3.5 py-1.5 rounded-full bg-[#2d9d78] hover:bg-[#248263] text-white text-[11px] font-bold border-none cursor-pointer disabled:opacity-50"
                  >
                    Run Gate &amp; Promote
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
