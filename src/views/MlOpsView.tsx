import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BarChart3,
  CheckCircle2,
  Cpu,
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
}

interface MlOpsViewProps {
  onTriggerToast?: (msg: string) => void;
}

export const MlOpsView: React.FC<MlOpsViewProps> = ({ onTriggerToast }) => {
  const { permissions } = useAuth();
  const [metadata, setMetadata] = useState<Record<string, any>>({});
  const [benchmarks, setBenchmarks] = useState<BenchmarkModelRow[]>([]);
  const [mlAlerts, setMlAlerts] = useState<MlAlertRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [retraining, setRetraining] = useState(false);
  const [feedbackBusyId, setFeedbackBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadMlStatus = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await authorizedFetch('/api/ml/status');
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setMetadata(data.metadata || {});
      setBenchmarks(Array.isArray(data.benchmark_models) ? data.benchmark_models : []);
      setMlAlerts(Array.isArray(data.recent_ml_alerts) ? data.recent_ml_alerts : []);
    } catch (err: any) {
      setError(err?.message || 'Failed to load ML Ops status.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadMlStatus();
  }, [loadMlStatus]);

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
    try {
      const res = await authorizedFetch('/api/ml/feedback', {
        method: 'POST',
        body: JSON.stringify({ alert_id: alertId, verdict }),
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
      onTriggerToast?.(
        verdict === 'FALSE_POSITIVE'
          ? 'Marked detection as False Positive (excluded from next retrain)'
          : 'Confirmed anomaly detection'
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
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      disabled={feedbackBusyId === alert.id || alert.status === 'DISMISSED'}
                      onClick={() => void handleFeedback(alert.id, 'FALSE_POSITIVE')}
                      className="px-3.5 py-1.5 rounded-full text-[11px] font-bold border border-[#f8b4b4] bg-white text-[#d94b4b] hover:bg-[#fde8e8] cursor-pointer flex items-center gap-1 disabled:opacity-40"
                    >
                      <ShieldOff className="w-3.5 h-3.5" />
                      <span>Mark False Positive</span>
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
