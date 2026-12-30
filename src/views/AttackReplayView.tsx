import React, { useEffect, useMemo, useState } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from 'recharts';
import {
  RotateCcw,
  ShieldCheck,
  Play,
  Pause,
  SkipBack,
  AlertTriangle,
  WifiOff,
  Loader2,
} from 'lucide-react';
import { useRealtimeIncidents } from '../hooks/useRealtimeIncidents';
import { useRealtimeAlerts } from '../hooks/useRealtimeAlerts';
import { RealtimeStatusBadge, RealtimeStatusBanner } from '../components/RealtimeStatusBanner';
import { AttackTopologyGraph } from '../components/AttackTopologyGraph';
import { MitreAttackMatrix } from '../components/MitreAttackMatrix';
import { supabase } from '../lib/supabase';
import { SupabaseClientLike } from '../lib/realtimeStream';
import { authorizedFetch } from '../lib/apiClient';
import {
  AttackReplayDataset,
  fetchAttackReplayDataset,
  MITRE_STAGE_META,
  MITRE_STAGE_ORDER,
} from '../lib/attackReplay';

interface AttackReplayViewProps {
  onInspectEntity?: (target: string) => void;
  client?: SupabaseClientLike | null;
}

type PlaybackSpeed = 1 | 2 | 5;

export const AttackReplayView: React.FC<AttackReplayViewProps> = ({
  onInspectEntity,
  client = supabase,
}) => {
  const {
    incidents,
    loading: incidentsLoading,
    connectionState: incState,
    error: incError,
    stale: incStale,
    lastSyncedAt: incSynced,
    reload: reloadIncidents,
  } = useRealtimeIncidents({ includeNotifications: false, pageSize: 20, client });

  const {
    alerts,
    loading: alertsLoading,
    connectionState: alertState,
    error: alertError,
    stale: alertStale,
    reload: reloadAlerts,
  } = useRealtimeAlerts({ pageSize: 20, client });

  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);

  const activeIncident =
    incidents.find((i) => i.id === selectedIncidentId) || incidents[0] || null;
  const fallbackAlert = !activeIncident
    ? alerts.find((a) => a.id === selectedAlertId) || alerts[0] || null
    : null;

  const [dataset, setDataset] = useState<AttackReplayDataset | null>(null);
  const [replayLoading, setReplayLoading] = useState(false);

  const [playheadSec, setPlayheadSec] = useState(0);
  const [isPlaying, setIsPlaying] = useState(false);
  const [speed, setSpeed] = useState<PlaybackSpeed>(1);

  // Evaluation Harness state (named dataset scorecards + live labelled replay)
  const [scorecards, setScorecards] = useState<Record<string, any> | null>(null);
  const [evalRunResult, setEvalRunResult] = useState<Record<string, any> | null>(null);
  const [evalRunning, setEvalRunning] = useState(false);

  useEffect(() => {
    let cancelled = false;
    authorizedFetch('/api/eval/scorecards')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!cancelled && data) setScorecards(data);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  const handleRunLabelledReplay = async () => {
    setEvalRunning(true);
    try {
      const replayedLogs =
        dataset?.events && dataset.events.length > 0
          ? dataset.events.map((ev) => ({
              id: ev.id,
              label: (ev.sourceTable === 'alerts' ? 1 : 0) as 0 | 1,
              source_ip: ev.sourceIp || dataset.sourceIp,
              event_type: ev.title,
              payload: ev.subtitle,
            }))
          : undefined;
      const res = await authorizedFetch('/api/eval/run', {
        method: 'POST',
        body: JSON.stringify(
          replayedLogs
            ? { logs: replayedLogs, dataset: `incident_replay:${dataset?.targetLabel || dataset?.sourceIp || 'live'}` }
            : {}
        ),
      });
      if (res.ok) {
        const data = await res.json();
        setEvalRunResult(data);
      }
    } catch {
      // Non-fatal
    } finally {
      setEvalRunning(false);
    }
  };

  const evalHarnessPanel = (
    <div
      data-testid="eval-harness-panel"
      className="bg-white rounded-2xl p-6 border border-[#d4deda] shadow-xs space-y-4"
    >
      <div className="flex flex-wrap justify-between items-center gap-3">
        <div>
          <span className="text-[10px] font-extrabold uppercase tracking-wider text-[#d49b28] block">
            Reproducible Evaluation Harness
          </span>
          <h3 className="font-display text-base font-extrabold text-[#253835] m-0">
            Labelled Traffic Replay &amp; Detection / Triage Scorecard
          </h3>
        </div>
        <button
          type="button"
          onClick={() => void handleRunLabelledReplay()}
          disabled={evalRunning}
          className="bg-[#334d4a] hover:bg-[#253835] text-white px-4 py-2 rounded-full text-xs font-bold border-none cursor-pointer flex items-center gap-1.5 disabled:opacity-50"
        >
          <Play className="w-3.5 h-3.5" />
          <span>{evalRunning ? 'Replaying Labelled Logs...' : 'Run Labelled Replay'}</span>
        </button>
      </div>

      {scorecards?.zeek_eval && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div className="rounded-xl bg-[#f8faf9] border border-[#d4deda] p-3.5">
            <div className="text-[10px] font-bold uppercase text-[#6c8582]">Named Dataset &amp; Split</div>
            <div className="font-bold text-[#253835] mt-1">{scorecards.zeek_eval.dataset}</div>
            <div className="text-[11px] text-[#2d9d78] font-semibold mt-1">
              Leakage Audit: {scorecards.zeek_eval.leakage_audit?.passed ? 'PASSED (disjoint attacker IPs)' : 'FAILED'}
            </div>
          </div>
          <div className="rounded-xl bg-[#f8faf9] border border-[#d4deda] p-3.5">
            <div className="text-[10px] font-bold uppercase text-[#6c8582]">Calibrated Stack (PR-AUC)</div>
            <div className="font-mono-code font-extrabold text-lg text-[#253835] mt-1">
              {scorecards.zeek_eval.models?.calibrated_stack_v1?.prevalences?.original?.pr_auc ?? '—'}
            </div>
            <div className="text-[11px] text-[#6c8582] mt-1">
              1% prev PR-AUC: {scorecards.zeek_eval.models?.calibrated_stack_v1?.prevalences?.['1.0%']?.pr_auc ?? '—'}
            </div>
          </div>
          <div className="rounded-xl bg-[#f8faf9] border border-[#d4deda] p-3.5">
            <div className="text-[10px] font-bold uppercase text-[#6c8582]">Injection Flip Rate (OFF → ON)</div>
            <div className="font-mono-code font-extrabold text-lg text-[#2d9d78] mt-1">
              {scorecards.injection_benchmark
                ? `${scorecards.injection_benchmark.overall_defenses_off_flip_rate} → ${scorecards.injection_benchmark.overall_defenses_on_flip_rate}`
                : '—'}
            </div>
            <div className="text-[11px] text-[#6c8582] mt-1">
              {scorecards.injection_benchmark?.corpus_size ?? 0} payloads ·{' '}
              {scorecards.injection_benchmark?.per_field_type
                ? `hdr ${scorecards.injection_benchmark.per_field_type.http_header?.defenses_off_flip_rate ?? 0}→0 · dns ${scorecards.injection_benchmark.per_field_type.dns_name?.defenses_off_flip_rate ?? 0}→0 · pay ${scorecards.injection_benchmark.per_field_type.payload_snippet?.defenses_off_flip_rate ?? 0}→0`
                : 'per-field breakdown'}
            </div>
          </div>
        </div>
      )}

      {evalRunResult && (
        <div className="space-y-3 pt-2 border-t border-[#edf2f0] text-xs">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
            <div className="rounded-xl bg-[#e8f5e9] border border-[#a5d6a7] p-3">
              <div className="text-[10px] font-extrabold uppercase text-[#2d9d78]">Attacks Caught</div>
              <div className="text-lg font-extrabold text-[#1b5e20] mt-0.5">
                {evalRunResult.accuracy_report?.attacks_caught ?? evalRunResult.detection?.true_positives ?? 0}
              </div>
            </div>
            <div className="rounded-xl bg-[#fde8e8] border border-[#f8b4b4] p-3">
              <div className="text-[10px] font-extrabold uppercase text-[#d94b4b]">Attacks Missed</div>
              <div className="text-lg font-extrabold text-[#b71c1c] mt-0.5">
                {evalRunResult.accuracy_report?.attacks_missed ?? evalRunResult.detection?.false_negatives ?? 0}
              </div>
            </div>
            <div className="rounded-xl bg-[#fdf3e1] border border-[#f6d79b] p-3">
              <div className="text-[10px] font-extrabold uppercase text-[#b8821a]">False Alarms</div>
              <div className="text-lg font-extrabold text-[#9a6b0d] mt-0.5">
                {evalRunResult.accuracy_report?.false_alarms ?? evalRunResult.detection?.false_positives ?? 0}
              </div>
            </div>
            <div className="rounded-xl bg-[#f0f5f3] border border-[#d4deda] p-3">
              <div className="text-[10px] font-extrabold uppercase text-[#334d4a]">Accuracy</div>
              <div className="text-lg font-extrabold text-[#253835] mt-0.5">
                {Math.round((evalRunResult.accuracy_report?.accuracy ?? 0) * 100)}%
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div className="rounded-xl bg-[#f0f5f3] p-3.5">
              <div className="text-[10px] font-extrabold uppercase text-[#334d4a]">
                Detection Results ({evalRunResult.total_events} events)
              </div>
              <div className="font-mono-code font-bold text-[#253835] mt-1">
                Precision {evalRunResult.detection?.precision} · Recall {evalRunResult.detection?.recall} · F1 {evalRunResult.detection?.f1}
              </div>
              <div className="text-[11px] text-[#6c8582] mt-1">
                TP {evalRunResult.detection?.true_positives} / FP {evalRunResult.detection?.false_positives} / FN {evalRunResult.detection?.false_negatives}
              </div>
            </div>
            <div className="rounded-xl bg-[#f0f5f3] p-3.5">
              <div className="text-[10px] font-extrabold uppercase text-[#334d4a]">
                Constrained Triage Results
              </div>
              <div className="font-mono-code font-bold text-[#253835] mt-1">
                Verdict: {evalRunResult.triage?.verdict} ({Math.round((evalRunResult.triage?.confidence ?? 0) * 100)}%)
              </div>
              <div className="text-[11px] text-[#2d9d78] font-semibold mt-1">
                Claim Verification: {Math.round((evalRunResult.triage?.verification_rate ?? 0) * 100)}% ({evalRunResult.triage?.verified_claims_count} verified, {evalRunResult.triage?.unverified_claims_count} unverified)
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );

  useEffect(() => {
    if (!activeIncident && !fallbackAlert) {
      setDataset(null);
      return;
    }

    let cancelled = false;
    setReplayLoading(true);
    setIsPlaying(false);
    setPlayheadSec(0);

    fetchAttackReplayDataset({
      client,
      incident: activeIncident,
      fallbackAlert,
    })
      .then((res) => {
        if (!cancelled) {
          setDataset(res);
          setPlayheadSec(res.durationSeconds);
        }
      })
      .finally(() => {
        if (!cancelled) setReplayLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [activeIncident?.id, fallbackAlert?.id, client]);

  const maxSec = dataset?.durationSeconds ?? 1;

  // Real timer loop for Play/Pause at 1x / 2x / 5x speed
  useEffect(() => {
    if (!isPlaying || !dataset || dataset.events.length === 0) return;

    const interval = setInterval(() => {
      setPlayheadSec((prev) => {
        const next = prev + speed;
        if (next >= maxSec) {
          setIsPlaying(false);
          return maxSec;
        }
        return next;
      });
    }, 500);

    return () => clearInterval(interval);
  }, [isPlaying, speed, maxSec, dataset]);

  const visibleEvents = useMemo(() => {
    if (!dataset) return [];
    return dataset.events.filter((e) => e.offsetSeconds <= playheadSec);
  }, [dataset, playheadSec]);

  const activeStages = useMemo(() => {
    return new Set(visibleEvents.map((e) => e.stage));
  }, [visibleEvents]);

  const chartData = useMemo(() => {
    if (!dataset || dataset.events.length === 0) return [];
    return dataset.events.map((e) => ({
      offset: `T+${e.offsetSeconds}s`,
      kb: Number((e.bytesTotal / 1024).toFixed(2)),
      events: 1,
      active: e.offsetSeconds <= playheadSec,
    }));
  }, [dataset, playheadSec]);

  const combinedState =
    incState === 'offline' || alertState === 'offline'
      ? 'offline'
      : incState === 'error' || alertState === 'error'
        ? 'error'
        : incState === 'reconnecting' || alertState === 'reconnecting'
          ? 'reconnecting'
          : incState === 'loading' || alertState === 'loading'
            ? 'loading'
            : incState === 'stale' || alertState === 'stale'
              ? 'stale'
              : 'connected';
  const combinedError = incError || alertError;
  const combinedStale = incStale || alertStale;

  const handleRetry = () => {
    void reloadIncidents();
    void reloadAlerts();
  };

  if (incidentsLoading || alertsLoading) {
    return (
      <div className="bg-white rounded-2xl p-12 border border-[#d4deda] text-center text-[#6c8582]">
        <Loader2 className="w-8 h-8 animate-spin mx-auto mb-3 text-[#2d9d78]" />
        <p className="text-sm font-bold m-0">Loading persisted incidents and alerts for replay...</p>
      </div>
    );
  }

  if (!activeIncident && !fallbackAlert) {
    return (
      <div className="flex flex-col gap-5">
        <div className="bg-white rounded-2xl p-6 border border-[#d4deda] shadow-xs flex flex-wrap justify-between items-center gap-4">
          <div>
            <h2 className="font-display text-lg font-extrabold text-[#253835] flex items-center gap-2 m-0">
              <RotateCcw className="w-5 h-5 text-[#d49b28]" />
              <span>Incident Forensics &amp; Attack Sequence Replay</span>
            </h2>
            <p className="text-xs text-[#6c8582] m-0 mt-1">
              Chronological replay of persisted flows, alerts, triage history, and response actions.
            </p>
          </div>
          <RealtimeStatusBadge connectionState={combinedState} stale={combinedStale} />
        </div>

        <RealtimeStatusBanner
          connectionState={combinedState}
          error={combinedError}
          stale={combinedStale}
          lastSyncedAt={incSynced}
          onRetry={handleRetry}
          sourceName="Forensics Telemetry"
        />

        {evalHarnessPanel}

        <div className="bg-white rounded-2xl p-12 border border-[#d4deda] shadow-xs text-center">
          {combinedState === 'offline' ? (
            <WifiOff className="w-10 h-10 text-[#8a5d0b] mx-auto mb-3" />
          ) : combinedState === 'error' ? (
            <AlertTriangle className="w-10 h-10 text-[#a61b1b] mx-auto mb-3" />
          ) : (
            <ShieldCheck className="w-10 h-10 text-[#2d9d78] mx-auto mb-3 opacity-80" />
          )}
          <h3 className="font-display text-lg font-bold text-[#253835] mb-1">
            {combinedState === 'offline' || combinedState === 'error'
              ? 'Forensics Telemetry Unavailable'
              : 'No Security Incidents or Alerts Available for Replay'}
          </h3>
          <p className="text-xs text-[#6c8582] max-w-md mx-auto m-0">
            {combinedState === 'offline' || combinedState === 'error'
              ? combinedError || 'Unable to query incidents or alerts from Supabase.'
              : 'Persisted incidents or alerts will automatically appear here for chronological MITRE ATT&CK replay.'}
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-5">
      {evalHarnessPanel}

      {/* Header & Target Selector */}
      <div className="bg-white rounded-2xl p-6 border border-[#d4deda] shadow-xs flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
        <div>
          <h2 className="font-display text-lg font-extrabold text-[#253835] flex items-center gap-2 m-0">
            <RotateCcw className="w-5 h-5 text-[#d49b28]" />
            <span>Incident Forensics &amp; Attack Sequence Replay</span>
          </h2>
          <p className="text-xs text-[#6c8582] m-0 mt-1">
            Replaying persisted rows from <code>network_events</code>, <code>alerts</code>,{' '}
            <code>alert_status_history</code>, and <code>response_actions</code>.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {incidents.length > 0 ? (
            <select
              aria-label="Select incident to replay"
              value={activeIncident?.id || ''}
              onChange={(e) => setSelectedIncidentId(e.target.value)}
              className="bg-[#f0f5f3] text-[#253835] font-mono-code text-xs font-bold px-3 py-2 rounded-xl border border-[#d4deda] focus:outline-none"
            >
              {incidents.map((inc) => (
                <option key={inc.id} value={inc.id}>
                  {inc.id.slice(0, 8)} · {inc.title.slice(0, 36)}
                </option>
              ))}
            </select>
          ) : (
            <select
              aria-label="Select alert to replay"
              value={fallbackAlert?.id || ''}
              onChange={(e) => setSelectedAlertId(e.target.value)}
              className="bg-[#f0f5f3] text-[#253835] font-mono-code text-xs font-bold px-3 py-2 rounded-xl border border-[#d4deda] focus:outline-none"
            >
              {alerts.map((al) => (
                <option key={al.id} value={al.id}>
                  {al.id.slice(0, 8)} · {al.event.slice(0, 36)}
                </option>
              ))}
            </select>
          )}
          <RealtimeStatusBadge connectionState={combinedState} stale={combinedStale} />
        </div>
      </div>

      {dataset?.errors && dataset.errors.length > 0 && (
        <div className="bg-[#fde8e8] border border-[#f8b4b4] text-[#a61b1b] px-4 py-3 rounded-2xl text-xs font-semibold">
          {dataset.errors.join(' | ')}
        </div>
      )}

      {/* Playback Controller & MITRE Kill-Chain Strip */}
      <div className="bg-[#334d4a] text-white rounded-2xl p-6 border border-[#253835] shadow-xs space-y-5">
        <div className="flex flex-wrap justify-between items-start gap-3">
          <div>
            <span className="text-[10px] font-bold text-[#d49b28] uppercase tracking-wider block">
              REPLAY TARGET · {dataset?.targetAsset || 'asset'}
            </span>
            <h3 className="font-display text-lg font-bold text-white m-0">
              {dataset?.targetLabel || 'Loading sequence...'}
            </h3>
            {dataset?.sourceIp && dataset.sourceIp !== '0.0.0.0' && (
              <button
                onClick={() => onInspectEntity?.(dataset.sourceIp)}
                className="mt-1 text-xs font-mono-code text-[#86efac] underline bg-transparent border-none p-0 cursor-pointer"
              >
                Inspect Source IP Dossier: {dataset.sourceIp}
              </button>
            )}
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={() => {
                setIsPlaying(false);
                setPlayheadSec(0);
              }}
              aria-label="Reset replay"
              className="p-2 rounded-full bg-white/10 hover:bg-white/20 text-white border-none cursor-pointer"
            >
              <SkipBack className="w-4 h-4" />
            </button>
            <button
              onClick={() => {
                if (playheadSec >= maxSec) setPlayheadSec(0);
                setIsPlaying((p) => !p);
              }}
              disabled={!dataset || dataset.events.length === 0}
              className="px-4 py-2 rounded-full bg-[#d49b28] hover:bg-[#b8821a] text-white text-xs font-bold border-none cursor-pointer flex items-center gap-1.5 disabled:opacity-40"
            >
              {isPlaying ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
              <span>{isPlaying ? 'Pause' : 'Play'}</span>
            </button>

            <div className="bg-white/10 p-1 rounded-full flex gap-1 text-[11px] font-bold">
              {([1, 2, 5] as PlaybackSpeed[]).map((spd) => (
                <button
                  key={spd}
                  onClick={() => setSpeed(spd)}
                  className={`px-2.5 py-1 rounded-full border-none cursor-pointer ${speed === spd ? 'bg-white text-[#253835]' : 'bg-transparent text-white/75'
                    }`}
                >
                  {spd}x
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Timeline Scrubber */}
        <div>
          <input
            type="range"
            aria-label="Replay timeline scrubber"
            min={0}
            max={maxSec}
            value={Math.min(playheadSec, maxSec)}
            onChange={(e) => {
              setIsPlaying(false);
              setPlayheadSec(Number(e.target.value));
            }}
            className="w-full accent-[#d49b28] h-2 bg-white/20 rounded-lg cursor-pointer"
          />
          <div className="flex justify-between text-[11px] font-mono-code text-white/70 mt-1.5">
            <span>{dataset?.windowStartIso || ''}</span>
            <span className="text-[#d49b28] font-bold">
              T+{playheadSec}s / {maxSec}s ({visibleEvents.length}/{dataset?.events.length ?? 0}{' '}
              events)
            </span>
            <span>{dataset?.windowEndIso || ''}</span>
          </div>
        </div>

        {/* MITRE ATT&CK Kill-Chain Stage Markers */}
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
          {MITRE_STAGE_ORDER.map((stage) => {
            const meta = MITRE_STAGE_META[stage];
            const observedInWindow = dataset?.stagesObserved.includes(stage);
            const reachedByPlayhead = activeStages.has(stage);
            return (
              <div
                key={stage}
                className={`p-2.5 rounded-xl border text-[11px] transition-all ${reachedByPlayhead
                  ? 'bg-white text-[#253835] border-[#d49b28] font-bold'
                  : observedInWindow
                    ? 'bg-white/10 text-white/85 border-white/25'
                    : 'bg-white/5 text-white/40 border-white/10'
                  }`}
              >
                <div className="text-[9px] font-mono-code opacity-75">{meta.tacticId}</div>
                <div className="truncate">{meta.label}</div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Synchronized Telemetry Volume Chart & Chronological Event Feed */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="bg-white rounded-2xl p-5 border border-[#d4deda] shadow-xs">
          <h3 className="text-xs font-extrabold text-[#334d4a] uppercase tracking-wider mb-3 m-0">
            Observed Payload Volume (KB)
          </h3>
          {replayLoading ? (
            <div className="h-[200px] grid place-items-center text-xs text-[#6c8582]">
              Loading timeline telemetry...
            </div>
          ) : chartData.length === 0 ? (
            <div className="h-[200px] grid place-items-center text-xs text-[#6c8582] text-center">
              No persisted events found within this incident window.
            </div>
          ) : (
            <div className="h-[200px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#edf2f0" vertical={false} />
                  <XAxis dataKey="offset" fontSize={10} stroke="#6c8582" />
                  <YAxis fontSize={10} stroke="#6c8582" />
                  <Tooltip />
                  <Bar dataKey="kb" fill="#d49b28" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="lg:col-span-2 bg-white rounded-2xl p-5 border border-[#d4deda] shadow-xs">
          <h3 className="text-xs font-extrabold text-[#334d4a] uppercase tracking-wider mb-3 m-0">
            Chronological Forensic Timeline ({visibleEvents.length})
          </h3>
          {replayLoading ? (
            <p className="text-xs text-[#6c8582] m-0">Correlating database tables...</p>
          ) : visibleEvents.length === 0 ? (
            <p className="text-xs text-[#6c8582] m-0">
              No events up to T+{playheadSec}s. Press Play or scrub forward to inspect persisted events.
            </p>
          ) : (
            <div className="space-y-2 max-h-[340px] overflow-y-auto pr-1">
              {visibleEvents.map((ev) => {
                const stageMeta = MITRE_STAGE_META[ev.stage];
                return (
                  <div
                    key={ev.id}
                    className="p-3 rounded-xl bg-[#f8faf9] border border-[#edf2f0] text-xs flex flex-wrap justify-between items-start gap-2"
                  >
                    <div className="space-y-0.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-mono-code text-[10px] font-bold text-[#334d4a] bg-[#dce3e0] px-1.5 py-0.5 rounded">
                          T+{ev.offsetSeconds}s
                        </span>
                        <span
                          className={`text-[10px] font-bold px-2 py-0.5 rounded-full border ${stageMeta.colorClass}`}
                        >
                          {stageMeta.label}
                        </span>
                        <span className="text-[10px] font-mono-code text-[#6c8582]">
                          {ev.sourceTable}
                        </span>
                      </div>
                      <div className="font-bold text-[#253835]">{ev.title}</div>
                      <div className="text-[11px] text-[#6c8582]">{ev.subtitle}</div>
                    </div>

                    <div className="text-right font-mono-code text-[10px] text-[#6c8582]">
                      <div>{ev.timestamp}</div>
                      {ev.sourceIp && onInspectEntity && (
                        <button
                          onClick={() => onInspectEntity(ev.sourceIp!)}
                          className="mt-1 text-[#334d4a] font-bold underline bg-transparent border-none p-0 cursor-pointer"
                        >
                          Dossier: {ev.sourceIp}
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Interactive Attack Topology & Asset Graph */}
      <AttackTopologyGraph
        alerts={alerts}
        incidents={incidents}
        onInspectEntity={onInspectEntity}
      />

      {/* MITRE ATT&CK Coverage Matrix */}
      <MitreAttackMatrix alerts={alerts} incidents={incidents} />
    </div>
  );
};
