import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertStatusType,
  AnomalyEvent,
  SeverityLevel,
  TriageDebateResult,
} from '../types';
import { supabase } from '../lib/supabase';
import { authorizedFetch } from '../lib/apiClient';
import { resolveAlertMitreMappings } from '../lib/mitreAttack';
import { buildShareableUrl } from '../lib/shareableLinks';
import { logAuditAction } from '../lib/auditLogger';
import { useAuth } from '../context/AuthContext';
import { SupabaseClientLike } from '../lib/realtimeStream';
import {
  AlertDetailContextData,
  AlertTransitionResult,
  createAlertNote,
  executeAlertStatusTransition,
  fetchAlertDetailContext,
  getAllowedNextAlertStatuses,
} from '../lib/alertWorkflow';
import {
  X,
  Shield,
  Sparkles,
  AlertTriangle,
  Activity,
  CheckCircle2,
  ListChecks,
  ShieldAlert,
  Loader2,
  Clock,
  Link2,
  MessageSquare,
  History,
  Network,
  RefreshCw,
  Lock,
} from 'lucide-react';

interface AlertDetailDrawerProps {
  alert: AnomalyEvent | null;
  onClose: () => void;
  onReviewAlert?: (id: string) => void | Promise<unknown>;
  onTransitionStatus?: (
    alert: AnomalyEvent,
    nextStatus: AlertStatusType,
    reason?: string
  ) => Promise<AlertTransitionResult>;
  onAlertUpdated?: (updated: AnomalyEvent) => void;
  onReloadAlerts?: () => void;
  onTriggerToast: (msg: string) => void;
  onInspectEntity?: (target: string) => void;
  client?: SupabaseClientLike | null;
}

export interface ValidatedClaimUI {
  text: string;
  eventIds: string[];
  verified: boolean;
  reason: string;
  resolvedEventIds?: string[];
}

export interface AISecurityAnalysis {
  summary: string;
  possible_attack_type: string;
  evidence_explanation: string;
  recommended_investigation_steps: string[];
  recommended_containment_options: string[];
  confidence: number;
  triage_debate?: (TriageDebateResult & {
    claims?: ValidatedClaimUI[];
    verification_rate?: number;
  }) | null;
  investigation?: {
    verdict: string;
    confidence: number;
    summary: string;
    claims: ValidatedClaimUI[];
    verified_claims: ValidatedClaimUI[];
    unverified_claims: ValidatedClaimUI[];
    verification_rate: number;
    asset_criticality?: string;
  } | null;
  similar_cases?: Array<{
    id: string;
    source_type: string;
    source_id: string;
    title: string;
    content: string;
    similarity: number;
  }>;
}

const TRANSITION_LABELS: Record<AlertStatusType, string> = {
  UNREVIEWED: 'Reopen (Unreviewed)',
  CONFIRMED: 'Confirm Alert',
  MITIGATED: 'Mark Mitigated',
  DISMISSED: 'Dismiss Alert',
};

const TRANSITION_STYLES: Record<AlertStatusType, string> = {
  UNREVIEWED: 'bg-[#f0f5f3] text-[#334d4a] border border-[#c2d1cc] hover:bg-[#dce3e0]',
  CONFIRMED: 'bg-[#d49b28] text-white border-none hover:bg-[#b8821a]',
  MITIGATED: 'bg-[#2d9d78] text-white border-none hover:bg-[#248263]',
  DISMISSED: 'bg-[#6c8582] text-white border-none hover:bg-[#566b68]',
};

export const AlertDetailDrawer: React.FC<AlertDetailDrawerProps> = ({
  alert,
  onClose,
  onTransitionStatus,
  onAlertUpdated,
  onReloadAlerts,
  onTriggerToast,
  onInspectEntity,
  client = supabase,
}) => {
  const { profile, permissions, role } = useAuth();

  const [detailContext, setDetailContext] = useState<AlertDetailContextData | null>(null);
  const [contextLoading, setContextLoading] = useState(false);

  const [transitionReason, setTransitionReason] = useState('');
  const [isTransitioning, setIsTransitioning] = useState(false);
  const [transitionError, setTransitionError] = useState<string | null>(null);
  const [isConflictError, setIsConflictError] = useState(false);

  const [noteInput, setNoteInput] = useState('');
  const [isSavingNote, setIsSavingNote] = useState(false);
  const [noteError, setNoteError] = useState<string | null>(null);

  const [analysis, setAnalysis] = useState<AISecurityAnalysis | null>(null);
  const [isGenerating, setIsGenerating] = useState(false);
  const [analysisError, setAnalysisError] = useState<string | null>(null);
  const [autonomyMode, setAutonomyMode] = useState<'auto' | 'approve' | 'observe'>('approve');

  useEffect(() => {
    if (!alert) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [alert, onClose]);

  const loadContext = useCallback(async () => {
    if (!alert) return;
    setContextLoading(true);
    try {
      const ctx = await fetchAlertDetailContext({ client, alert });
      setDetailContext(ctx);
    } finally {
      setContextLoading(false);
    }
  }, [alert, client]);

  useEffect(() => {
    if (!alert) {
      setDetailContext(null);
      setTransitionError(null);
      setIsConflictError(false);
      setNoteError(null);
      setAnalysis(null);
      setAnalysisError(null);
      return;
    }
    setTransitionReason('');
    setTransitionError(null);
    setIsConflictError(false);
    setNoteError(null);
    setAnalysis(null);
    setAnalysisError(null);
    void loadContext();
    let cancelled = false;
    authorizedFetch('/api/policy/autonomy')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!cancelled && (data?.autonomy === 'auto' || data?.autonomy === 'approve' || data?.autonomy === 'observe')) {
          setAutonomyMode(data.autonomy);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [alert?.id, alert?.version, alert?.status, loadContext]);

  if (!alert) return null;

  const currentVersion = alert.version ?? 1;
  const allowedNextStatuses = getAllowedNextAlertStatuses(alert.status);

  const handleTransitionClick = async (nextStatus: AlertStatusType) => {
    if (!permissions.canTriageAlerts) {
      setTransitionError(
        `Unauthorized: Role '${role}' is read-only and cannot change alert status.`
      );
      return;
    }

    setIsTransitioning(true);
    setTransitionError(null);
    setIsConflictError(false);

    try {
      const result: AlertTransitionResult = onTransitionStatus
        ? await onTransitionStatus(alert, nextStatus, transitionReason)
        : await executeAlertStatusTransition({
            client,
            alertId: alert.id,
            currentStatus: alert.status,
            newStatus: nextStatus,
            expectedVersion: currentVersion,
            reason: transitionReason,
            actor: {
              role,
              email: profile?.email,
              name: profile?.name,
            },
          });

      if (!result.ok || !result.alert) {
        setTransitionError(result.error || 'Failed to persist status transition.');
        setIsConflictError(result.code === 'CONFLICT');
        return;
      }

      setTransitionReason('');
      onAlertUpdated?.(result.alert);
      onTriggerToast(
        `Alert ${alert.id} transitioned to ${result.alert.status} (v${result.alert.version ?? currentVersion + 1})`
      );
      await loadContext();
    } finally {
      setIsTransitioning(false);
    }
  };

  const handleSaveNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!permissions.canTriageAlerts) {
      setNoteError(`Unauthorized: Role '${role}' is read-only and cannot add investigation notes.`);
      return;
    }

    setNoteError(null);
    setIsSavingNote(true);
    try {
      const res = await createAlertNote({
        client,
        alertId: alert.id,
        note: noteInput,
        actor: {
          role,
          email: profile?.email,
          name: profile?.name,
        },
      });

      if (!res.ok || !res.note) {
        setNoteError(res.error || 'Failed to persist investigation note.');
        return;
      }

      setNoteInput('');
      setDetailContext((prev) =>
        prev ? { ...prev, notes: [res.note!, ...prev.notes] } : prev
      );
      onTriggerToast('Investigation note persisted to database');
    } finally {
      setIsSavingNote(false);
    }
  };

  const handleGenerateAnalysis = async () => {
    if (!permissions.canTriggerAIAnalysis) {
      setAnalysisError(`Unauthorized: Role '${role}' cannot trigger AI security analysis.`);
      return;
    }

    setIsGenerating(true);
    setAnalysisError(null);

    try {
      const res = await authorizedFetch('/api/analyze-alert', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ alert }),
      });

      if (!res.ok) {
        throw new Error(`Analysis endpoint returned HTTP ${res.status}`);
      }

      const data: AISecurityAnalysis = await res.json();
      setAnalysis(data);
      logAuditAction({
        user: profile?.email || 'ANALYST',
        action: 'AI_ANALYSIS_GENERATED',
        entity: alert.id,
        old_value: null,
        new_value: {
          confidence: data.confidence,
          possible_attack_type: data.possible_attack_type,
          summary: data.summary,
        },
      });
      onTriggerToast(`AI Security Analysis generated for ${alert.id}`);
    } catch (err: any) {
      setAnalysisError(
        err?.message || 'Unable to generate AI analysis from /api/analyze-alert.'
      );
    } finally {
      setIsGenerating(false);
    }
  };

  const getSeverityStyle = (severity: SeverityLevel) => {
    switch (severity) {
      case 'CRITICAL':
        return 'bg-[#fde8e8] text-[#d94b4b] border-[#f8b4b4]';
      case 'HIGH':
        return 'bg-[#fdf3e1] text-[#b8821a] border-[#f6d79b]';
      case 'MEDIUM':
        return 'bg-[#e3f2fd] text-[#1976d2] border-[#90caf9]';
      case 'LOW':
        return 'bg-[#e8f5e9] text-[#2d9d78] border-[#a5d6a7]';
    }
  };

  const geoDisplay =
    !alert.geoOrigin || alert.geoOrigin.toUpperCase() === 'UNKNOWN'
      ? 'Unattributed (No GeoIP)'
      : alert.geoOrigin;

  return (
    <div className="fixed inset-0 z-50 bg-black/50 backdrop-blur-xs flex justify-end animate-in fade-in duration-200">
      <div
        role="dialog"
        aria-modal="true"
        aria-label={`Alert detail view for ${alert.event}`}
        className="bg-white w-full max-w-3xl h-full flex flex-col shadow-2xl border-l border-[#d4deda] overflow-hidden"
      >
        {/* Header */}
        <div className="p-6 bg-[#334d4a] text-white flex justify-between items-start shrink-0">
          <div>
            <div className="flex flex-wrap items-center gap-2 mb-2">
              <span className="font-mono-code text-[11px] bg-white/10 text-white/90 px-2.5 py-0.5 rounded-md font-bold tracking-wide">
                {alert.id}
              </span>
              <span
                className={`text-[10px] font-extrabold px-2.5 py-0.5 rounded-full border uppercase ${getSeverityStyle(
                  alert.severity
                )}`}
              >
                {alert.severity}
              </span>
              <span
                className={`text-[10px] font-bold px-2.5 py-0.5 rounded-full uppercase ${
                  alert.status === 'CONFIRMED' || alert.status === 'MITIGATED'
                    ? 'bg-[#2d9d78]/20 text-[#6ce0b8] border border-[#2d9d78]/40'
                    : 'bg-white/10 text-white/80 border border-white/20'
                }`}
              >
                {alert.status}
              </span>
              <span className="text-[10px] font-mono-code bg-white/10 text-white/80 px-2 py-0.5 rounded">
                v{currentVersion}
              </span>
            </div>
            <h2 className="font-display text-xl font-bold text-white tracking-tight m-0">
              {alert.event}
            </h2>
            <p className="text-xs text-white/75 mt-1 m-0">
              Target Asset: <span className="text-[#d49b28] font-semibold">{alert.asset}</span> · Source:{' '}
              {onInspectEntity ? (
                <button
                  type="button"
                  onClick={() => onInspectEntity(alert.ip)}
                  className="font-mono-code text-white underline decoration-dotted hover:text-[#d49b28] bg-transparent border-none p-0 cursor-pointer"
                >
                  {alert.ip}
                </button>
              ) : (
                <span className="font-mono-code text-white">{alert.ip}</span>
              )}
              {alert.sourcePort != null ? `:${alert.sourcePort}` : ''}
              {alert.destIp && (
                <>
                  {' '}
                  →{' '}
                  {onInspectEntity ? (
                    <button
                      type="button"
                      onClick={() => onInspectEntity(alert.destIp!)}
                      className="font-mono-code text-white underline decoration-dotted hover:text-[#d49b28] bg-transparent border-none p-0 cursor-pointer"
                    >
                      {alert.destIp}
                    </button>
                  ) : (
                    <span className="font-mono-code text-white">{alert.destIp}</span>
                  )}
                  {alert.destinationPort != null ? `:${alert.destinationPort}` : ''}
                </>
              )}
            </p>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => {
                if (typeof window === 'undefined' || !navigator?.clipboard) return;
                const url = buildShareableUrl(window.location.origin, window.location.pathname, {
                  tab: 'alerts',
                  alertId: alert.id,
                });
                void navigator.clipboard.writeText(url);
                onTriggerToast?.('Shareable alert link copied to clipboard.');
              }}
              aria-label="Copy shareable alert link"
              className="text-white/80 hover:text-white bg-white/10 hover:bg-white/20 px-3 py-1.5 rounded-full text-[11px] font-bold border-none cursor-pointer flex items-center gap-1.5 transition-all"
            >
              <Link2 className="w-3.5 h-3.5" />
              <span>Copy Link</span>
            </button>
            <button
              onClick={onClose}
              aria-label="Close detail drawer"
              className="text-white/70 hover:text-white bg-white/10 hover:bg-white/20 p-2 rounded-full border-none cursor-pointer transition-all"
            >
            <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* Scrollable Drawer Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-5 bg-[#e8eceb]/40">
          {detailContext?.warnings && detailContext.warnings.length > 0 && (
            <div className="bg-[#fdf3e1] border border-[#f0cf8e] text-[#8a5d0b] px-4 py-2.5 rounded-xl text-xs font-medium">
              {detailContext.warnings.join(' ')}
            </div>
          )}

          {/* 0. Plain-Language Verdict Card */}
          {(() => {
            const debate = analysis?.triage_debate || alert.triage_debate;
            const claims: ValidatedClaimUI[] =
              analysis?.investigation?.claims || (debate as any)?.claims || [];
            const verdictText =
              analysis?.investigation?.verdict ||
              debate?.arbiter?.final_verdict ||
              (alert.severity === 'CRITICAL' || alert.severity === 'HIGH'
                ? 'LIKELY THREAT — REVIEW'
                : 'LOW-RISK ANOMALY');
            const confidencePct = Math.round(
              analysis?.investigation?.confidence ??
                (debate?.arbiter?.calibrated_confidence != null
                  ? debate.arbiter.calibrated_confidence * 100
                  : alert.confidence)
            );
            const rawAttrs = Array.isArray((alert.rawEvent as any)?.top_contributing_features)
              ? ((alert.rawEvent as any).top_contributing_features as Array<Record<string, any>>)
              : Array.isArray((alert.rawEvent as any)?.shap_attributions)
              ? ((alert.rawEvent as any).shap_attributions as Array<Record<string, any>>)
              : [];

            const reasons: Array<{ text: string; verified?: boolean }> =
              claims.length > 0
                ? claims.slice(0, 3).map((c) => ({ text: c.text, verified: c.verified }))
                : rawAttrs.length > 0
                ? rawAttrs.slice(0, 3).map((a) => ({
                    text:
                      a.plain_language ||
                      a.sentence ||
                      `${String(a.feature || 'Feature')} shifted score (${Number(a.contribution ?? a.shap_value ?? 0).toFixed(2)})`,
                  }))
                : [
                    { text: `Triggered ${alert.ruleName || alert.event} on ${alert.asset}` },
                    { text: `Source ${alert.ip} (${alert.attackVector || alert.protocol || 'network flow'})` },
                    { text: alert.payloadSnippet ? `Evidence: ${alert.payloadSnippet.slice(0, 90)}` : `Confidence ${alert.confidence}% (${alert.severity})` },
                  ];

            const autonomyBadge =
              autonomyMode === 'auto'
                ? 'bg-[#e8f5e9] text-[#1b5e20] border-[#a5d6a7]'
                : autonomyMode === 'observe'
                ? 'bg-[#fde8e8] text-[#a61b1b] border-[#f8b4b4]'
                : 'bg-[#fdf3e1] text-[#8a5d0a] border-[#f0cf8e]';

            return (
              <div
                data-testid="verdict-card"
                className="bg-white p-5 rounded-2xl border-2 border-[#334d4a]/20 shadow-xs space-y-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <span className="text-[10px] font-extrabold text-[#6c8582] uppercase tracking-wider block">
                      Plain-Language Verdict
                    </span>
                    <div className="flex items-center gap-2 mt-0.5">
                      <span className="text-base font-extrabold text-[#253835]">
                        {verdictText}
                      </span>
                      <span className="text-xs font-mono-code font-bold text-[#d49b28]">
                        {confidencePct}% confidence
                      </span>
                    </div>
                  </div>
                  <span
                    className={`text-[10px] font-extrabold uppercase px-2.5 py-1 rounded-full border ${autonomyBadge}`}
                  >
                    Autonomy: {autonomyMode === 'observe' ? 'OBSERVE-ONLY' : autonomyMode === 'approve' ? 'ADVISORY-ONLY (APPROVE)' : 'AUTO'}
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-3 text-[11px] font-bold">
                  <span className="text-[#2d9d78]">
                    Verified Evidence: {reasons.filter((r) => r.verified === true).length}
                  </span>
                  <span className="text-[#6c8582]">·</span>
                  <span className={reasons.some((r) => r.verified === false) ? 'text-[#a61b1b]' : 'text-[#6c8582]'}>
                    Unverified Claims: {reasons.filter((r) => r.verified === false).length}
                  </span>
                </div>

                <ul className="space-y-1.5 m-0 pl-0 list-none">
                  {reasons.map((r, i) => (
                    <li
                      key={i}
                      className="flex items-start gap-2 text-xs text-[#253835] bg-[#f8faf9] px-3 py-2 rounded-xl border border-[#edf2f0]"
                    >
                      {r.verified === true ? (
                        <CheckCircle2 className="w-4 h-4 text-[#2d9d78] shrink-0 mt-0.5" />
                      ) : r.verified === false ? (
                        <AlertTriangle className="w-4 h-4 text-[#d94b4b] shrink-0 mt-0.5" />
                      ) : (
                        <Activity className="w-4 h-4 text-[#334d4a] shrink-0 mt-0.5" />
                      )}
                      <span>{r.text}</span>
                    </li>
                  ))}
                </ul>
              </div>
            );
          })()}

          {/* 1. Stored Network Endpoints, Rule & Attribution */}
          <div className="bg-white p-5 rounded-2xl border border-[#d4deda] shadow-xs">
            <h3 className="text-xs font-extrabold text-[#334d4a] uppercase tracking-wider mb-3 flex items-center gap-2 m-0">
              <Activity className="w-4 h-4 text-[#d49b28]" />
              <span>Stored Telemetry & Attribution</span>
            </h3>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs mt-3">
              <div>
                <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                  Source IP / Port
                </span>
                <span className="font-mono-code font-bold text-[#253835]">
                  {alert.ip}
                  {alert.sourcePort != null ? `:${alert.sourcePort}` : ''}
                </span>
              </div>
              <div>
                <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                  Destination IP / Port
                </span>
                <span className="font-mono-code font-bold text-[#253835]">
                  {alert.destIp
                    ? `${alert.destIp}${alert.destinationPort != null ? `:${alert.destinationPort}` : ''}`
                    : 'Not recorded'}
                </span>
              </div>
              <div>
                <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                  Protocol / Collector
                </span>
                <span className="font-semibold text-[#334d4a]">
                  {alert.protocol || 'N/A'} · {alert.source || 'Unknown source'}
                </span>
              </div>
              <div>
                <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                  Confidence Score
                </span>
                <span className="font-extrabold text-[#d49b28]">{alert.confidence}%</span>
              </div>
              <div>
                <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                  Attack Vector
                </span>
                <span className="font-semibold text-[#334d4a]">
                  {alert.attackVector || 'Not specified'}
                </span>
              </div>
              <div>
                <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                  Geo Attribution
                </span>
                <span className="font-semibold text-[#253835]">{geoDisplay}</span>
              </div>
              <div>
                <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                  CVE Reference
                </span>
                <span className="font-mono-code font-semibold text-[#334d4a]">
                  {alert.cveId || 'None'}
                </span>
              </div>
              <div>
                <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                  Last Reviewed By
                </span>
                <span className="font-semibold text-[#253835] break-all">
                  {alert.reviewedBy || 'Unreviewed'}
                </span>
              </div>
            </div>

            {/* Timestamps Bar */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-[11px] mt-4 pt-3 border-t border-[#edf2f0]">
              <div>
                <span className="text-[10px] font-bold text-[#6c8582] uppercase flex items-center gap-1">
                  <Clock className="w-3 h-3" /> Event Time
                </span>
                <span className="font-mono-code text-[#253835]">{alert.timestamp}</span>
              </div>
              <div>
                <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                  Detected At
                </span>
                <span className="font-mono-code text-[#253835]">
                  {alert.detectedAt || alert.timestamp}
                </span>
              </div>
              <div>
                <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                  Created At
                </span>
                <span className="font-mono-code text-[#253835]">
                  {alert.createdAt || 'Not recorded'}
                </span>
              </div>
              <div>
                <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                  Updated At
                </span>
                <span className="font-mono-code text-[#253835]">
                  {alert.updatedAt || 'Not modified'}
                </span>
              </div>
            </div>

            {/* Stored Payload & Raw Evidence */}
            <div className="mt-4 space-y-2.5">
              <div className="bg-[#253835] text-[#86efac] p-3.5 rounded-xl font-mono-code text-[11px] overflow-x-auto border border-[#334d4a]">
                <span className="text-[10px] text-white/60 block font-sans mb-1 font-bold uppercase">
                  Stored Payload / Evidence Snippet
                </span>
                {alert.payloadSnippet || 'No payload snippet stored'}
              </div>

              {(() => {
                const raw = (alert.rawEvent || {}) as Record<string, any>;
                const mitreMappings = resolveAlertMitreMappings({
                  ruleId: alert.ruleId ?? undefined,
                  attackVector: alert.attackVector,
                  raw_event: raw,
                });
                const rep = raw.reputation_enrichment as Record<string, any> | undefined;
                const recAction = raw.recommended_action as string | undefined;
                if (mitreMappings.length === 0 && !rep && !recAction) return null;
                return (
                  <div className="bg-[#f8faf9] border border-[#d4deda] rounded-xl p-3.5 text-xs space-y-2.5">
                    {mitreMappings.length > 0 && (
                      <div>
                        <span className="text-[10px] font-bold text-[#6c8582] uppercase block mb-1">
                          MITRE ATT&amp;CK Mappings
                        </span>
                        <div className="space-y-1.5">
                          {mitreMappings.map((m) => (
                            <div key={m.technique_id} className="bg-white border border-[#d4deda] rounded-lg p-2">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <span className="font-mono-code font-bold text-[#253835]">
                                  {m.technique_id} · {m.technique_name} ({m.tactic})
                                </span>
                                <a
                                  href={m.url}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="text-[11px] font-mono-code text-[#2b6cb0] underline"
                                >
                                  attack.mitre.org
                                </a>
                              </div>
                              <p className="text-[11px] text-[#6c8582] m-0 mt-0.5">{m.rationale}</p>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                    {rep && (
                      <div className="flex flex-wrap items-center justify-between gap-2 bg-white border border-[#d4deda] rounded-lg p-2">
                        <div>
                          <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                            IP / Domain Reputation ({rep.indicator || alert.ip})
                          </span>
                          <span className="text-[11px] text-[#253835] font-semibold">
                            Status: <span className="uppercase">{String(rep.reputation_status || 'unknown')}</span>
                            {rep.provider ? ` · Provider: ${rep.provider}` : ''}
                            {rep.confidence_score !== null && rep.confidence_score !== undefined
                              ? ` · Score: ${rep.confidence_score}/100`
                              : ''}
                          </span>
                        </div>
                        {rep.reference && (
                          <a
                            href={String(rep.reference)}
                            target="_blank"
                            rel="noreferrer"
                            className="text-[11px] font-mono-code text-[#2b6cb0] underline"
                          >
                            Intel Reference
                          </a>
                        )}
                      </div>
                    )}
                    {recAction && (
                      <div className="bg-white border border-[#d4deda] rounded-lg p-2">
                        <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                          Recommended Action
                        </span>
                        <span className="text-[11px] text-[#253835]">{recAction}</span>
                      </div>
                    )}
                  </div>
                );
              })()}

              {alert.rawEvent && (
                <details className="bg-[#f8faf9] border border-[#d4deda] rounded-xl p-3 text-xs">
                  <summary className="font-bold text-[#334d4a] cursor-pointer">
                    Raw Stored Event JSON
                  </summary>
                  <pre className="mt-2 text-[11px] font-mono-code text-[#253835] overflow-x-auto m-0">
                    {JSON.stringify(alert.rawEvent, null, 2)}
                  </pre>
                </details>
              )}
            </div>
          </div>

          {/* 2. Detection Rule & Incident Relationship */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="bg-white p-4 rounded-2xl border border-[#d4deda] shadow-xs">
              <h3 className="text-xs font-extrabold text-[#334d4a] uppercase tracking-wider mb-2 flex items-center gap-1.5 m-0">
                <Shield className="w-4 h-4 text-[#d49b28]" />
                <span>Detection Rule</span>
              </h3>
              {detailContext?.errors.rule ? (
                <p className="text-xs text-[#a61b1b] m-0">{detailContext.errors.rule}</p>
              ) : alert.ruleId || alert.ruleName || detailContext?.matchedRule ? (
                <div className="space-y-1 text-xs">
                  <p className="font-bold text-[#253835] m-0">
                    {detailContext?.matchedRule?.name || alert.ruleName || 'Matched Signature'}
                  </p>
                  {alert.ruleId && (
                    <p className="font-mono-code text-[11px] text-[#6c8582] m-0">
                      Rule ID: {alert.ruleId}
                    </p>
                  )}
                  {detailContext?.matchedRule && (
                    <p className="font-mono-code text-[11px] text-[#334d4a] m-0">
                      Action: {detailContext.matchedRule.action} · Status:{' '}
                      {detailContext.matchedRule.status}
                    </p>
                  )}
                </div>
              ) : (
                <p className="text-xs text-[#6c8582] m-0">
                  No rule identifier recorded on this alert.
                </p>
              )}
            </div>

            <div className="bg-white p-4 rounded-2xl border border-[#d4deda] shadow-xs">
              <h3 className="text-xs font-extrabold text-[#334d4a] uppercase tracking-wider mb-2 flex items-center gap-1.5 m-0">
                <Link2 className="w-4 h-4 text-[#d49b28]" />
                <span>Incident Relationship</span>
              </h3>
              {contextLoading && !detailContext ? (
                <p className="text-xs text-[#6c8582] m-0">Checking linked incidents...</p>
              ) : detailContext?.errors.incident ? (
                <p className="text-xs text-[#a61b1b] m-0">{detailContext.errors.incident}</p>
              ) : detailContext?.relatedIncident ? (
                <div className="space-y-1 text-xs">
                  <p className="font-bold text-[#253835] m-0">
                    {detailContext.relatedIncident.title}
                  </p>
                  <p className="font-mono-code text-[11px] text-[#6c8582] m-0">
                    ID: {detailContext.relatedIncident.id} · Status:{' '}
                    {detailContext.relatedIncident.status} · Severity:{' '}
                    {detailContext.relatedIncident.severity}
                  </p>
                </div>
              ) : (
                <p className="text-xs text-[#6c8582] m-0">
                  No persisted incident is linked to this alert.
                </p>
              )}
            </div>
          </div>

          {/* 3. Status Transition Controls (DB-enforced & Optimistic Concurrency) */}
          <div className="bg-white p-5 rounded-2xl border border-[#d4deda] shadow-xs">
            <div className="flex flex-wrap justify-between items-center gap-2 mb-3">
              <h3 className="text-xs font-extrabold text-[#334d4a] uppercase tracking-wider flex items-center gap-1.5 m-0">
                <CheckCircle2 className="w-4 h-4 text-[#2d9d78]" />
                <span>Alert Workflow Transition</span>
              </h3>
              <span className="text-[11px] font-mono-code text-[#6c8582]">
                Current: <b>{alert.status}</b> · Version: <b>v{currentVersion}</b>
              </span>
            </div>

            {!permissions.canTriageAlerts ? (
              <div className="flex items-center gap-2 bg-[#f8faf9] border border-[#d4deda] text-[#6c8582] px-3.5 py-2.5 rounded-xl text-xs">
                <Lock className="w-4 h-4 shrink-0" />
                <span>
                  Read-only role (<b>{role}</b>) cannot modify alert state or persist transitions.
                </span>
              </div>
            ) : (
              <div className="space-y-3">
                <input
                  type="text"
                  value={transitionReason}
                  onChange={(e) => setTransitionReason(e.target.value)}
                  placeholder="Optional transition justification (persisted to status history)..."
                  className="w-full px-3.5 py-2 rounded-xl border border-[#d4deda] text-xs text-[#253835] bg-[#f8faf9] focus:outline-none focus:border-[#334d4a]"
                />
                <div className="flex flex-wrap gap-2">
                  {allowedNextStatuses.map((nextStatus) => (
                    <button
                      key={nextStatus}
                      disabled={isTransitioning}
                      onClick={() => void handleTransitionClick(nextStatus)}
                      className={`px-4 py-2 rounded-full text-xs font-bold cursor-pointer transition-colors disabled:opacity-50 ${TRANSITION_STYLES[nextStatus]}`}
                    >
                      {isTransitioning ? 'Persisting...' : TRANSITION_LABELS[nextStatus]}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {transitionError && (
              <div
                role="alert"
                className="mt-3 bg-[#fde8e8] border border-[#f8b4b4] text-[#a61b1b] px-3.5 py-2.5 rounded-xl text-xs flex flex-wrap items-center justify-between gap-2"
              >
                <span className="font-semibold">{transitionError}</span>
                {isConflictError && onReloadAlerts && (
                  <button
                    onClick={() => {
                      onReloadAlerts();
                      void loadContext();
                    }}
                    className="px-3 py-1 rounded-full bg-[#a61b1b] text-white text-[11px] font-bold border-none cursor-pointer flex items-center gap-1"
                  >
                    <RefreshCw className="w-3 h-3" /> Reload Latest
                  </button>
                )}
              </div>
            )}
          </div>

          {/* 4. Related Network Events */}
          <div className="bg-white p-5 rounded-2xl border border-[#d4deda] shadow-xs">
            <h3 className="text-xs font-extrabold text-[#334d4a] uppercase tracking-wider mb-3 flex items-center gap-1.5 m-0">
              <Network className="w-4 h-4 text-[#d49b28]" />
              <span>Related Network Events ({detailContext?.relatedEvents.length ?? 0})</span>
            </h3>
            {contextLoading && !detailContext ? (
              <p className="text-xs text-[#6c8582] m-0">Querying related network events...</p>
            ) : detailContext?.errors.events ? (
              <p className="text-xs text-[#a61b1b] m-0">{detailContext.errors.events}</p>
            ) : !detailContext || detailContext.relatedEvents.length === 0 ? (
              <p className="text-xs text-[#6c8582] m-0">
                No correlated rows in <code>public.network_events</code> for {alert.ip}.
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-[11px] border-collapse">
                  <thead>
                    <tr className="border-b border-[#d4deda] text-[#6c8582] text-left">
                      <th className="py-1.5 pr-2">TIME</th>
                      <th className="py-1.5 pr-2">TYPE</th>
                      <th className="py-1.5 pr-2">ENDPOINT FLOW</th>
                      <th className="py-1.5 text-right">BYTES / PKTS</th>
                    </tr>
                  </thead>
                  <tbody>
                    {detailContext.relatedEvents.map((ev) => (
                      <tr key={ev.id} className="border-b border-[#edf2f0]">
                        <td className="py-1.5 pr-2 font-mono-code text-[#6c8582]">
                          {ev.timestamp}
                        </td>
                        <td className="py-1.5 pr-2 font-bold text-[#334d4a]">
                          {ev.event_type || ev.protocol || 'event'}
                        </td>
                        <td className="py-1.5 pr-2 font-mono-code text-[#253835]">
                          {ev.source_ip || 'N/A'} → {ev.destination_ip || 'N/A'}
                        </td>
                        <td className="py-1.5 text-right font-mono-code text-[#253835]">
                          {(ev.bytes_in || 0) + (ev.bytes_out || 0)}B /{' '}
                          {(ev.packets_in || 0) + (ev.packets_out || 0)}p
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* 5. Investigation Notes */}
          <div className="bg-white p-5 rounded-2xl border border-[#d4deda] shadow-xs">
            <h3 className="text-xs font-extrabold text-[#334d4a] uppercase tracking-wider mb-3 flex items-center gap-1.5 m-0">
              <MessageSquare className="w-4 h-4 text-[#d49b28]" />
              <span>Investigation Notes ({detailContext?.notes.length ?? 0})</span>
            </h3>

            <form onSubmit={handleSaveNote} className="space-y-2 mb-4">
              <textarea
                rows={2}
                value={noteInput}
                disabled={!permissions.canTriageAlerts || isSavingNote}
                onChange={(e) => setNoteInput(e.target.value)}
                placeholder={
                  permissions.canTriageAlerts
                    ? 'Record verified investigation findings (persisted with analyst identity)...'
                    : 'Read-only role cannot add investigation notes.'
                }
                className="w-full px-3.5 py-2 rounded-xl border border-[#d4deda] text-xs text-[#253835] bg-[#f8faf9] focus:outline-none focus:border-[#334d4a]"
              />
              <div className="flex justify-between items-center gap-2">
                {noteError ? (
                  <span className="text-xs font-semibold text-[#a61b1b]">{noteError}</span>
                ) : (
                  <span className="text-[11px] text-[#6c8582]">
                    Attributed as {profile?.email || role}
                  </span>
                )}
                <button
                  type="submit"
                  disabled={!permissions.canTriageAlerts || isSavingNote}
                  className="px-4 py-1.5 rounded-full bg-[#334d4a] hover:bg-[#253835] text-white text-xs font-bold border-none cursor-pointer disabled:opacity-50"
                >
                  {isSavingNote ? 'Saving Note...' : 'Save Investigation Note'}
                </button>
              </div>
            </form>

            {detailContext?.errors.notes ? (
              <p className="text-xs text-[#a61b1b] m-0">{detailContext.errors.notes}</p>
            ) : !detailContext || detailContext.notes.length === 0 ? (
              <p className="text-xs text-[#6c8582] m-0">No investigation notes recorded yet.</p>
            ) : (
              <div className="space-y-2">
                {detailContext.notes.map((n) => (
                  <div
                    key={n.id}
                    className="p-3 rounded-xl bg-[#f8faf9] border border-[#edf2f0] text-xs"
                  >
                    <div className="flex justify-between items-center gap-2 text-[10px] text-[#6c8582] mb-1">
                      <span className="font-bold text-[#334d4a]">
                        {n.author_name || n.author_email}{' '}
                        {n.author_role ? `(${n.author_role})` : ''}
                      </span>
                      <span className="font-mono-code">{n.created_at}</span>
                    </div>
                    <p className="text-[#253835] m-0 whitespace-pre-wrap">{n.note}</p>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* 6. Status History Timeline */}
          <div className="bg-white p-5 rounded-2xl border border-[#d4deda] shadow-xs">
            <h3 className="text-xs font-extrabold text-[#334d4a] uppercase tracking-wider mb-3 flex items-center gap-1.5 m-0">
              <History className="w-4 h-4 text-[#d49b28]" />
              <span>Status History ({detailContext?.history.length ?? 0})</span>
            </h3>
            {detailContext?.errors.history ? (
              <p className="text-xs text-[#a61b1b] m-0">{detailContext.errors.history}</p>
            ) : !detailContext || detailContext.history.length === 0 ? (
              <p className="text-xs text-[#6c8582] m-0">No status transitions recorded yet.</p>
            ) : (
              <div className="space-y-2">
                {detailContext.history.map((h) => (
                  <div
                    key={h.id}
                    className="p-3 rounded-xl bg-[#f8faf9] border border-[#edf2f0] text-xs flex flex-wrap justify-between gap-2"
                  >
                    <div>
                      <span className="font-bold text-[#253835]">
                        {h.previous_status} → {h.new_status}
                      </span>{' '}
                      <span className="font-mono-code text-[10px] text-[#6c8582]">
                        (v{h.version_after})
                      </span>
                      {h.reason && (
                        <p className="text-[#6c8582] mt-0.5 mb-0 text-[11px]">{h.reason}</p>
                      )}
                    </div>
                    <div className="text-right text-[10px] text-[#6c8582]">
                      <div className="font-semibold text-[#334d4a]">
                        {h.changed_by_name || h.changed_by}
                      </div>
                      <div className="font-mono-code">{h.created_at}</div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* 7. Optional Analyst-Triggered AI Security Analysis */}
          <div className="bg-white rounded-2xl border border-[#d4deda] p-5 shadow-xs">
            <div className="flex flex-wrap justify-between items-center gap-3 border-b border-[#edf2f0] pb-3 mb-4">
              <div className="flex items-center gap-2">
                <div className="p-2 bg-[#334d4a] text-[#d49b28] rounded-xl">
                  <Sparkles className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="font-display font-extrabold text-sm text-[#253835] m-0">
                    Advisory AI Triage Brief
                  </h3>
                  <p className="text-[11px] text-[#6c8582] m-0">
                    Analyst-triggered correlation brief via /api/analyze-alert
                  </p>
                </div>
              </div>

              <button
                onClick={handleGenerateAnalysis}
                disabled={isGenerating || !permissions.canTriggerAIAnalysis}
                className="bg-[#334d4a] hover:bg-[#253835] text-white px-4 py-2 rounded-full font-bold text-xs border-none cursor-pointer flex items-center gap-1.5 disabled:opacity-50"
              >
                {isGenerating ? (
                  <>
                    <Loader2 className="w-3.5 h-3.5 animate-spin text-[#d49b28]" />
                    <span>Analyzing...</span>
                  </>
                ) : (
                  <>
                    <Sparkles className="w-3.5 h-3.5 text-[#d49b28]" />
                    <span>{analysis ? 'Re-run Analysis' : 'Generate Advisory Brief'}</span>
                  </>
                )}
              </button>
            </div>

            {analysisError && (
              <div className="bg-[#fde8e8] border border-[#f8b4b4] text-[#a61b1b] p-3 rounded-xl text-xs mb-3 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{analysisError}</span>
              </div>
            )}

            {analysis && !isGenerating && (
              <div className="space-y-3 text-xs">
                {(analysis.triage_debate || alert.triage_debate) && (() => {
                  const debate = (analysis.triage_debate || alert.triage_debate)!;
                  const uncertaintyPct = Math.round((debate.arbiter?.uncertainty_score ?? 0) * 100);
                  return (
                    <div className="space-y-3 pt-1">
                      {debate.arbiter?.disagreement && (
                        <div className="bg-[#fdf3e1] border border-[#d49b28] text-[#8a5d0a] px-3.5 py-2.5 rounded-xl text-xs font-bold flex items-center gap-2">
                          <AlertTriangle className="w-4 h-4 text-[#d49b28] shrink-0" />
                          <span>Agents disagree — human analyst verification required</span>
                        </div>
                      )}

                      {(() => {
                        const claims: ValidatedClaimUI[] =
                          analysis.investigation?.claims ||
                          (debate as any).claims ||
                          [];
                        if (claims.length === 0) {
                          return (
                            <div className="bg-[#f8faf9] border border-[#d4deda] rounded-xl p-3 text-[11px] font-semibold text-[#5a6b68]">
                              Not enough evidence
                            </div>
                          );
                        }
                        const rate =
                          analysis.investigation?.verification_rate ??
                          (debate as any).verification_rate ??
                          1;
                        return (
                          <div className="bg-[#f8faf9] border border-[#d4deda] rounded-xl p-3 space-y-2">
                            <div className="flex items-center justify-between">
                              <span className="text-[11px] font-extrabold text-[#253835] uppercase tracking-wider">
                                Machine-Checked Evidence Claims
                              </span>
                              <span className="text-[10px] font-bold px-2 py-0.5 rounded-full bg-[#e8f5e9] text-[#1b5e20] border border-[#a5d6a7]">
                                {Math.round(rate * 100)}% Verified
                              </span>
                            </div>
                            <ul className="space-y-1.5 m-0 pl-0 list-none">
                              {claims.map((c, idx) => (
                                <li
                                  key={idx}
                                  className={`p-2 rounded-lg border text-[11px] flex items-start gap-2 ${
                                    c.verified
                                      ? 'bg-[#e8f5e9]/60 border-[#a5d6a7] text-[#1b5e20]'
                                      : 'bg-[#fde8e8]/60 border-[#f8b4b4] text-[#a61b1b]'
                                  }`}
                                >
                                  {c.verified ? (
                                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0 mt-0.5 text-[#2d9d78]" />
                                  ) : (
                                    <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5 text-[#d94b4b]" />
                                  )}
                                  <div className="min-w-0 flex-1">
                                    <div className="font-semibold text-[#253835]">{c.text}</div>
                                    <div className="text-[10px] opacity-80 font-mono-code mt-0.5">
                                      {c.verified ? 'Verified' : 'Not verified'}: {c.reason} · IDs: {c.eventIds.join(', ')}
                                    </div>
                                  </div>
                                </li>
                              ))}
                            </ul>
                          </div>
                        );
                      })()}

                      <details className="bg-[#f8faf9] border border-[#d4deda] rounded-xl p-3">
                        <summary className="text-xs font-bold text-[#334d4a] cursor-pointer">
                          View 3-Agent Debate Transcript (Prosecutor, Defender, Arbiter)
                        </summary>
                        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 mt-3">
                        {/* Column 1: Threat Hunter (Prosecutor) */}
                        <div className="bg-[#fde8e8]/70 border border-[#f8b4b4] rounded-xl p-3 space-y-1.5">
                          <div className="flex items-center justify-between gap-1">
                            <span className="text-[10px] font-extrabold uppercase text-[#a61b1b]">
                              Prosecutor (Threat Hunter)
                            </span>
                            <span className="text-[10px] font-extrabold px-2 py-0.5 rounded-full bg-white text-[#d94b4b]">
                              {debate.prosecutor?.prosecutor_confidence ?? 0}%
                            </span>
                          </div>
                          <p className="text-[11px] text-[#253835] m-0 leading-relaxed">
                            {debate.prosecutor?.malicious_case}
                          </p>
                          {debate.prosecutor?.mitre_ttps?.length > 0 && (
                            <div className="flex flex-wrap gap-1 pt-1">
                              {debate.prosecutor.mitre_ttps.map((ttp, idx) => (
                                <span
                                  key={idx}
                                  className="text-[9px] font-mono-code font-bold px-1.5 py-0.5 rounded bg-white border border-[#f8b4b4] text-[#a61b1b]"
                                >
                                  {ttp}
                                </span>
                              ))}
                            </div>
                          )}
                        </div>

                        {/* Column 2: Baseline Skeptic (Defender) */}
                        <div className="bg-[#e8f5e9]/70 border border-[#a5d6a7] rounded-xl p-3 space-y-1.5">
                          <div className="flex items-center justify-between gap-1">
                            <span className="text-[10px] font-extrabold uppercase text-[#1b5e20]">
                              Defender (Baseline Skeptic)
                            </span>
                            <span className="text-[10px] font-extrabold px-2 py-0.5 rounded-full bg-white text-[#2d9d78]">
                              {debate.defender?.defender_confidence ?? 0}%
                            </span>
                          </div>
                          <p className="text-[11px] text-[#253835] m-0 leading-relaxed">
                            {debate.defender?.benign_case}
                          </p>
                          {debate.defender?.false_positive_signals?.length > 0 && (
                            <ul className="pl-3.5 m-0 space-y-0.5 text-[10px] text-[#253835]">
                              {debate.defender.false_positive_signals.map((sig, idx) => (
                                <li key={idx}>{sig}</li>
                              ))}
                            </ul>
                          )}
                        </div>

                        {/* Column 3: Arbiter (Judge) + Uncertainty Meter */}
                        <div className="bg-[#f8faf9] border border-[#d4deda] rounded-xl p-3 space-y-2">
                          <div className="flex items-center justify-between gap-1">
                            <span className="text-[10px] font-extrabold uppercase text-[#334d4a]">
                              Arbiter Verdict
                            </span>
                            <span className="text-[10px] font-extrabold px-2 py-0.5 rounded-full bg-[#334d4a] text-white">
                              {debate.arbiter?.final_verdict}
                            </span>
                          </div>
                          <div>
                            <div className="flex justify-between text-[10px] font-bold text-[#6c8582] mb-1">
                              <span>Uncertainty Meter</span>
                              <span>{uncertaintyPct}% (Calibrated {Math.round((debate.arbiter?.calibrated_confidence ?? 0) * 100)}%)</span>
                            </div>
                            <div className="w-full h-2 bg-[#dce3e0] rounded-full overflow-hidden">
                              <div
                                className="h-full bg-[#d49b28] transition-all"
                                style={{ width: `${Math.min(100, Math.max(8, uncertaintyPct))}%` }}
                              />
                            </div>
                          </div>
                          <p className="text-[11px] text-[#334d4a] m-0 leading-relaxed">
                            {debate.arbiter?.auditable_rationale}
                          </p>
                        </div>
                      </div>
                      </details>
                    </div>
                  );
                })()}

                <div className="bg-[#f0f5f3] p-3.5 rounded-xl border border-[#d4deda]">
                  <p className="font-semibold text-[#253835] m-0">{analysis.summary}</p>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="p-3 rounded-xl border border-[#d4deda]">
                    <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                      Classification (Advisory)
                    </span>
                    <span className="font-bold text-[#d94b4b]">{analysis.possible_attack_type}</span>
                  </div>
                  <div className="p-3 rounded-xl border border-[#d4deda]">
                    <span className="text-[10px] font-bold text-[#6c8582] uppercase block">
                      Evidence Explanation
                    </span>
                    <span className="text-[#334d4a]">{analysis.evidence_explanation}</span>
                  </div>
                </div>
                <div className="p-3 rounded-xl border border-[#d4deda]">
                  <span className="text-[10px] font-bold text-[#334d4a] uppercase flex items-center gap-1 mb-1">
                    <ListChecks className="w-3.5 h-3.5 text-[#d49b28]" /> Recommended Steps
                  </span>
                  <ul className="pl-4 m-0 space-y-1 text-[#253835]">
                    {analysis.recommended_investigation_steps.map((s, idx) => (
                      <li key={idx}>{s}</li>
                    ))}
                  </ul>
                </div>
                <div className="bg-[#fdf3e1] p-3 rounded-xl border border-[#f6d79b]">
                  <span className="text-[10px] font-bold text-[#b8821a] uppercase flex items-center gap-1 mb-1">
                    <ShieldAlert className="w-3.5 h-3.5" /> Containment Options
                  </span>
                  <ul className="pl-4 m-0 space-y-1 text-[#253835]">
                    {analysis.recommended_containment_options.map((c, idx) => (
                      <li key={idx}>{c}</li>
                    ))}
                  </ul>
                </div>
                {analysis.similar_cases && analysis.similar_cases.length > 0 && (
                  <div className="p-3 rounded-xl border border-[#d4deda] bg-[#f8faf9]">
                    <span className="text-[10px] font-bold text-[#334d4a] uppercase block mb-1.5">
                      Similar Historical Cases (pgvector RAG)
                    </span>
                    <div className="space-y-1.5">
                      {analysis.similar_cases.map((sc) => (
                        <div key={sc.id} className="text-[11px] border-l-2 border-[#d49b28] pl-2">
                          <span className="font-bold text-[#253835]">{sc.title}</span>{' '}
                          <span className="font-mono-code text-[10px] text-[#6c8582]">
                            ({Math.round(sc.similarity * 100)}% match)
                          </span>
                          <p className="text-[#6c8582] m-0">{sc.content}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>

        {/* Footer */}
        <div className="p-4 bg-white border-t border-[#d4deda] flex justify-between items-center shrink-0">
          <button
            onClick={onClose}
            className="px-5 py-2 rounded-full border border-[#d4deda] text-xs font-bold text-[#6c8582] hover:text-[#253835] bg-transparent cursor-pointer"
          >
            Close Detail Drawer
          </button>
          <span className="text-[11px] font-mono-code text-[#6c8582]">
            {alert.reviewedBy ? `Last actor: ${alert.reviewedBy}` : 'Awaiting analyst review'}
          </span>
        </div>
      </div>
    </div>
  );
};
