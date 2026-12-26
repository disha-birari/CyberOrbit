import React, { useEffect, useState } from 'react';
import {
  AlertStatusType,
  AnomalyEvent,
  SeverityLevel,
} from '../types';
import {
  Bell,
  ShieldCheck,
  Sparkles,
  CheckSquare,
  Square,
  Eye,
  Search,
  ChevronLeft,
  ChevronRight,
  AlertTriangle,
  WifiOff,
  Loader2,
  Lock,
  Layers,
  List,
  CheckCircle2,
} from 'lucide-react';
import { AlertDetailDrawer } from '../components/AlertDetailDrawer';
import { IpHoverPreview } from '../components/IpHoverPreview';
import { useRealtimeAlerts } from '../hooks/useRealtimeAlerts';
import { useAuth } from '../context/AuthContext';
import { useTimezone } from '../context/TimezoneContext';
import { authorizedFetch } from '../lib/apiClient';
import { SupabaseClientLike } from '../lib/realtimeStream';
import { AlertTransitionResult, getAllowedNextAlertStatuses } from '../lib/alertWorkflow';
import { getAccessibleSeverityMeta } from '../lib/socMetrics';
import { groupAlertsIntoIncidentQueue, groupRepeatedAlerts } from '../lib/incidentQueue';
import { parseShareableLocation, syncUrlQuery } from '../lib/shareableLinks';
import { supabase } from '../lib/supabase';

interface AlertsConsoleViewProps {
  anomalies?: AnomalyEvent[];
  onReviewAnomaly?: (id: string) => void;
  onAnalyzePayload?: (anomaly: AnomalyEvent) => void;
  onTriggerToast: (msg: string) => void;
  onInspectEntity?: (target: string) => void;
  searchQuery?: string;
  client?: SupabaseClientLike | null;
}

const PAGE_SIZE = 20;

export const AlertsConsoleView: React.FC<AlertsConsoleViewProps> = ({
  onTriggerToast,
  onInspectEntity,
  searchQuery,
  client,
}) => {
  const { profile, permissions, role } = useAuth();
  const { formatTimestamp } = useTimezone();

  const [filterSeverity, setFilterSeverity] = useState<SeverityLevel | 'ALL'>('ALL');
  const [filterStatus, setFilterStatus] = useState<AlertStatusType | 'ALL'>('ALL');
  const [viewMode, setViewMode] = useState<'queue' | 'table'>('queue');
  const [groupRepeats, setGroupRepeats] = useState<boolean>(true);
  const [searchInput, setSearchInput] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [page, setPage] = useState(1);
  const [filterCategory, setFilterCategory] = useState<string>('ALL');
  const [savedHunts, setSavedHunts] = useState<Array<{ id: string; name: string; query: string; severity: string; category: string }>>([]);
  const [huntTemplates, setHuntTemplates] = useState<Array<{ id: string; name: string; tactic: string; query: string; severity: string }>>([]);
  const [pinnedEntities, setPinnedEntities] = useState<Array<{ id: string; entity: string; label: string }>>([]);
  const [huntName, setHuntName] = useState('');

  useEffect(() => {
    Promise.all([
      authorizedFetch('/api/investigations/queries').then((r) => (r.ok ? r.json() : null)),
      authorizedFetch('/api/investigations/templates').then((r) => (r.ok ? r.json() : null)),
      authorizedFetch('/api/investigations/pins').then((r) => (r.ok ? r.json() : null)),
    ])
      .then(([qData, tData, pData]) => {
        if (Array.isArray(qData?.queries)) setSavedHunts(qData.queries);
        if (Array.isArray(tData?.templates)) setHuntTemplates(tData.templates);
        if (Array.isArray(pData?.pins)) setPinnedEntities(pData.pins);
      })
      .catch(() => {});
  }, []);

  const handleSaveHunt = async () => {
    const name = huntName.trim();
    const query = searchInput.trim() || filterSeverity;
    if (!name) return;
    const res = await authorizedFetch('/api/investigations/queries', {
      method: 'POST',
      body: JSON.stringify({
        name,
        query,
        severity: filterSeverity,
        category: filterCategory,
      }),
    });
    const data = await res.json().catch(() => ({}));
    if (res.ok && data.query) {
      setSavedHunts((prev) => [data.query, ...prev]);
      setHuntName('');
      onTriggerToast(`Saved hunt "${data.query.name}"`);
    }
  };

  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(() =>
    typeof window !== 'undefined' ? parseShareableLocation(window.location.search).alertId : null
  );
  const [selectedAlertFallback, setSelectedAlertFallback] = useState<AnomalyEvent | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);

  const [aiSummary, setAiSummary] = useState<string | null>(null);
  const [aiSummaryError, setAiSummaryError] = useState<string | null>(null);
  const [isGeneratingSummary, setIsGeneratingSummary] = useState(false);

  useEffect(() => {
    if (typeof searchQuery === 'string') {
      setSearchInput(searchQuery);
    }
  }, [searchQuery]);

  useEffect(() => {
    const timer = setTimeout(() => {
      setDebouncedSearch(searchInput.trim());
      setPage(1);
    }, 250);
    return () => clearTimeout(timer);
  }, [searchInput]);

  const {
    alerts,
    loading,
    offline,
    error,
    mutationError,
    clearMutationError,
    updatingAlertId,
    connectionState,
    stale,
    totalCount,
    hasMore,
    reload,
    transitionAlertStatus,
  } = useRealtimeAlerts({
    enabled: true,
    page,
    pageSize: PAGE_SIZE,
    filters: {
      severity: filterSeverity,
      status: filterStatus,
      search: debouncedSearch,
    },
    ...(client !== undefined ? { client } : {}),
  });

  useEffect(() => {
    syncUrlQuery({ tab: 'alerts', alertId: selectedAlertId });
    if (!selectedAlertId || !supabase) return;
    if (alerts.some((a) => a.id === selectedAlertId)) return;
    let active = true;
    void (async () => {
      try {
        const { data } = await supabase
          .from('alerts')
          .select('*')
          .eq('id', selectedAlertId)
          .maybeSingle();
        if (!active || !data) return;
        setSelectedAlertFallback({
          id: String(data.id),
          severity: data.severity || 'MEDIUM',
          event: data.event || 'Security Alert',
          ip: data.ip || '0.0.0.0',
          destIp: data.dest_ip ?? undefined,
          asset: data.asset || 'unknown-asset',
          timestamp: data.timestamp || new Date().toISOString(),
          status: data.status || 'UNREVIEWED',
          confidence: Number(data.confidence ?? 80),
          payloadSnippet: data.payload_snippet || '',
          geoOrigin: data.geo_origin || 'UNKNOWN',
          attackVector: data.attack_vector ?? undefined,
          ruleId: data.rule_id ?? undefined,
          version: Number(data.version ?? 1),
        });
      } catch {
        // Ignore deep-link fetch errors
      }
    })();
    return () => {
      active = false;
    };
  }, [selectedAlertId, alerts]);

  const activeDetailAlert = selectedAlertId
    ? alerts.find((a) => a.id === selectedAlertId) ?? selectedAlertFallback
    : null;

  const handleOpenDetail = (item: AnomalyEvent) => {
    setSelectedAlertId(item.id);
    setSelectedAlertFallback(item);
  };

  const handleSeverityChange = (sev: SeverityLevel | 'ALL') => {
    setFilterSeverity(sev);
    setPage(1);
    setSelectedIds([]);
  };

  const handleStatusChange = (st: AlertStatusType | 'ALL') => {
    setFilterStatus(st);
    setPage(1);
    setSelectedIds([]);
  };

  const toggleSelectAll = () => {
    if (selectedIds.length === alerts.length && alerts.length > 0) {
      setSelectedIds([]);
    } else {
      setSelectedIds(alerts.map((a) => a.id));
    }
  };

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const handleTransition = async (
    alert: AnomalyEvent,
    nextStatus: AlertStatusType,
    reason?: string
  ): Promise<AlertTransitionResult> => {
    const res = await transitionAlertStatus({
      alertId: alert.id,
      newStatus: nextStatus,
      expectedVersion: alert.version ?? 1,
      reason,
      actor: {
        role,
        email: profile?.email,
        name: profile?.name,
      },
    });
    if (res.ok && res.alert && selectedAlertId === res.alert.id) {
      setSelectedAlertFallback(res.alert);
    }
    return res;
  };

  const handleQuickRowAction = async (item: AnomalyEvent) => {
    const allowed = getAllowedNextAlertStatuses(item.status);
    if (allowed.length === 0) return;

    const preferredNext: AlertStatusType =
      item.status === 'UNREVIEWED'
        ? 'CONFIRMED'
        : item.status === 'CONFIRMED'
          ? 'MITIGATED'
          : 'UNREVIEWED';

    const targetStatus = allowed.includes(preferredNext) ? preferredNext : allowed[0];
    const res = await handleTransition(item, targetStatus);
    if (res.ok) {
      onTriggerToast(`Alert updated to ${targetStatus}`);
    } else if (res.error) {
      onTriggerToast(res.error);
    }
  };

  const handleBulkConfirm = async () => {
    if (!permissions.canTriageAlerts) {
      onTriggerToast(`Unauthorized: Read-only role '${role}' cannot modify alerts.`);
      return;
    }

    setBulkBusy(true);
    let updatedCount = 0;
    let skippedInvalid = 0;
    let failedCount = 0;

    try {
      for (const id of selectedIds) {
        const item = alerts.find((a) => a.id === id);
        if (!item) continue;
        if (!getAllowedNextAlertStatuses(item.status).includes('CONFIRMED')) {
          skippedInvalid += 1;
          continue;
        }
        const res = await handleTransition(item, 'CONFIRMED', 'Bulk analyst confirmation');
        if (res.ok) {
          updatedCount += 1;
        } else {
          failedCount += 1;
        }
      }
      setSelectedIds([]);
      onTriggerToast(
        `Bulk update complete: ${updatedCount} confirmed, ${skippedInvalid} skipped (invalid transition), ${failedCount} failed.`
      );
    } finally {
      setBulkBusy(false);
    }
  };

  const handleGenerateSummary = async () => {
    if (!permissions.canTriggerAIAnalysis) {
      setAiSummaryError(`Unauthorized: Role '${role}' cannot run AI executive summaries.`);
      return;
    }

    setIsGeneratingSummary(true);
    setAiSummaryError(null);
    try {
      const res = await authorizedFetch('/api/copilot', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message:
            'Generate a 3-bullet executive incident summary of the visible security alerts.',
          context: { anomalies: alerts },
        }),
      });
      if (!res.ok) {
        throw new Error(`Executive brief endpoint returned HTTP ${res.status}`);
      }
      const data = await res.json();
      setAiSummary(data.reply || 'No summary returned.');
    } catch (err: any) {
      setAiSummaryError(
        err?.message || 'Unable to reach /api/copilot for executive brief.'
      );
    } finally {
      setIsGeneratingSummary(false);
    }
  };

  const totalPages =
    totalCount !== null && totalCount > 0 ? Math.max(1, Math.ceil(totalCount / PAGE_SIZE)) : null;

  return (
    <div className="flex flex-col gap-5">
      {/* Header Banner */}
      <div className="bg-white rounded-2xl p-6 border border-[#d4deda] shadow-xs flex flex-wrap justify-between items-center gap-4">
        <div>
          <h2 className="font-display text-lg font-extrabold text-[#253835] flex items-center gap-2 m-0">
            <Bell className="w-5 h-5 text-[#d49b28]" aria-hidden="true" />
            <span>Alerts Management Console</span>
          </h2>
          <p className="text-xs text-[#6c8582] mt-0.5 m-0">
            Server-filtered alert triage with versioned transitions, audit trail, and evidence correlation
            {stale ? ' · Stale stream' : ''}
          </p>
        </div>

        <div className="flex items-center gap-2.5 flex-wrap">
          <div
            className="inline-flex rounded-full bg-[#f0f5f3] p-1 border border-[#d4deda]"
            role="group"
            aria-label="Alerts view mode"
          >
            <button
              type="button"
              onClick={() => setViewMode('queue')}
              className={`px-3 py-1 rounded-full text-[11px] font-bold border-none cursor-pointer flex items-center gap-1.5 transition-colors ${
                viewMode === 'queue' ? 'bg-[#334d4a] text-white' : 'bg-transparent text-[#6c8582]'
              }`}
            >
              <Layers className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Incident Queue</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode('table')}
              className={`px-3 py-1 rounded-full text-[11px] font-bold border-none cursor-pointer flex items-center gap-1.5 transition-colors ${
                viewMode === 'table' ? 'bg-[#334d4a] text-white' : 'bg-transparent text-[#6c8582]'
              }`}
            >
              <List className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Raw Alerts</span>
            </button>
          </div>
          {viewMode === 'table' && (
            <button
              type="button"
              onClick={() => setGroupRepeats((prev) => !prev)}
              className={`px-3 py-1.5 rounded-full text-[11px] font-bold border cursor-pointer transition-colors ${
                groupRepeats
                  ? 'bg-[#eef2f0] border-[#334d4a] text-[#253835]'
                  : 'bg-white border-[#d4deda] text-[#6c8582]'
              }`}
            >
              {groupRepeats ? 'Grouped Repeats: ON' : 'Grouped Repeats: OFF'}
            </button>
          )}
          {!permissions.canTriageAlerts && (
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-[#f0f5f3] border border-[#d4deda] text-[11px] font-bold text-[#6c8582]">
              <Lock className="w-3.5 h-3.5" aria-hidden="true" />
              Read-Only ({role})
            </span>
          )}
          <button
            onClick={handleGenerateSummary}
            disabled={isGeneratingSummary || alerts.length === 0 || !permissions.canTriggerAIAnalysis}
            className="bg-[#334d4a] hover:bg-[#253835] text-white px-4 py-2 rounded-full font-bold text-xs border-none cursor-pointer flex items-center gap-2 transition-colors disabled:opacity-50"
          >
            <Sparkles className="w-4 h-4 text-[#d49b28]" aria-hidden="true" />
            <span>{isGeneratingSummary ? 'Summarizing...' : 'AI Executive Brief'}</span>
          </button>
        </div>
      </div>

      {/* Advisory AI Error or Summary */}
      {aiSummaryError && (
        <div className="bg-[#fde8e8] border border-[#f8b4b4] text-[#a61b1b] px-4 py-3 rounded-2xl text-xs flex justify-between items-center">
          <span>{aiSummaryError}</span>
          <button
            onClick={() => setAiSummaryError(null)}
            className="text-xs font-bold bg-transparent border-none text-[#a61b1b] cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {aiSummary && (
        <div className="bg-[#334d4a] text-white rounded-2xl p-5 border border-[#253835]">
          <div className="flex justify-between items-center mb-2">
            <span className="text-[10px] font-bold tracking-widest text-[#d49b28] uppercase flex items-center gap-1.5">
              <Sparkles className="w-3.5 h-3.5" />
              ORBIT AI ADVISORY BRIEF
            </span>
            <button
              onClick={() => setAiSummary(null)}
              className="text-white/70 hover:text-white border-none bg-transparent cursor-pointer text-xs font-bold"
            >
              Dismiss
            </button>
          </div>
          <p className="text-xs leading-relaxed text-white/90 whitespace-pre-wrap m-0">
            {aiSummary}
          </p>
        </div>
      )}

      {/* Search, Severity & Status Filter Toolbar */}
      <div className="flex flex-col gap-3 bg-white p-4 rounded-2xl border border-[#d4deda] shadow-xs">
        <div className="flex flex-wrap justify-between items-center gap-3">
          <div className="relative flex-1 min-w-[220px] max-w-md">
            <Search
              className="w-4 h-4 text-[#6c8582] absolute left-3 top-1/2 -translate-y-1/2"
              aria-hidden="true"
            />
            <input
              type="search"
              aria-label="Search alerts by event, IP, asset, or attack vector"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Search event, IP, asset, or attack vector..."
              className="w-full pl-9 pr-3 py-2 rounded-full border border-[#d4deda] text-xs text-[#253835] bg-[#f8faf9] focus:outline-none focus:border-[#334d4a]"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <label htmlFor="alert-category-filter" className="text-[11px] font-bold text-[#6c8582]">
              Threat Category:
            </label>
            <select
              id="alert-category-filter"
              value={filterCategory}
              onChange={(e) => setFilterCategory(e.target.value)}
              className="px-3 py-1.5 rounded-full border border-[#d4deda] text-xs font-bold text-[#253835] bg-[#f8faf9] focus:outline-none focus:border-[#334d4a]"
            >
              <option value="ALL">ALL CATEGORIES</option>
              {Array.from(new Set(alerts.map((a) => a.attackVector || 'Unclassified'))).map((cat) => (
                <option key={cat} value={cat}>
                  {cat}
                </option>
              ))}
            </select>
            <label htmlFor="alert-status-filter" className="text-[11px] font-bold text-[#6c8582]">
              Status:
            </label>
            <select
              id="alert-status-filter"
              value={filterStatus}
              onChange={(e) => handleStatusChange(e.target.value as AlertStatusType | 'ALL')}
              className="px-3 py-1.5 rounded-full border border-[#d4deda] text-xs font-bold text-[#253835] bg-[#f8faf9] focus:outline-none focus:border-[#334d4a]"
            >
              <option value="ALL">ALL STATUSES</option>
              <option value="UNREVIEWED">UNREVIEWED</option>
              <option value="CONFIRMED">CONFIRMED</option>
              <option value="MITIGATED">MITIGATED</option>
              <option value="DISMISSED">DISMISSED</option>
            </select>
          </div>
        </div>

        <div className="flex flex-wrap justify-between items-center gap-3">
          <div className="flex flex-wrap gap-1.5" role="group" aria-label="Severity filter">
            {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((sev) => (
              <button
                key={sev}
                onClick={() => handleSeverityChange(sev)}
                className={`px-3.5 py-1.5 rounded-full text-xs font-bold border-none cursor-pointer transition-all ${filterSeverity === sev
                  ? 'bg-[#334d4a] text-white'
                  : 'bg-[#f0f5f3] text-[#6c8582] hover:text-[#253835]'
                  }`}
              >
                {sev}
              </button>
            ))}
          </div>

          {selectedIds.length > 0 && (
            <div className="flex items-center gap-2">
              <span className="text-xs font-bold text-[#334d4a]">
                {selectedIds.length} selected
              </span>
              <button
                onClick={handleBulkConfirm}
                disabled={bulkBusy || !permissions.canTriageAlerts}
                className="bg-[#d49b28] hover:bg-[#b8821a] text-white px-4 py-1.5 rounded-full font-bold text-xs border-none cursor-pointer flex items-center gap-1.5 disabled:opacity-50"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>{bulkBusy ? 'Updating...' : 'Confirm Selected'}</span>
              </button>
            </div>
          )}
        </div>

        {/* Reusable Saved Hunts, Templates & Pinned Entity Timelines */}
        <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-[#e8efec] text-[11px]">
          <input
            type="text"
            value={huntName}
            onChange={(e) => setHuntName(e.target.value)}
            placeholder="Save current search as hunt..."
            className="px-3 py-1 rounded-full border border-[#d4deda] bg-[#f8faf9] text-[#253835] text-[11px]"
          />
          <button
            type="button"
            disabled={!huntName.trim()}
            onClick={() => void handleSaveHunt()}
            className="px-3 py-1 rounded-full bg-[#334d4a] text-white font-bold border-none cursor-pointer disabled:opacity-40"
          >
            Save Hunt
          </button>
          {huntTemplates.slice(0, 3).map((tpl) => (
            <button
              key={tpl.id}
              type="button"
              onClick={() => {
                setSearchInput(tpl.query);
                if (['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(tpl.severity)) {
                  handleSeverityChange(tpl.severity as SeverityLevel | 'ALL');
                }
              }}
              className="px-2.5 py-1 rounded-full bg-[#f0f5f3] border border-[#d4deda] text-[#334d4a] font-semibold cursor-pointer"
              title={tpl.tactic}
            >
              Template: {tpl.name}
            </button>
          ))}
          {savedHunts.map((h) => (
            <button
              key={h.id}
              type="button"
              onClick={() => {
                setSearchInput(h.query === 'ALL' ? '' : h.query);
                if (['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(h.severity)) {
                  handleSeverityChange(h.severity as SeverityLevel | 'ALL');
                }
              }}
              className="px-2.5 py-1 rounded-full bg-[#fdf3e1] border border-[#f0cf8e] text-[#8a5d0b] font-bold cursor-pointer"
            >
              Hunt: {h.name}
            </button>
          ))}
          {pinnedEntities.map((p) => (
            <button
              key={p.id}
              type="button"
              onClick={() => onInspectEntity(p.entity)}
              className="px-2.5 py-1 rounded-full bg-[#eafaf1] border border-[#b7e4c7] text-[#2d9d78] font-mono-code font-bold cursor-pointer"
            >
              Pinned: {p.label}
            </button>
          ))}
        </div>
      </div>

      {/* Mutation / Authorization / Conflict Error Banner */}
      {mutationError && (
        <div
          role="alert"
          className="bg-[#fde8e8] border border-[#f8b4b4] text-[#a61b1b] px-4 py-3 rounded-2xl text-xs flex flex-wrap justify-between items-center gap-2"
        >
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span className="font-semibold">{mutationError}</span>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => void reload()}
              className="px-3 py-1 rounded-full bg-[#a61b1b] text-white text-[11px] font-bold border-none cursor-pointer"
            >
              Reload Alerts
            </button>
            <button
              onClick={clearMutationError}
              className="text-[11px] font-bold bg-transparent border-none text-[#a61b1b] cursor-pointer"
            >
              Dismiss
            </button>
          </div>
        </div>
      )}

      {/* Incident Queue View (Alerts grouped by entity and 15m time window with Verdict Card) */}
      {viewMode === 'queue' && alerts.length > 0 && (
        <div className="flex flex-col gap-3" data-testid="incident-queue">
          {groupAlertsIntoIncidentQueue(alerts, 15).map((group) => {
            const sevMeta = getAccessibleSeverityMeta(group.severity);
            const vc = group.verdictCard;
            return (
              <div
                key={group.id}
                className="bg-white rounded-2xl p-5 border border-[#d4deda] shadow-xs space-y-3"
              >
                <div className="flex flex-wrap justify-between items-start gap-3">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span
                      aria-label={sevMeta.ariaLabel}
                      className={`px-2.5 py-1 rounded-full text-[10px] font-extrabold uppercase ${sevMeta.badgeClass}`}
                    >
                      {sevMeta.label}
                    </span>
                    <button
                      type="button"
                      onClick={() => onInspectEntity?.(group.entity)}
                      className="font-mono-code text-sm font-extrabold text-[#253835] hover:text-[#d49b28] bg-transparent border-none p-0 cursor-pointer"
                    >
                      {group.entity}
                    </button>
                    <span className="text-[11px] font-bold px-2.5 py-0.5 rounded-full bg-[#f0f5f3] text-[#334d4a] border border-[#d4deda]">
                      {group.alertCount} alert{group.alertCount === 1 ? '' : 's'} · 15m window
                    </span>
                    <span className="text-[11px] font-mono-code text-[#6c8582]">
                      Priority {group.priorityScore}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleOpenDetail(group.leadAlert)}
                    className="px-3.5 py-1.5 rounded-full bg-[#334d4a] hover:bg-[#253835] text-white text-[11px] font-bold border-none cursor-pointer flex items-center gap-1.5"
                  >
                    <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Inspect Incident ({group.leadAlert.event})</span>
                  </button>
                </div>

                {/* Verdict Card: verdict, confidence, verified evidence, unverified claims */}
                <div
                  data-testid="incident-verdict-card"
                  className="rounded-2xl bg-[#f8faf9] border border-[#d4deda] p-4 space-y-2.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="text-[10px] font-extrabold uppercase tracking-wider text-[#6c8582]">
                        Verdict
                      </span>
                      <span className="text-xs font-extrabold text-[#253835] px-2.5 py-0.5 rounded-full bg-white border border-[#d4deda]">
                        {vc.verdict}
                      </span>
                      <span className="text-xs font-mono-code font-bold text-[#d49b28]">
                        {vc.confidencePct}% confidence
                      </span>
                    </div>
                    <div className="flex items-center gap-2 text-[11px] font-bold">
                      <span className="text-[#2d9d78]">
                        {vc.verifiedEvidence.length} verified evidence
                      </span>
                      <span className="text-[#6c8582]">·</span>
                      <span className={vc.unverifiedClaims.length > 0 ? 'text-[#a61b1b]' : 'text-[#6c8582]'}>
                        {vc.unverifiedClaims.length} unverified claims
                      </span>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                    <div className="bg-white rounded-xl p-3 border border-[#edf2f0]">
                      <div className="text-[10px] font-extrabold uppercase tracking-wider text-[#2d9d78] mb-1.5">
                        Verified Evidence
                      </div>
                      {vc.verifiedEvidence.length === 0 ? (
                        <p className="text-[11px] text-[#6c8582] m-0">No verified evidence claims.</p>
                      ) : (
                        <ul className="m-0 pl-0 list-none space-y-1">
                          {vc.verifiedEvidence.slice(0, 3).map((c, idx) => (
                            <li key={idx} className="text-[11px] text-[#253835] flex items-start gap-1.5">
                              <CheckCircle2 className="w-3.5 h-3.5 text-[#2d9d78] shrink-0 mt-0.5" />
                              <span>{c.text}</span>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    <div className="bg-white rounded-xl p-3 border border-[#edf2f0]">
                      <div className="text-[10px] font-extrabold uppercase tracking-wider text-[#a61b1b] mb-1.5">
                        Unverified Claims
                      </div>
                      {vc.unverifiedClaims.length === 0 ? (
                        <p className="text-[11px] text-[#6c8582] m-0">No unverified claims flagged.</p>
                      ) : (
                        <ul className="m-0 pl-0 list-none space-y-1">
                          {vc.unverifiedClaims.slice(0, 3).map((c, idx) => (
                            <li key={idx} className="text-[11px] text-[#a61b1b] flex items-start gap-1.5">
                              <AlertTriangle className="w-3.5 h-3.5 text-[#d94b4b] shrink-0 mt-0.5" />
                              <span>
                                {c.text}
                                {c.reason ? ` (${c.reason})` : ''}
                              </span>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Alerts Table */}
      <div className={`bg-white rounded-2xl p-6 border border-[#d4deda] shadow-xs ${viewMode === 'queue' && alerts.length > 0 ? 'hidden' : ''}`}>
        <div className="overflow-x-auto">
          {loading && alerts.length === 0 ? (
            <div className="py-12 px-4 text-center text-xs font-semibold text-[#6c8582] flex flex-col items-center gap-2">
              <Loader2 className="w-6 h-6 animate-spin text-[#334d4a]" />
              <span>Loading persisted alerts from Supabase...</span>
            </div>
          ) : alerts.length === 0 && (offline || connectionState === 'error') ? (
            <div className="py-12 px-4 text-center bg-[#fdf3e1]/50 rounded-2xl border border-[#f0cf8e]">
              {offline ? (
                <WifiOff className="w-8 h-8 text-[#8a5d0b] mx-auto mb-2" aria-hidden="true" />
              ) : (
                <AlertTriangle className="w-8 h-8 text-[#a61b1b] mx-auto mb-2" aria-hidden="true" />
              )}
              <p className="text-xs font-bold text-[#253835] m-0">
                {offline ? 'Alerts Service Offline' : 'Failed to Load Alerts'}
              </p>
              <p className="text-[11px] text-[#6c8582] mt-1 m-0">
                {error || 'Unable to query public.alerts.'}
              </p>
            </div>
          ) : alerts.length === 0 ? (
            <div className="py-12 px-4 text-center bg-[#f8faf9] rounded-2xl border border-dashed border-[#c2d1cc]">
              <ShieldCheck className="w-8 h-8 text-[#2d9d78] mx-auto mb-2 opacity-70" />
              <p className="text-xs font-bold text-[#334d4a] m-0">No Security Alerts Found</p>
              <p className="text-[11px] text-[#6c8582] mt-1 m-0">
                No persisted alerts match severity &apos;{filterSeverity}&apos;, status &apos;{filterStatus}&apos;
                {debouncedSearch ? `, search "${debouncedSearch}"` : ''}.
              </p>
            </div>
          ) : (
            <table className="w-full border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#d4deda]">
                  <th className="py-3 px-3 text-left w-8">
                    <button
                      onClick={toggleSelectAll}
                      aria-label="Select all visible alerts"
                      className="border-none bg-transparent cursor-pointer text-[#334d4a]"
                    >
                      {selectedIds.length === alerts.length && alerts.length > 0 ? (
                        <CheckSquare className="w-4 h-4 text-[#d49b28]" />
                      ) : (
                        <Square className="w-4 h-4 text-[#9cb1ae]" />
                      )}
                    </button>
                  </th>
                  <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                    SEVERITY
                  </th>
                  <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                    EVENT &amp; RULE
                  </th>
                  <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                    SOURCE → TARGET
                  </th>
                  <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                    TIME
                  </th>
                  <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                    STATUS
                  </th>
                  <th className="text-right py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                    ACTIONS
                  </th>
                </tr>
              </thead>
              <tbody>
                {(() => {
                  const categoryFiltered =
                    filterCategory === 'ALL'
                      ? alerts
                      : alerts.filter((a) => (a.attackVector || 'Unclassified') === filterCategory);
                  return (groupRepeats
                    ? groupRepeatedAlerts(categoryFiltered)
                    : categoryFiltered.map((a) => ({
                        key: a.id,
                        representative: a,
                        count: 1,
                        alertIds: [a.id],
                        firstSeen: a.timestamp,
                        lastSeen: a.timestamp,
                      }))
                  );
                })().map((group) => {
                  const item = group.representative;
                  const isSelected = selectedIds.includes(item.id);
                  const isBusy = updatingAlertId === item.id;
                  const sevMeta = getAccessibleSeverityMeta(item.severity);
                  const quickLabel =
                    item.status === 'UNREVIEWED'
                      ? 'Confirm'
                      : item.status === 'CONFIRMED'
                        ? 'Mitigate'
                        : 'Reopen';

                  return (
                    <tr
                      key={group.key}
                      className={`border-b border-[#edf2f0] transition-colors ${isSelected ? 'bg-[#f0f5f3]' : 'hover:bg-[#f0f5f3]/60'
                        }`}
                    >
                      <td className="py-3 px-3">
                        <button
                          onClick={() => toggleSelect(item.id)}
                          aria-label={`Select alert ${item.event}`}
                          className="border-none bg-transparent cursor-pointer text-[#334d4a]"
                        >
                          {isSelected ? (
                            <CheckSquare className="w-4 h-4 text-[#d49b28]" />
                          ) : (
                            <Square className="w-4 h-4 text-[#9cb1ae]" />
                          )}
                        </button>
                      </td>
                      <td className="py-3 px-3">
                        <span
                          aria-label={sevMeta.ariaLabel}
                          className={`text-[10px] font-extrabold px-2.5 py-1 rounded-full uppercase inline-block ${sevMeta.badgeClass}`}
                        >
                          {sevMeta.label}
                        </span>
                      </td>
                      <td className="py-3 px-3">
                        <div className="flex items-center gap-2">
                          <b className="text-[#253835] font-bold">{item.event}</b>
                          {group.count > 1 && (
                            <span
                              title={`${group.count} repeated occurrences`}
                              className="text-[10px] font-extrabold px-2 py-0.5 rounded-full bg-[#fdf3e1] text-[#b8821a] border border-[#f6d79b]"
                            >
                              ×{group.count}
                            </span>
                          )}
                        </div>
                        <small className="text-[#6c8582] text-[10px] block">
                          {item.ruleId ? `${item.ruleId} · ` : ''}
                          {item.attackVector || 'Unclassified vector'}
                        </small>
                      </td>
                      <td className="py-3 px-3 font-mono-code text-[11px] text-[#334d4a]">
                        <div>
                          {onInspectEntity ? (
                            <IpHoverPreview ip={item.ip} onInspect={onInspectEntity} />
                          ) : (
                            <IpHoverPreview ip={item.ip} />
                          )}
                          {item.destIp ? ` → ${item.destIp}` : ''}
                        </div>
                        <small className="text-[#6c8582] text-[10px]">{item.asset}</small>
                      </td>
                      <td className="py-3 px-3 font-mono-code text-[11px] text-[#6c8582]">
                        {formatTimestamp(item.timestamp)}
                      </td>
                      <td className="py-3 px-3">
                        <span
                          className={`text-[10px] font-bold px-2.5 py-0.5 rounded-full inline-block ${item.status === 'MITIGATED'
                            ? 'bg-[#e8f5e9] text-[#2d9d78]'
                            : item.status === 'CONFIRMED'
                              ? 'bg-[#fdf3e1] text-[#b8821a]'
                              : item.status === 'DISMISSED'
                                ? 'bg-[#edf2f0] text-[#6c8582]'
                                : 'bg-[#dce3e0] text-[#334d4a]'
                            }`}
                        >
                          {item.status} · v{item.version ?? 1}
                        </span>
                      </td>
                      <td className="py-3 px-3 text-right">
                        <div className="flex items-center justify-end gap-2">
                          <button
                            onClick={() => handleOpenDetail(item)}
                            className="text-xs font-bold py-1.5 px-3 rounded-full border border-[#d4deda] hover:bg-[#f0f5f3] text-[#334d4a] bg-white cursor-pointer flex items-center gap-1 transition-all"
                          >
                            <Eye className="w-3.5 h-3.5 text-[#d49b28]" />
                            <span>Details</span>
                          </button>
                          <button
                            onClick={() => void handleQuickRowAction(item)}
                            disabled={isBusy || !permissions.canTriageAlerts}
                            className="text-xs font-bold py-1.5 px-3.5 rounded-full border-none cursor-pointer bg-[#d49b28] hover:bg-[#b8821a] text-white disabled:opacity-50 transition-all"
                          >
                            {isBusy ? 'Saving...' : quickLabel}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>

        {/* Pagination Controls */}
        <div className="mt-4 pt-4 border-t border-[#edf2f0] flex flex-wrap justify-between items-center gap-3 text-xs text-[#6c8582]">
          <div>
            Page <b className="text-[#253835]">{page}</b>
            {totalPages ? ` of ${totalPages}` : ''} · Showing{' '}
            <b className="text-[#253835]">{alerts.length}</b>
            {totalCount !== null ? ` of ${totalCount} persisted alerts` : ' alerts'}
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              disabled={page <= 1 || loading}
              className="px-3 py-1.5 rounded-full border border-[#d4deda] bg-white text-[#334d4a] font-bold text-xs cursor-pointer flex items-center gap-1 disabled:opacity-40"
            >
              <ChevronLeft className="w-3.5 h-3.5" /> Prev
            </button>
            <button
              onClick={() => setPage((p) => p + 1)}
              disabled={!hasMore || loading}
              className="px-3 py-1.5 rounded-full border border-[#d4deda] bg-white text-[#334d4a] font-bold text-xs cursor-pointer flex items-center gap-1 disabled:opacity-40"
            >
              Next <ChevronRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Alert Detail Drawer */}
      <AlertDetailDrawer
        alert={activeDetailAlert}
        onClose={() => {
          setSelectedAlertId(null);
          setSelectedAlertFallback(null);
        }}
        onTransitionStatus={handleTransition}
        onAlertUpdated={(updated) => setSelectedAlertFallback(updated)}
        onReloadAlerts={() => void reload()}
        onTriggerToast={onTriggerToast}
        onInspectEntity={onInspectEntity}
        client={client}
      />
    </div>
  );
};
