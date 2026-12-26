import React, { useEffect, useState } from 'react';
import { FileText, Printer, Sparkles, AlertTriangle, ShieldCheck, Download, CalendarClock } from 'lucide-react';
import { AnomalyEvent, CyberIncident } from '../types';
import { SocDashboardMetrics, SocServiceHealth, formatDurationSeconds } from '../lib/socMetrics';
import { TrafficAnalyticsResult } from '../lib/trafficAnalytics';
import { authorizedFetch } from '../lib/apiClient';
import { useAuth } from '../context/AuthContext';

interface ReportsViewProps {
  metrics?: SocDashboardMetrics;
  anomalies?: AnomalyEvent[];
  incidents?: CyberIncident[];
  trafficAnalytics?: TrafficAnalyticsResult;
  serviceHealth?: SocServiceHealth;
  measuredResults?: Record<string, any> | null;
}

export const ReportsView: React.FC<ReportsViewProps> = ({
  metrics,
  anomalies = [],
  incidents = [],
  trafficAnalytics,
  serviceHealth,
  measuredResults: measuredResultsProp = null,
}) => {
  const { permissions } = useAuth();
  const reportDate = new Date().toISOString().slice(0, 10);
  const [isGenerating, setIsGenerating] = useState(false);
  const [isExportingPdf, setIsExportingPdf] = useState(false);
  const [copilotError, setCopilotError] = useState<string | null>(null);
  const [aiExecutiveBrief, setAiExecutiveBrief] = useState<string | null>(null);
  const [scheduleEnabled, setScheduleEnabled] = useState(false);
  const [scheduleCadence, setScheduleCadence] = useState<'daily' | 'weekly'>('daily');
  const [scheduleBusy, setScheduleBusy] = useState(false);
  const [slaReport, setSlaReport] = useState<{
    sla_compliance_pct: number;
    mttr_minutes: number;
    within_sla_count: number;
    breached_sla_count: number;
  } | null>(null);
  const [lastDigestSummary, setLastDigestSummary] = useState<string | null>(null);
  const [remoteIncidents, setRemoteIncidents] = useState<CyberIncident[]>([]);
  const [measuredResults, setMeasuredResults] = useState<Record<string, any> | null>(measuredResultsProp);

  useEffect(() => {
    authorizedFetch('/api/reports/schedule')
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d) {
          setScheduleEnabled(Boolean(d.enabled));
          if (d.cadence === 'weekly') setScheduleCadence('weekly');
        }
      })
      .catch(() => {});
    authorizedFetch('/api/reports/sla')
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d && typeof d.sla_compliance_pct === 'number') setSlaReport(d);
      })
      .catch(() => {});

    authorizedFetch('/api/reports/summary')
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d) {
          if (Array.isArray(d.incidents)) setRemoteIncidents(d.incidents);
          if (d.measured_results) setMeasuredResults(d.measured_results);
        }
      })
      .catch(() => {});
  }, []);

  const storedIncidents = incidents.length > 0 ? incidents : remoteIncidents;

  const handleToggleSchedule = async (nextEnabled: boolean, nextCadence: 'daily' | 'weekly') => {
    setScheduleBusy(true);
    try {
      const res = await authorizedFetch('/api/reports/schedule', {
        method: 'POST',
        body: JSON.stringify({ enabled: nextEnabled, cadence: nextCadence }),
      });
      if (res.ok) {
        const data = await res.json();
        setScheduleEnabled(Boolean(data.enabled));
        setScheduleCadence(data.cadence === 'weekly' ? 'weekly' : 'daily');
      }
    } finally {
      setScheduleBusy(false);
    }
  };

  const totalAlerts = anomalies.length;
  const mitigatedAlerts = anomalies.filter(
    (a) => a.status === 'MITIGATED' || a.status === 'CONFIRMED'
  );
  const mitigationRate =
    totalAlerts > 0 ? `${Math.round((mitigatedAlerts.length / totalAlerts) * 100)}%` : 'N/A';

  const peakMbps = trafficAnalytics?.totals.peakThroughputMbps;
  const throughputDisplay =
    peakMbps !== null && peakMbps !== undefined
      ? `${peakMbps.toFixed(2)} Mbps`
      : metrics?.latestThroughputGbps !== null && metrics?.latestThroughputGbps !== undefined
      ? `${(metrics.latestThroughputGbps * 1000).toFixed(2)} Mbps`
      : 'No data';

  const collectorStatus = serviceHealth?.collector ?? 'UNKNOWN';

  const defaultSummary =
    totalAlerts === 0 && !metrics?.totalPersistedEvents
      ? 'No persisted alerts or network telemetry recorded in your current tenant workspace yet. Start your collector or ingest test traffic, then click Refresh Executive Insights for an AI-generated summary.'
      : `Current tenant snapshot (${reportDate}): ${totalAlerts} loaded alerts (${mitigatedAlerts.length} confirmed/mitigated, ${metrics?.openAlertsCount ?? 0} open), peak observed throughput ${throughputDisplay}, collector status ${collectorStatus}.`;

  const handleGenerateReport = async () => {
    setIsGenerating(true);
    setCopilotError(null);
    try {
      const res = await authorizedFetch('/api/copilot', {
        method: 'POST',
        body: JSON.stringify({
          message:
            'Generate a concise executive summary paragraph for the SOC security report using strictly the provided real tenant metrics.',
          context: {
            reportDate,
            totalAlerts,
            mitigatedCount: mitigatedAlerts.length,
            openAlertsCount: metrics?.openAlertsCount ?? 0,
            peakThroughput: throughputDisplay,
            collectorStatus,
            topAlerts: mitigatedAlerts.slice(0, 5).map((a) => ({
              event: a.event,
              severity: a.severity,
              ip: a.ip,
              asset: a.asset,
              status: a.status,
            })),
          },
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || `HTTP ${res.status} generating executive insights`);
      }
      setAiExecutiveBrief(data.reply || defaultSummary);
    } catch (err: any) {
      setCopilotError(err?.message || 'Unable to generate AI executive summary.');
    } finally {
      setIsGenerating(false);
    }
  };

  const handleRunDigestNow = async () => {
    setScheduleBusy(true);
    try {
      const res = await authorizedFetch('/api/reports/run-now', {
        method: 'POST',
        body: JSON.stringify({ cadence: scheduleCadence }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.digest?.summary) {
        setLastDigestSummary(data.digest.summary);
      }
    } finally {
      setScheduleBusy(false);
    }
  };

  const handleDownloadCompliance = async (format: 'json' | 'csv') => {
    const res = await authorizedFetch(`/api/reports/compliance-export?format=${format}`);
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cyberorbit-compliance-evidence.${format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const handleExportPdf = async () => {
    setIsExportingPdf(true);
    setCopilotError(null);
    try {
      const res = await authorizedFetch('/api/reports/export-pdf', {
        method: 'POST',
        body: JSON.stringify({
          ai_analysis: aiExecutiveBrief || defaultSummary,
        }),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.error || `HTTP ${res.status} exporting PDF report`);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `cyberorbit-soc-report-${reportDate}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err: any) {
      setCopilotError(err?.message || 'Unable to export PDF report.');
    } finally {
      setIsExportingPdf(false);
    }
  };

  return (
    <div className="flex flex-col gap-5">
      {/* Top Controls Banner */}
      <div className="bg-white rounded-2xl p-6 border border-[#d4deda] shadow-xs flex flex-wrap justify-between items-center gap-4">
        <div>
          <h2 className="font-display text-lg font-extrabold text-[#253835] flex items-center gap-2 m-0">
            <FileText className="w-5 h-5 text-[#d49b28]" />
            <span>Executive Security Reports Suite</span>
          </h2>
          <p className="text-xs text-[#6c8582] mt-0.5 m-0">
            Computed directly from persisted alerts, incidents, and traffic telemetry for your workspace.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={handleGenerateReport}
            disabled={isGenerating}
            className="bg-[#334d4a] hover:bg-[#253835] text-white px-5 py-2.5 rounded-full font-bold text-xs border-none cursor-pointer flex items-center gap-2 transition-colors disabled:opacity-50"
          >
            <Sparkles className="w-4 h-4 text-[#d49b28]" />
            <span>{isGenerating ? 'Generating...' : 'Refresh Executive Insights'}</span>
          </button>
          <button
            onClick={handleExportPdf}
            disabled={isExportingPdf}
            className="bg-[#2d9d78] hover:bg-[#237c5f] text-white px-5 py-2.5 rounded-full font-bold text-xs border-none cursor-pointer flex items-center gap-2 transition-colors shadow-xs disabled:opacity-50"
          >
            <Download className="w-4 h-4" />
            <span>{isExportingPdf ? 'Exporting PDF...' : 'Download PDF'}</span>
          </button>
          <button
            onClick={() => window.print()}
            className="bg-[#d49b28] hover:bg-[#b8821a] text-white px-5 py-2.5 rounded-full font-bold text-xs border-none cursor-pointer flex items-center gap-2 transition-colors shadow-xs"
          >
            <Printer className="w-4 h-4" />
            <span>Export Report / Print</span>
          </button>
          {permissions.canApproveResponseActions && (
            <div className="flex items-center gap-1.5 bg-[#f0f5f3] px-3 py-1.5 rounded-full border border-[#d4deda]">
              <CalendarClock className="w-3.5 h-3.5 text-[#334d4a]" />
              <select
                value={scheduleCadence}
                disabled={scheduleBusy}
                onChange={(e) =>
                  void handleToggleSchedule(scheduleEnabled, e.target.value as 'daily' | 'weekly')
                }
                className="bg-transparent border-none text-[11px] font-bold text-[#253835] outline-none cursor-pointer"
              >
                <option value="daily">Daily Digest</option>
                <option value="weekly">Weekly Digest</option>
              </select>
              <button
                onClick={() => void handleToggleSchedule(!scheduleEnabled, scheduleCadence)}
                disabled={scheduleBusy}
                className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold border-none cursor-pointer ${
                  scheduleEnabled ? 'bg-[#2d9d78] text-white' : 'bg-white text-[#6c8582]'
                }`}
              >
                {scheduleEnabled ? 'ON' : 'OFF'}
              </button>
              <button
                type="button"
                disabled={scheduleBusy}
                onClick={() => void handleRunDigestNow()}
                className="px-2.5 py-0.5 rounded-full text-[10px] font-bold border border-[#d4deda] bg-white text-[#253835] cursor-pointer"
              >
                Run Now
              </button>
            </div>
          )}
          <button
            type="button"
            onClick={() => void handleDownloadCompliance('json')}
            className="bg-[#f0f5f3] hover:bg-[#e2ece8] text-[#253835] px-3.5 py-2 rounded-full font-bold text-[11px] border border-[#d4deda] cursor-pointer"
          >
            Compliance JSON
          </button>
          <button
            type="button"
            onClick={() => void handleDownloadCompliance('csv')}
            className="bg-[#f0f5f3] hover:bg-[#e2ece8] text-[#253835] px-3.5 py-2 rounded-full font-bold text-[11px] border border-[#d4deda] cursor-pointer"
          >
            Compliance CSV
          </button>
        </div>
      </div>

      {(slaReport || lastDigestSummary) && (
        <div className="bg-white rounded-2xl p-4 border border-[#d4deda] shadow-xs flex flex-wrap items-center justify-between gap-3 text-xs">
          {slaReport && (
            <div className="flex flex-wrap items-center gap-4">
              <span className="font-bold text-[#334d4a]">
                SLA Compliance: <span className="font-mono-code">{slaReport.sla_compliance_pct}%</span>
              </span>
              <span className="text-[#6c8582]">
                MTTR: <b className="font-mono-code text-[#253835]">{slaReport.mttr_minutes}m</b>
              </span>
              <span className="text-[#6c8582]">
                Within SLA: <b className="text-[#2d9d78]">{slaReport.within_sla_count}</b> · Breached:{' '}
                <b className="text-[#d94b4b]">{slaReport.breached_sla_count}</b>
              </span>
            </div>
          )}
          {lastDigestSummary && (
            <span className="text-[11px] font-mono-code text-[#334d4a]">{lastDigestSummary}</span>
          )}
        </div>
      )}

      {copilotError && (
        <div className="bg-[#fde8e8] border border-[#f8b4b4] text-[#a61b1b] px-4 py-3 rounded-2xl text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{copilotError}</span>
        </div>
      )}

      {/* Printable Report Paper Layout */}
      <div className="bg-white rounded-2xl p-8 sm:p-10 border border-[#d4deda] shadow-xs max-w-4xl mx-auto w-full text-[#253835]">
        <div className="flex justify-between items-start border-b-2 border-[#334d4a] pb-6 mb-6">
          <div>
            <div className="font-display text-2xl font-extrabold text-[#334d4a] tracking-wider">
              CYBERORBIT
            </div>
            <small className="text-xs text-[#6c8582] font-semibold">
              SECURITY OPERATIONS CENTER · COMMAND REPORT
            </small>
          </div>
          <div className="text-right">
            <span className="text-xs font-bold text-[#6c8582] block">DATE GENERATED (UTC)</span>
            <span className="font-mono-code text-sm font-bold text-[#253835]">{reportDate}</span>
          </div>
        </div>

        {/* Executive Summary */}
        <div className="mb-8">
          <h3 className="font-display text-base font-bold text-[#334d4a] uppercase tracking-wide border-b border-[#d4deda] pb-2 mb-3">
            1. Executive Summary
          </h3>
          <p className="text-xs leading-relaxed text-[#253835] bg-[#f0f5f3] p-4 rounded-xl border border-[#d4deda] whitespace-pre-wrap">
            {aiExecutiveBrief || defaultSummary}
          </p>
        </div>

        {/* Real Operational Metrics */}
        <div className="mb-8">
          <h3 className="font-display text-base font-bold text-[#334d4a] uppercase tracking-wide border-b border-[#d4deda] pb-2 mb-4">
            2. Operational Security Metrics
          </h3>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
            <div className="p-4 bg-[#edf2f0] rounded-xl text-center">
              <span className="text-[10px] text-[#6c8582] font-bold uppercase block">
                Peak Throughput
              </span>
              <b className="font-display text-xl text-[#334d4a]">{throughputDisplay}</b>
            </div>
            <div className="p-4 bg-[#edf2f0] rounded-xl text-center">
              <span className="text-[10px] text-[#6c8582] font-bold uppercase block">
                Mitigated / Confirmed
              </span>
              <b className="font-display text-xl text-[#2d9d78]">
                {mitigatedAlerts.length} alerts
              </b>
            </div>
            <div className="p-4 bg-[#edf2f0] rounded-xl text-center">
              <span className="text-[10px] text-[#6c8582] font-bold uppercase block">
                Triage Coverage
              </span>
              <b className="font-display text-xl text-[#d49b28]">{mitigationRate}</b>
            </div>
            <div className="p-4 bg-[#edf2f0] rounded-xl text-center">
              <span className="text-[10px] text-[#6c8582] font-bold uppercase block">
                Collector Status
              </span>
              <b className="font-display text-xl text-[#253835]">{collectorStatus}</b>
            </div>
          </div>
        </div>

        {/* Persisted Triaged Alerts Table */}
        <div>
          <h3 className="font-display text-base font-bold text-[#334d4a] uppercase tracking-wide border-b border-[#d4deda] pb-2 mb-3">
            3. Confirmed &amp; Mitigated Threat Events
          </h3>
          {mitigatedAlerts.length === 0 ? (
            <div className="py-8 px-4 text-center bg-[#f8faf9] rounded-xl border border-dashed border-[#c2d1cc]">
              <ShieldCheck className="w-7 h-7 text-[#2d9d78] mx-auto mb-2 opacity-70" />
              <p className="text-xs font-bold text-[#334d4a] m-0">
                No Confirmed or Mitigated Alerts Recorded Yet
              </p>
              <p className="text-[11px] text-[#6c8582] mt-1 m-0">
                Real triaged alerts from <code>public.alerts</code> will appear here once reviewed.
              </p>
            </div>
          ) : (
            <table className="w-full text-xs border-collapse">
              <thead>
                <tr className="border-b border-[#d4deda]">
                  <th className="text-left py-2 text-[#6c8582] font-bold">EVENT</th>
                  <th className="text-left py-2 text-[#6c8582] font-bold">SOURCE IP</th>
                  <th className="text-left py-2 text-[#6c8582] font-bold">ASSET</th>
                  <th className="text-right py-2 text-[#6c8582] font-bold">STATUS</th>
                </tr>
              </thead>
              <tbody>
                {mitigatedAlerts.slice(0, 15).map((item) => (
                  <tr key={item.id} className="border-b border-[#edf2f0]">
                    <td className="py-2.5 font-bold">{item.event}</td>
                    <td className="py-2.5 font-mono-code">{item.ip}</td>
                    <td className="py-2.5 font-mono-code">{item.asset}</td>
                    <td className="py-2.5 text-right font-bold text-[#2d9d78]">{item.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        {/* 4. Stored Incidents & Measured Evaluation Results */}
        <div className="mt-8 space-y-6" data-testid="reports-stored-and-measured">
          <div>
            <h3 className="font-display text-base font-bold text-[#334d4a] uppercase tracking-wide border-b border-[#d4deda] pb-2 mb-3">
              4. Stored Security Incidents ({storedIncidents.length})
            </h3>
            {storedIncidents.length === 0 ? (
              <p className="text-xs text-[#6c8582] m-0">
                No stored incidents recorded in <code>public.incidents</code> yet.
              </p>
            ) : (
              <table className="w-full text-xs border-collapse">
                <thead>
                  <tr className="border-b border-[#d4deda]">
                    <th className="text-left py-2 text-[#6c8582] font-bold">INCIDENT</th>
                    <th className="text-left py-2 text-[#6c8582] font-bold">SOURCE IP</th>
                    <th className="text-left py-2 text-[#6c8582] font-bold">TARGET</th>
                    <th className="text-left py-2 text-[#6c8582] font-bold">ALERTS</th>
                    <th className="text-right py-2 text-[#6c8582] font-bold">STATUS</th>
                  </tr>
                </thead>
                <tbody>
                  {storedIncidents.slice(0, 15).map((inc) => (
                    <tr key={inc.id} className="border-b border-[#edf2f0]">
                      <td className="py-2 font-bold text-[#253835]">{inc.title}</td>
                      <td className="py-2 font-mono-code">{inc.source_ip}</td>
                      <td className="py-2 font-mono-code">{inc.target_asset}</td>
                      <td className="py-2 font-mono-code">{inc.alert_count ?? inc.related_alerts?.length ?? 1}</td>
                      <td className="py-2 text-right font-bold text-[#334d4a]">{inc.status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          <div>
            <h3 className="font-display text-base font-bold text-[#334d4a] uppercase tracking-wide border-b border-[#d4deda] pb-2 mb-3">
              5. Measured Evaluation &amp; Reliability Results
            </h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
              <div className="p-3.5 bg-[#edf2f0] rounded-xl">
                <span className="text-[10px] text-[#6c8582] font-bold uppercase block">
                  Alerts / Incident · MTTD · MTTR
                </span>
                <b className="font-mono-code text-sm text-[#253835]">
                  {metrics?.alertsPerIncident !== null && metrics?.alertsPerIncident !== undefined
                    ? metrics.alertsPerIncident.toFixed(2)
                    : '—'}{' '}
                  · {formatDurationSeconds(metrics?.mttdSeconds ?? null)} ·{' '}
                  {formatDurationSeconds(metrics?.mttrSeconds ?? null)}
                </b>
              </div>
              <div className="p-3.5 bg-[#edf2f0] rounded-xl">
                <span className="text-[10px] text-[#6c8582] font-bold uppercase block">
                  CIC-IDS2017 PR-AUC (1% Prev)
                </span>
                <b className="font-mono-code text-sm text-[#253835]">
                  {measuredResults?.zeek_eval?.models?.calibrated_stack_v1?.prevalences?.['1.0%']?.pr_auc ?? '—'}
                </b>
              </div>
              <div className="p-3.5 bg-[#edf2f0] rounded-xl">
                <span className="text-[10px] text-[#6c8582] font-bold uppercase block">
                  Injection Flip (OFF → ON)
                </span>
                <b className="font-mono-code text-sm text-[#2d9d78]">
                  {measuredResults?.injection_benchmark
                    ? `${measuredResults.injection_benchmark.overall_defenses_off_flip_rate} → ${measuredResults.injection_benchmark.overall_defenses_on_flip_rate}`
                    : '—'}
                </b>
              </div>
              <div className="p-3.5 bg-[#edf2f0] rounded-xl">
                <span className="text-[10px] text-[#6c8582] font-bold uppercase block">
                  Max Sustainable EPS
                </span>
                <b className="font-mono-code text-sm text-[#253835]">
                  {measuredResults?.throughput_benchmark?.max_sustainable_eps
                    ? `${measuredResults.throughput_benchmark.max_sustainable_eps} eps`
                    : '—'}
                </b>
              </div>
              <div className="p-3.5 bg-[#edf2f0] rounded-xl sm:col-span-2 lg:col-span-4">
                <span className="text-[10px] text-[#6c8582] font-bold uppercase block">
                  Accuracy Breakdown (Attacks Caught · Missed · False Alarms)
                </span>
                <b className="font-mono-code text-sm text-[#253835]">
                  Caught: {anomalies.filter((a) => a.status === 'CONFIRMED' || a.status === 'MITIGATED').length} ·
                  False Alarms (Dismissed): {anomalies.filter((a) => a.status === 'DISMISSED').length} ·
                  Recall ({measuredResults?.zeek_eval?.models?.calibrated_stack_v1?.prevalences?.original?.recall ?? '—'})
                </b>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
