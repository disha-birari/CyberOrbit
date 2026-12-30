import React, { useState } from 'react';
import { Search, ShieldAlert, Database, Download, ShieldCheck, RefreshCw, Plus, Globe, X } from 'lucide-react';
import { useRealtimeThreatIntel, type ThreatIndicatorRecord } from '../hooks/useRealtimeThreatIntel';
import { RealtimeStatusBadge, RealtimeStatusBanner } from '../components/RealtimeStatusBanner';
import { authorizedFetch } from '../lib/apiClient';
import { supabase } from '../lib/supabase';
import { useAuth } from '../context/AuthContext';

interface ThreatIntelViewProps {
  onInspectEntity?: (target: string) => void;
}

export const ThreatIntelView: React.FC<ThreatIntelViewProps> = ({ onInspectEntity }) => {
  const { user, permissions } = useAuth();
  const {
    indicators,
    loading,
    connectionState,
    error,
    stale,
    lastSyncedAt,
    reload,
  } = useRealtimeThreatIntel({ pageSize: 50 });
  const [searchIp, setSearchIp] = useState('');
  const [searchMessage, setSearchMessage] = useState<string | null>(null);
  const [selectedRecord, setSelectedRecord] = useState<ThreatIndicatorRecord | null>(null);
  const [lookupResult, setLookupResult] = useState<{
    indicator: string;
    status: 'hit' | 'no_data';
    reputation_status?: 'malicious' | 'suspicious' | 'clean' | 'unknown';
    threat_category?: string | null;
    provider?: string | null;
    last_checked?: string;
    reference?: string | null;
    risk_score: number | null;
    risk_label: string | null;
    cached: boolean;
    message: string;
    findings: Array<{ provider: string; risk_score: number; attack_type: string; evidence: string; reference?: string }>;
  } | null>(null);
  const [syncBusy, setSyncBusy] = useState(false);
  const [lookupBusy, setLookupBusy] = useState(false);

  // Add Custom IOC Modal state
  const [isAddIocOpen, setIsAddIocOpen] = useState(false);
  const [iocType, setIocType] = useState<'IP' | 'DOMAIN' | 'HASH' | 'CVE'>('IP');
  const [iocValue, setIocValue] = useState('');
  const [iocTarget, setIocTarget] = useState('Custom Watchlist');
  const [iocAttackType, setIocAttackType] = useState('Manual Threat Indicator');
  const [iocRiskScore, setIocRiskScore] = useState(85);
  const [iocBusy, setIocBusy] = useState(false);

  const activeRecord = selectedRecord || (indicators.length > 0 ? indicators[0] : null);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    const q = searchIp.trim().toLowerCase();
    if (!q) {
      setSearchMessage(null);
      return;
    }
    const found = indicators.find(
      (t) =>
        t.origin.toLowerCase().includes(q) ||
        t.target.toLowerCase().includes(q) ||
        t.attackType.toLowerCase().includes(q)
    );
    if (found) {
      setSelectedRecord(found);
      setSearchMessage(null);
    } else {
      setSearchMessage(`No threat indicator matching "${searchIp.trim()}" in loaded records.`);
    }
  };

  const handleSyncCisaKev = async () => {
    setSyncBusy(true);
    setSearchMessage(null);
    try {
      const res = await authorizedFetch('/api/threat-intel/sync', {
        method: 'POST',
        body: JSON.stringify({ limit: 15 }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status} syncing CISA KEV`);
      setSearchMessage(`Synced ${data.synced ?? 0} CISA KEV threat indicators into your vault.`);
      reload();
    } catch (err: any) {
      setSearchMessage(err?.message || 'Failed to sync CISA KEV feed.');
    } finally {
      setSyncBusy(false);
    }
  };

  const handleExternalLookup = async () => {
    const q = searchIp.trim();
    if (!q) return;
    setLookupBusy(true);
    setSearchMessage(null);
    try {
      const res = await authorizedFetch('/api/threat-intel/lookup', {
        method: 'POST',
        body: JSON.stringify({ indicator: q }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status} external lookup`);
      setLookupResult(data);
      if (data.status === 'hit' && Array.isArray(data.findings) && data.findings.length > 0) {
        setSearchMessage(
          `External reputation hit from ${data.findings.map((f: any) => f.provider).join(', ')}${data.cached ? ' (cache)' : ' — cached in vault'}.`
        );
        reload();
      } else {
        setSearchMessage(data.message || `No data for "${q}".`);
      }
    } catch (err: any) {
      setSearchMessage(err?.message || 'External reputation lookup failed.');
    } finally {
      setLookupBusy(false);
    }
  };

  const handleCreateCustomIoc = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!supabase || !iocValue.trim()) return;
    setIocBusy(true);
    setSearchMessage(null);
    try {
      const score = Math.min(100, Math.max(0, Number(iocRiskScore) || 50));
      const label = score >= 85 ? 'CRITICAL' : score >= 60 ? 'HIGH' : score >= 35 ? 'MEDIUM' : 'LOW';
      const id =
        typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
          ? crypto.randomUUID()
          : '00000000-0000-4000-8000-' + Date.now().toString(16).padStart(12, '0');
      const { error: insErr } = await supabase.from('threat_indicators').insert([
        {
          id,
          ...(user?.id ? { owner_id: user.id } : {}),
          origin: iocValue.trim(),
          target: iocTarget.trim() || 'Custom Watchlist',
          origin_code: iocType,
          target_code: 'IOC',
          risk_score: score,
          risk_label: label,
          attack_type: iocAttackType.trim() || 'Custom IOC',
          is_isolated: false,
          last_updated: new Date().toISOString(),
        },
      ]);
      if (insErr) throw insErr;
      setIsAddIocOpen(false);
      setIocValue('');
      setSearchMessage(`Added custom ${iocType} indicator "${iocValue.trim()}" to vault.`);
      reload();
    } catch (err: any) {
      setSearchMessage(err?.message || 'Failed to add custom IOC.');
    } finally {
      setIocBusy(false);
    }
  };

  const handleExportStix = () => {
    const bundle = {
      type: 'bundle',
      id: `bundle--${typeof crypto !== 'undefined' && crypto.randomUUID ? crypto.randomUUID() : Date.now()}`,
      spec_version: '2.1',
      objects: indicators.map((ind) => ({
        type: 'indicator',
        id: `indicator--${ind.id}`,
        name: `${ind.origin} -> ${ind.target}`,
        description: ind.attackType,
        confidence: ind.riskScore,
        valid_from: ind.lastUpdated,
      })),
    };
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `cyberorbit-stix-indicators-${new Date().toISOString().slice(0, 10)}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="flex flex-col gap-5">
      {/* Search Input Banner */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm">
        <div className="flex flex-wrap justify-between items-start gap-3 mb-1">
          <h2 className="font-display text-lg font-extrabold text-[#253835] flex items-center gap-2 m-0">
            <ShieldAlert className="w-5 h-5 text-[#d49b28]" />
            <span>Threat Intelligence & IP Reputation Vault</span>
          </h2>
          <div className="flex flex-wrap items-center gap-2">
            {permissions.canTriageAlerts && (
              <>
                <button
                  onClick={() => void handleSyncCisaKev()}
                  disabled={syncBusy}
                  className="bg-[#334d4a] hover:bg-[#253835] text-white px-3.5 py-1.5 rounded-full text-[11px] font-bold border-none cursor-pointer flex items-center gap-1.5 disabled:opacity-50"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${syncBusy ? 'animate-spin' : ''}`} />
                  <span>{syncBusy ? 'Syncing KEV...' : 'Sync CISA KEV Feed'}</span>
                </button>
                <button
                  onClick={() => setIsAddIocOpen(true)}
                  className="bg-[#d49b28] hover:bg-[#b8821a] text-white px-3.5 py-1.5 rounded-full text-[11px] font-bold border-none cursor-pointer flex items-center gap-1.5"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Add Custom IOC</span>
                </button>
              </>
            )}
            <RealtimeStatusBadge connectionState={connectionState} stale={stale} />
          </div>
        </div>
        <p className="text-xs text-[#6c8582] mb-4 mt-1">
          Query internal threat_indicators database table for high-risk IPs, domains, and attack vectors.
        </p>

        <form onSubmit={handleSearch} className="flex gap-3">
          <div className="flex-1 flex items-center gap-2 bg-[#f0f5f3] px-4 py-2.5 rounded-full border border-[#d4deda]">
            <Search className="w-4 h-4 text-[#6c8582]" />
            <input
              type="text"
              value={searchIp}
              onChange={(e) => setSearchIp(e.target.value)}
              placeholder="Search threat indicators by IP or origin host..."
              className="w-full bg-transparent border-none outline-none text-xs text-[#253835] font-mono-code"
            />
          </div>
          <button
            type="submit"
            className="bg-[#d49b28] hover:bg-[#b8821a] text-white px-6 py-2.5 rounded-full font-bold text-xs border-none cursor-pointer transition-colors"
          >
            Lookup Vault
          </button>
          <button
            type="button"
            onClick={() => void handleExternalLookup()}
            disabled={lookupBusy || !searchIp.trim()}
            className="bg-[#334d4a] hover:bg-[#253835] text-white px-5 py-2.5 rounded-full font-bold text-xs border-none cursor-pointer transition-colors flex items-center gap-1.5 disabled:opacity-45"
          >
            <Globe className="w-3.5 h-3.5" />
            <span>{lookupBusy ? 'Querying...' : 'External Reputation'}</span>
          </button>
        </form>
        {searchMessage && (
          <p className="text-xs font-semibold text-[#8a5d0b] mt-2 mb-0">{searchMessage}</p>
        )}
        {lookupResult && (
          <div className="mt-3 px-4 py-3 rounded-2xl bg-[#f0f5f3] border border-[#d4deda] flex flex-wrap items-center justify-between gap-3">
            <div>
              <span className="text-[10px] font-bold uppercase tracking-wider text-[#6c8582] block">
                External Enrichment Result ({lookupResult.indicator})
                {lookupResult.provider ? ` · Provider: ${lookupResult.provider}` : ''}
                {lookupResult.last_checked ? ` · Checked: ${new Date(lookupResult.last_checked).toLocaleTimeString()}` : ''}
              </span>
              <span className="text-xs font-bold text-[#253835] block mt-0.5">
                {lookupResult.reputation_status === 'clean'
                  ? 'Clean reputation — 0 malicious reports from configured providers'
                  : lookupResult.status === 'no_data'
                    ? 'Unknown reputation — no threat data available (not labeled malicious)'
                    : `${lookupResult.threat_category || 'Threat Match'} (${lookupResult.findings[0]?.evidence || ''})`}
              </span>
              {lookupResult.reference && (
                <a
                  href={lookupResult.reference}
                  target="_blank"
                  rel="noreferrer"
                  className="text-[11px] font-mono-code text-[#2b6cb0] underline mt-0.5 inline-block"
                >
                  Provider Reference
                </a>
              )}
            </div>
            <div className="flex items-center gap-2">
              <span className="px-3 py-1 rounded-full text-[11px] font-mono-code font-bold bg-white border border-[#d4deda] text-[#253835] uppercase">
                STATUS: {lookupResult.reputation_status || (lookupResult.status === 'hit' ? 'MALICIOUS' : 'UNKNOWN')}
              </span>
              <span className="px-3 py-1 rounded-full text-[11px] font-mono-code font-bold bg-white border border-[#d4deda] text-[#6c8582]">
                {lookupResult.risk_score !== null ? `SCORE: ${lookupResult.risk_score}/100` : 'SCORE: NO DATA'}
              </span>
            </div>
          </div>
        )}
      </div>

      <RealtimeStatusBanner
        connectionState={connectionState}
        error={error}
        stale={stale}
        lastSyncedAt={lastSyncedAt}
        onRetry={reload}
        sourceName="Threat Indicators Stream"
      />

      {/* Lookup Detail Card */}
      {activeRecord ? (
        <div className="bg-[#334d4a] text-white rounded-[32px] p-6 border border-white/10 shadow-xl">
          <div className="flex flex-wrap justify-between items-start gap-4 mb-6">
            <div>
              <span className="text-[10px] font-bold tracking-widest text-[#d49b28] uppercase block mb-1">
                INDICATOR DETAIL
              </span>
              <h3 className="font-mono-code text-3xl font-extrabold text-white m-0">
                {activeRecord.origin || 'Threat Indicator'}
              </h3>
              <span className="text-xs text-white/70 block mt-1">
                Target: {activeRecord.target} ({activeRecord.originCode || 'INT'})
              </span>
            </div>

            <div className="bg-white/10 px-5 py-3 rounded-2xl border border-white/10 text-right">
              <span className="text-[10px] font-bold text-[#d49b28] uppercase block">
                RISK SCORE
              </span>
              <span className="font-display text-3xl font-extrabold text-[#d94b4b]">
                {activeRecord.riskScore}/100
              </span>
              <small className="text-[10px] text-white/60 block">{activeRecord.riskLabel}</small>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 bg-white/5 p-4 rounded-xl border border-white/10 text-xs">
            <div>
              <span className="text-white/50 block text-[10px] uppercase font-bold">Attack Classification</span>
              <span className="font-bold text-[#d49b28]">{activeRecord.attackType}</span>
            </div>
            <div>
              <span className="text-white/50 block text-[10px] uppercase font-bold">Quarantine Status</span>
              <span className="font-medium text-white">{activeRecord.isIsolated ? 'ISOLATED' : 'ACTIVE THREAT'}</span>
            </div>
            <div>
              <span className="text-white/50 block text-[10px] uppercase font-bold">Last Updated</span>
              <span className="font-mono-code text-white">{new Date(activeRecord.lastUpdated).toLocaleString()}</span>
            </div>
          </div>
        </div>
      ) : (
        <div className="bg-[#334d4a] text-white rounded-[32px] p-6 border border-white/10 text-center py-8">
          <ShieldCheck className="w-8 h-8 text-[#2d9d78] mx-auto mb-2 opacity-80" />
          <p className="text-sm font-bold text-white m-0">No Active Threat Indicator Selected</p>
          <p className="text-xs text-white/60 mt-1 m-0">
            Select a threat indicator below or insert IOCs into public.threat_indicators.
          </p>
        </div>
      )}

      {/* Global IOC Threat Database Table */}
      <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm">
        <div className="flex justify-between items-center mb-4">
          <div className="font-display text-base font-extrabold text-[#253835] flex items-center gap-2">
            <Database className="w-4 h-4 text-[#d49b28]" />
            <span>Active Indicators of Compromise ({indicators.length})</span>
          </div>
          <button
            onClick={handleExportStix}
            disabled={indicators.length === 0}
            className="bg-[#dce3e0] hover:bg-[#c2ceca] text-[#253835] px-4 py-2 rounded-full font-bold text-xs border-none cursor-pointer flex items-center gap-1.5 transition-colors disabled:opacity-50"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export STIX 2.1</span>
          </button>
        </div>

        <div className="overflow-x-auto">
          {loading && indicators.length === 0 ? (
            <div className="py-12 text-center text-xs font-bold text-[#6c8582]">
              Loading threat indicators from database...
            </div>
          ) : indicators.length === 0 ? (
            <div className="py-12 px-4 text-center bg-[#f8faf9] rounded-2xl border border-dashed border-[#c2d1cc]">
              <ShieldCheck className="w-8 h-8 text-[#2d9d78] mx-auto mb-2 opacity-70" />
              <p className="text-xs font-bold text-[#334d4a] m-0">
                {connectionState === 'offline' || connectionState === 'error'
                  ? 'Threat Intelligence Unavailable'
                  : 'No Threat Indicators Found'}
              </p>
              <p className="text-[11px] text-[#6c8582] mt-1 m-0">
                {connectionState === 'offline' || connectionState === 'error'
                  ? error || 'Unable to query public.threat_indicators from Supabase.'
                  : 'Connected to Supabase. The threat_indicators table currently contains 0 records.'}
              </p>
            </div>
          ) : (
            <table className="w-full border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#d4deda]">
                  <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                    ORIGIN / THREAT IP
                  </th>
                  <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                    RISK SCORE
                  </th>
                  <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                    TARGET ASSET
                  </th>
                  <th className="text-left py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                    ATTACK TYPE
                  </th>
                  <th className="text-right py-3 px-3 text-[10px] font-bold text-[#6c8582] uppercase">
                    ACTION
                  </th>
                </tr>
              </thead>
              <tbody>
                {indicators.map((item) => (
                  <tr
                    key={item.id}
                    onClick={() => setSelectedRecord(item)}
                    className="border-b border-[#edf2f0] hover:bg-[#f0f5f3] cursor-pointer"
                  >
                    <td className="py-3 px-3 font-mono-code font-bold text-[#334d4a]">
                      {onInspectEntity ? (
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            onInspectEntity(item.origin);
                          }}
                          className="font-mono-code font-bold text-[#334d4a] hover:underline bg-transparent border-none p-0 cursor-pointer"
                        >
                          {item.origin}
                        </button>
                      ) : (
                        item.origin
                      )}
                    </td>
                    <td className="py-3 px-3 font-extrabold text-[#d94b4b]">{item.riskScore}/100</td>
                    <td className="py-3 px-3 text-[#6c8582]">{item.target}</td>
                    <td className="py-3 px-3 font-semibold text-[#253835]">{item.attackType}</td>
                    <td className="py-3 px-3 text-right">
                      <button className="bg-[#d49b28] hover:bg-[#b8821a] text-white px-3 py-1 rounded-full text-[11px] font-bold border-none cursor-pointer">
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Add Custom IOC Modal */}
      {isAddIocOpen && (
        <div className="fixed inset-0 z-50 bg-black/45 backdrop-blur-xs grid place-items-center p-4">
          <form
            onSubmit={handleCreateCustomIoc}
            className="bg-white rounded-2xl max-w-md w-full p-6 shadow-2xl border border-[#d4deda]"
          >
            <div className="flex justify-between items-center mb-4">
              <h3 className="font-display text-lg font-bold text-[#253835] m-0">Add Custom IOC</h3>
              <button
                type="button"
                onClick={() => setIsAddIocOpen(false)}
                className="p-1.5 rounded-full bg-[#f0f5f3] border-none cursor-pointer text-[#6c8582]"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="space-y-3 mb-5">
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="text-[11px] font-bold text-[#6c8582] block mb-1">IOC Type</label>
                  <select
                    value={iocType}
                    onChange={(e) => setIocType(e.target.value as any)}
                    className="w-full border border-[#d4deda] p-2 rounded-xl text-xs"
                  >
                    <option value="IP">IP Address</option>
                    <option value="DOMAIN">Domain</option>
                    <option value="HASH">File Hash</option>
                    <option value="CVE">CVE</option>
                  </select>
                </div>
                <div>
                  <label className="text-[11px] font-bold text-[#6c8582] block mb-1">Risk Score (0-100)</label>
                  <input
                    type="number"
                    min={0}
                    max={100}
                    value={iocRiskScore}
                    onChange={(e) => setIocRiskScore(Number(e.target.value))}
                    className="w-full border border-[#d4deda] p-2 rounded-xl text-xs"
                  />
                </div>
              </div>
              <div>
                <label className="text-[11px] font-bold text-[#6c8582] block mb-1">Indicator Value</label>
                <input
                  type="text"
                  required
                  placeholder="Enter IP address, domain, or file hash"
                  value={iocValue}
                  onChange={(e) => setIocValue(e.target.value)}
                  className="w-full border border-[#d4deda] p-2 rounded-xl text-xs font-mono-code"
                />
              </div>
              <div>
                <label className="text-[11px] font-bold text-[#6c8582] block mb-1">Attack Classification</label>
                <input
                  type="text"
                  value={iocAttackType}
                  onChange={(e) => setIocAttackType(e.target.value)}
                  className="w-full border border-[#d4deda] p-2 rounded-xl text-xs"
                />
              </div>
              <div>
                <label className="text-[11px] font-bold text-[#6c8582] block mb-1">Target / Source Context</label>
                <input
                  type="text"
                  value={iocTarget}
                  onChange={(e) => setIocTarget(e.target.value)}
                  className="w-full border border-[#d4deda] p-2 rounded-xl text-xs"
                />
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setIsAddIocOpen(false)}
                className="px-4 py-2 rounded-full bg-[#f0f5f3] text-[#6c8582] text-xs font-bold border-none cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={iocBusy}
                className="px-5 py-2 rounded-full bg-[#334d4a] text-white text-xs font-bold border-none cursor-pointer disabled:opacity-50"
              >
                {iocBusy ? 'Saving...' : 'Save IOC'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
