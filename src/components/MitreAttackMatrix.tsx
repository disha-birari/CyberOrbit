import React, { useEffect, useMemo, useState } from 'react';
import { Grid3X3 } from 'lucide-react';
import { AnomalyEvent, CyberIncident } from '../types';
import { authorizedFetch } from '../lib/apiClient';
import { getMitreTechniqueMeta, getMitreTechniqueUrl } from '../lib/mitreAttack';

export interface DetectionCoverageSummary {
  total_techniques: number;
  collected_count: number;
  tagged_count: number;
  tested_count: number;
  collected_pct: number;
  tagged_pct: number;
  tested_pct: number;
}

interface MitreAttackMatrixProps {
  alerts: AnomalyEvent[];
  incidents: CyberIncident[];
  coverageSummary?: DetectionCoverageSummary | null;
  silentRuleCount?: number | null;
}

interface TechniqueDef {
  id: string;
  name: string;
  keywords: string[];
  coverageSource: 'Rule + ML' | 'Detection Rule' | 'ML Anomaly';
}

interface TacticColumn {
  tactic: string;
  techniques: TechniqueDef[];
}

const ATTCK_MATRIX: TacticColumn[] = [
  {
    tactic: 'Reconnaissance',
    techniques: [
      { id: 'T1046', name: 'Network Service Discovery', keywords: ['port scan', 'syn', 'nmap', 't1046'], coverageSource: 'Detection Rule' },
      { id: 'T1595', name: 'Active Scanning', keywords: ['scan', 'probe', 'recon', 't1595'], coverageSource: 'Detection Rule' },
    ],
  },
  {
    tactic: 'Initial Access',
    techniques: [
      { id: 'T1190', name: 'Exploit Public-Facing App', keywords: ['sqli', 'sql injection', 'xss', 'rce', 'cve', 't1190'], coverageSource: 'Rule + ML' },
      { id: 'T1078', name: 'Valid Accounts', keywords: ['impossible travel', 'anomalous login', 't1078'], coverageSource: 'ML Anomaly' },
    ],
  },
  {
    tactic: 'Execution',
    techniques: [
      { id: 'T1059', name: 'Command & Scripting', keywords: ['shell', 'exec', 'bash', 'powershell', 'ebpf', 't1059'], coverageSource: 'Rule + ML' },
      { id: 'T1053', name: 'Scheduled Task / Cron', keywords: ['cron', 'scheduled', 'persistence', 't1053'], coverageSource: 'Detection Rule' },
    ],
  },
  {
    tactic: 'Credential Access',
    techniques: [
      { id: 'T1110', name: 'Brute Force / Stuffing', keywords: ['brute', 'credential', 'stuffing', 'failed login', 't1110'], coverageSource: 'Rule + ML' },
      { id: 'T1555', name: 'Credentials from Stores', keywords: ['secret', 'token', 'key', 't1555'], coverageSource: 'Detection Rule' },
    ],
  },
  {
    tactic: 'Lateral Movement',
    techniques: [
      { id: 'T1021', name: 'Remote Services (SSH/RDP)', keywords: ['ssh', 'rdp', 'smb', 'lateral', 't1021'], coverageSource: 'Rule + ML' },
      { id: 'T1210', name: 'Exploit Remote Services', keywords: ['internal', 'pivot', 't1210'], coverageSource: 'ML Anomaly' },
    ],
  },
  {
    tactic: 'Exfiltration & Impact',
    techniques: [
      { id: 'T1041', name: 'Exfiltration Over C2', keywords: ['exfil', 'outbound', 'transfer', 'c2', 'beacon', 't1041'], coverageSource: 'Rule + ML' },
      { id: 'T1498', name: 'Network DoS / Flood', keywords: ['ddos', 'dos', 'flood', 'amplification', 't1498'], coverageSource: 'Rule + ML' },
    ],
  },
];

export const MitreAttackMatrix: React.FC<MitreAttackMatrixProps> = ({
  alerts,
  incidents,
  coverageSummary: coverageProp = null,
  silentRuleCount: silentProp = null,
}) => {
  const [selectedTechId, setSelectedTechId] = useState<string | null>(null);
  const [fetchedCoverage, setFetchedCoverage] = useState<DetectionCoverageSummary | null>(coverageProp);
  const [fetchedSilentCount, setFetchedSilentCount] = useState<number | null>(silentProp);

  useEffect(() => {
    if (coverageProp) return;
    let cancelled = false;
    authorizedFetch('/api/detection/coverage')
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!cancelled && data?.summary) {
          setFetchedCoverage(data.summary);
          if (typeof data.silent_count === 'number') setFetchedSilentCount(data.silent_count);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [coverageProp]);

  const activeCoverage = coverageProp ?? fetchedCoverage;
  const activeSilentCount = silentProp ?? fetchedSilentCount;

  const techniqueHits = useMemo(() => {
    const hits = new Map<string, { count: number; examples: string[] }>();

    const checkText = (text: string, label: string) => {
      const lower = text.toLowerCase();
      for (const col of ATTCK_MATRIX) {
        for (const tech of col.techniques) {
          if (tech.keywords.some((kw) => lower.includes(kw))) {
            const cur = hits.get(tech.id) || { count: 0, examples: [] };
            cur.count += 1;
            if (cur.examples.length < 4 && !cur.examples.includes(label)) {
              cur.examples.push(label);
            }
            hits.set(tech.id, cur);
          }
        }
      }
    };

    for (const a of alerts) {
      const blob = `${a.event} ${a.attackVector || ''} ${a.payloadSnippet || ''} ${a.ruleId || ''} ${a.ruleName || ''}`;
      checkText(blob, `${a.severity}: ${a.event}`);
    }
    for (const inc of incidents) {
      const blob = `${inc.title} ${inc.attack_vector} ${(inc.rule_ids || []).join(' ')} ${inc.summary || ''}`;
      checkText(blob, `Incident: ${inc.title}`);
    }

    return hits;
  }, [alerts, incidents]);

  const coveredCount = Array.from(techniqueHits.values()).filter(
    (h: { count: number; examples: string[] }) => h.count > 0
  ).length;
  const totalTechniques = ATTCK_MATRIX.reduce((acc, c) => acc + c.techniques.length, 0);

  const cellStyle = (count: number, isSelected: boolean) => {
    const ring = isSelected ? 'ring-2 ring-[#253835]' : '';
    if (count >= 3) return `bg-[#fde8e8] border-[#d94b4b] text-[#9b1c1c] ${ring}`;
    if (count >= 1) return `bg-[#fdf3e1] border-[#d49b28] text-[#8a5d0a] ${ring}`;
    return `bg-[#f8faf9] border-[#d4deda] text-[#6c8582] ${ring}`;
  };

  const selectedDetail = useMemo(() => {
    if (!selectedTechId) return null;
    for (const col of ATTCK_MATRIX) {
      const found = col.techniques.find((t) => t.id === selectedTechId);
      if (found) {
        return { tactic: col.tactic, tech: found, hit: techniqueHits.get(found.id) };
      }
    }
    return null;
  }, [selectedTechId, techniqueHits]);

  return (
    <div className="bg-white rounded-[32px] p-6 border border-[#d4deda] shadow-sm space-y-4">
      <div className="flex flex-wrap justify-between items-center gap-3">
        <div>
          <h3 className="font-display text-base font-extrabold text-[#253835] flex items-center gap-2 m-0">
            <Grid3X3 className="w-5 h-5 text-[#2d9d78]" />
            <span>MITRE ATT&CK Coverage Matrix</span>
          </h3>
          <p className="text-xs text-[#6c8582] mt-0.5 m-0">
            Heatmap of ATT&CK tactics & techniques matched across active rules, ML detections, and correlated incidents ({coveredCount}/{totalTechniques} techniques triggered).
          </p>
        </div>

        <div className="flex items-center gap-2 text-[10px] font-bold">
          <span className="px-2.5 py-1 rounded-full bg-[#f8faf9] border border-[#d4deda] text-[#6c8582]">0 Hits</span>
          <span className="px-2.5 py-1 rounded-full bg-[#fdf3e1] border border-[#d49b28] text-[#8a5d0a]">1–2 Hits</span>
          <span className="px-2.5 py-1 rounded-full bg-[#fde8e8] border border-[#d94b4b] text-[#9b1c1c]">3+ Hits</span>
        </div>
      </div>

      {/* Separated Detection Coverage Tiers: Collected vs Tagged vs Tested + Silent Rules */}
      <div
        data-testid="detection-coverage-tiers"
        className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs"
      >
        <div className="rounded-xl bg-[#f8faf9] border border-[#d4deda] p-3">
          <span className="text-[10px] font-bold uppercase text-[#6c8582] block">Collected Coverage</span>
          <span className="font-mono-code font-extrabold text-sm text-[#253835]">
            {activeCoverage
              ? `${activeCoverage.collected_count}/${activeCoverage.total_techniques} (${activeCoverage.collected_pct}%)`
              : `0/${totalTechniques} (0%)`}
          </span>
        </div>
        <div className="rounded-xl bg-[#f8faf9] border border-[#d4deda] p-3">
          <span className="text-[10px] font-bold uppercase text-[#6c8582] block">Tagged Coverage</span>
          <span className="font-mono-code font-extrabold text-sm text-[#334d4a]">
            {activeCoverage
              ? `${activeCoverage.tagged_count}/${activeCoverage.total_techniques} (${activeCoverage.tagged_pct}%)`
              : `0/${totalTechniques} (0%)`}
          </span>
        </div>
        <div className="rounded-xl bg-[#f8faf9] border border-[#d4deda] p-3">
          <span className="text-[10px] font-bold uppercase text-[#2d9d78] block">Tested Coverage</span>
          <span className="font-mono-code font-extrabold text-sm text-[#2d9d78]">
            {activeCoverage
              ? `${activeCoverage.tested_count}/${activeCoverage.total_techniques} (${activeCoverage.tested_pct}%)`
              : `0/${totalTechniques} (0%)`}
          </span>
        </div>
        <div className="rounded-xl bg-[#f8faf9] border border-[#d4deda] p-3">
          <span className="text-[10px] font-bold uppercase text-[#8a5d0b] block">Silent Rules</span>
          <span className="font-mono-code font-extrabold text-sm text-[#8a5d0b]">
            {activeSilentCount !== null ? `${activeSilentCount} silent` : '0 silent'}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3">
        {ATTCK_MATRIX.map((col) => (
          <div key={col.tactic} className="bg-[#f0f5f3]/60 rounded-2xl p-3 border border-[#d4deda] space-y-2">
            <div className="text-[10px] font-extrabold text-[#334d4a] uppercase tracking-wider text-center pb-1 border-b border-[#d4deda]">
              {col.tactic}
            </div>
            {col.techniques.map((tech) => {
              const count = techniqueHits.get(tech.id)?.count ?? 0;
              return (
                <button
                  key={tech.id}
                  type="button"
                  onClick={() => setSelectedTechId(tech.id)}
                  className={`w-full text-left p-2.5 rounded-xl border cursor-pointer transition-all ${cellStyle(
                    count,
                    selectedTechId === tech.id
                  )}`}
                >
                  <div className="flex items-center justify-between gap-1">
                    <span className="font-mono-code text-[10px] font-extrabold">{tech.id}</span>
                    <span className="text-[10px] font-extrabold px-1.5 py-0.5 rounded-full bg-white/80">
                      {count}
                    </span>
                  </div>
                  <div className="text-[11px] font-bold mt-1 leading-tight">{tech.name}</div>
                  <div className="text-[9px] opacity-80 mt-1">{tech.coverageSource}</div>
                </button>
              );
            })}
          </div>
        ))}
      </div>

      {selectedDetail && (
        <div className="bg-[#f8faf9] rounded-2xl p-4 border border-[#d4deda] text-xs space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-extrabold text-[#253835]">
              {selectedDetail.tech.id} ·{' '}
              {getMitreTechniqueMeta(selectedDetail.tech.id)?.technique_name || selectedDetail.tech.name} (
              {getMitreTechniqueMeta(selectedDetail.tech.id)?.tactic || selectedDetail.tactic})
            </div>
            <a
              href={getMitreTechniqueUrl(selectedDetail.tech.id)}
              target="_blank"
              rel="noreferrer"
              className="text-[11px] font-mono-code text-[#2b6cb0] underline"
            >
              Official MITRE ATT&amp;CK ({selectedDetail.tech.id})
            </a>
          </div>
          <div className="text-[11px] text-[#6c8582]">
            Detection Engine Coverage: <b>{selectedDetail.tech.coverageSource}</b> · Observed Matches:{' '}
            <b>{selectedDetail.hit?.count ?? 0}</b>
          </div>
          {selectedDetail.hit && selectedDetail.hit.examples.length > 0 && (
            <div className="flex flex-wrap gap-1.5 pt-1">
              {selectedDetail.hit.examples.map((ex, i) => (
                <span
                  key={i}
                  className="text-[10px] font-mono-code bg-white px-2.5 py-1 rounded-lg border border-[#d4deda] text-[#253835]"
                >
                  {ex}
                </span>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
