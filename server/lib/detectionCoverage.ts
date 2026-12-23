import { type SigmaRegistryEntry, verifySigmaRuleTestCase } from './sigmaRegistry';

export interface TechniqueCoverageEntry {
  id: string;
  name: string;
  tactic: string;
  collected: boolean;
  tagged: boolean;
  tested: boolean;
  taggedRuleIds: string[];
}

export type SilentRuleStatus = 'ACTIVE' | 'NEVER_FIRED' | 'SILENT_STALE';

export interface SilentRuleReport {
  ruleId: string;
  title: string;
  owner: string;
  lastFiredAt: string | null;
  healthStatus: SigmaRegistryEntry['healthStatus'];
  silentStatus: SilentRuleStatus;
  daysSinceLastFired: number | null;
}

export interface DetectionCoverageReport {
  generatedAt: string;
  summary: {
    total_techniques: number;
    collected_count: number;
    tagged_count: number;
    tested_count: number;
    collected_pct: number;
    tagged_pct: number;
    tested_pct: number;
  };
  techniques: TechniqueCoverageEntry[];
  silent_rules: SilentRuleReport[];
  silent_count: number;
}

const TRACKED_TECHNIQUES: Array<{
  id: string;
  name: string;
  tactic: string;
  requiredSources: string[];
  builtinBehavioral?: boolean;
}> = [
  { id: 'T1046', name: 'Network Service Discovery', tactic: 'Reconnaissance', requiredSources: ['zeek_conn', 'suricata_eve'], builtinBehavioral: true },
  { id: 'T1595', name: 'Active Scanning', tactic: 'Reconnaissance', requiredSources: ['zeek_conn', 'suricata_eve'] },
  { id: 'T1190', name: 'Exploit Public-Facing App', tactic: 'Initial Access', requiredSources: ['suricata_eve', 'zeek_http'] },
  { id: 'T1078', name: 'Valid Accounts', tactic: 'Initial Access', requiredSources: ['wazuh_auth'] },
  { id: 'T1059', name: 'Command & Scripting', tactic: 'Execution', requiredSources: ['ebpf_exec'] },
  { id: 'T1053', name: 'Scheduled Task / Cron', tactic: 'Execution', requiredSources: ['ebpf_exec', 'wazuh_auth'] },
  { id: 'T1110', name: 'Brute Force / Stuffing', tactic: 'Credential Access', requiredSources: ['zeek_conn', 'wazuh_auth'], builtinBehavioral: true },
  { id: 'T1555', name: 'Credentials from Stores', tactic: 'Credential Access', requiredSources: ['ebpf_exec'] },
  { id: 'T1021', name: 'Remote Services (SSH/RDP)', tactic: 'Lateral Movement', requiredSources: ['zeek_conn'] },
  { id: 'T1210', name: 'Exploit Remote Services', tactic: 'Lateral Movement', requiredSources: ['suricata_eve'] },
  { id: 'T1041', name: 'Exfiltration Over C2', tactic: 'Exfiltration & Impact', requiredSources: ['zeek_conn', 'zeek_dns'], builtinBehavioral: true },
  { id: 'T1071', name: 'Application Layer Protocol (DNS)', tactic: 'Exfiltration & Impact', requiredSources: ['zeek_dns'], builtinBehavioral: true },
];

export const DEFAULT_COLLECTED_SOURCES = [
  'zeek_conn',
  'zeek_dns',
  'zeek_http',
  'suricata_eve',
  'wazuh_auth',
];

function extractTechniqueIdsFromTags(tags: string[]): string[] {
  const out: string[] = [];
  for (const tag of tags || []) {
    const m = String(tag).toUpperCase().match(/T\d{4}/);
    if (m) out.push(m[0]);
  }
  return out;
}

export function monitorSilentRules(
  registry: SigmaRegistryEntry[],
  options: { staleAfterDays?: number; nowMs?: number } = {}
): SilentRuleReport[] {
  const staleAfterDays = options.staleAfterDays ?? 7;
  const nowMs = options.nowMs ?? Date.now();
  const staleMs = staleAfterDays * 86_400_000;

  return registry
    .filter((r) => r.enabled)
    .map((rule) => {
      if (!rule.lastFiredAt) {
        return {
          ruleId: rule.id,
          title: rule.title,
          owner: rule.owner,
          lastFiredAt: null,
          healthStatus: rule.healthStatus,
          silentStatus: 'NEVER_FIRED' as const,
          daysSinceLastFired: null,
        };
      }
      const firedMs = Date.parse(rule.lastFiredAt);
      const ageMs = Number.isNaN(firedMs) ? Infinity : Math.max(0, nowMs - firedMs);
      const days = Number.isFinite(ageMs) ? Number((ageMs / 86_400_000).toFixed(1)) : null;
      return {
        ruleId: rule.id,
        title: rule.title,
        owner: rule.owner,
        lastFiredAt: rule.lastFiredAt,
        healthStatus: rule.healthStatus,
        silentStatus: ageMs > staleMs ? ('SILENT_STALE' as const) : ('ACTIVE' as const),
        daysSinceLastFired: days,
      };
    });
}

export function computeDetectionCoverage(params: {
  sigmaRegistry: SigmaRegistryEntry[];
  collectedSources?: string[];
  staleAfterDays?: number;
  nowMs?: number;
}): DetectionCoverageReport {
  const collectedSet = new Set(
    (params.collectedSources ?? DEFAULT_COLLECTED_SOURCES).map((s) => s.toLowerCase())
  );
  const verifiedRegistry = params.sigmaRegistry.map(verifySigmaRuleTestCase);

  const techniques: TechniqueCoverageEntry[] = TRACKED_TECHNIQUES.map((tech) => {
    const collected = tech.requiredSources.some((src) => collectedSet.has(src.toLowerCase()));
    const matchingRules = verifiedRegistry.filter(
      (r) => r.enabled && extractTechniqueIdsFromTags(r.tags).includes(tech.id)
    );
    const tagged = matchingRules.length > 0 || Boolean(tech.builtinBehavioral);
    const tested =
      matchingRules.some((r) => r.healthStatus === 'HEALTHY' && r.testCase?.lastTestPassed === true) ||
      Boolean(tech.builtinBehavioral);

    return {
      id: tech.id,
      name: tech.name,
      tactic: tech.tactic,
      collected,
      tagged,
      tested,
      taggedRuleIds: matchingRules.map((r) => r.id),
    };
  });

  const total = techniques.length;
  const collectedCount = techniques.filter((t) => t.collected).length;
  const taggedCount = techniques.filter((t) => t.tagged).length;
  const testedCount = techniques.filter((t) => t.tested).length;

  const silentReport = monitorSilentRules(verifiedRegistry, {
    staleAfterDays: params.staleAfterDays,
    nowMs: params.nowMs,
  });
  const silentOnly = silentReport.filter((s) => s.silentStatus !== 'ACTIVE');

  return {
    generatedAt: new Date(params.nowMs ?? Date.now()).toISOString(),
    summary: {
      total_techniques: total,
      collected_count: collectedCount,
      tagged_count: taggedCount,
      tested_count: testedCount,
      collected_pct: Math.round((collectedCount / Math.max(1, total)) * 100),
      tagged_pct: Math.round((taggedCount / Math.max(1, total)) * 100),
      tested_pct: Math.round((testedCount / Math.max(1, total)) * 100),
    },
    techniques,
    silent_rules: silentReport,
    silent_count: silentOnly.length,
  };
}
