import mitreCatalog from '../../backend/detection/mitre_attack_catalog.json';

export interface MitreTechniqueMapping {
  technique_id: string;
  technique_name: string;
  tactic: string;
  rationale: string;
  url: string;
}

const techniquesMap = (mitreCatalog as any).techniques as Record<
  string,
  { technique_id: string; technique_name: string; tactic: string; url: string }
>;

const ruleMappingsMap = (mitreCatalog as any).rule_mappings as Record<
  string,
  Array<{ technique_id: string; rationale: string }>
>;

export function getMitreTechniqueUrl(techniqueId: string): string {
  const clean = String(techniqueId || '').trim().toUpperCase();
  if (techniquesMap[clean]?.url) return techniquesMap[clean].url;
  const parts = clean.split('.');
  return parts.length === 2
    ? `https://attack.mitre.org/techniques/${parts[0]}/${parts[1]}/`
    : `https://attack.mitre.org/techniques/${clean}/`;
}

export function getMitreTechniqueMeta(techniqueId: string) {
  const clean = String(techniqueId || '').trim().toUpperCase();
  return techniquesMap[clean] || null;
}

/**
 * Resolves evidence-based MITRE ATT&CK mappings for an alert (from stored `mitre_mappings`,
 * verified `rule_id`, or explicit `mitre_technique_id` / `attack_vector` technique codes).
 * Never guesses mappings solely from alert titles/names.
 */
export function resolveAlertMitreMappings(alert: {
  ruleId?: string;
  rule_id?: string;
  attackVector?: string;
  attack_vector?: string;
  raw_event?: Record<string, any>;
}): MitreTechniqueMapping[] {
  const raw = alert.raw_event || {};
  if (Array.isArray(raw.mitre_mappings) && raw.mitre_mappings.length > 0) {
    return raw.mitre_mappings;
  }

  const out: MitreTechniqueMapping[] = [];
  const seen = new Set<string>();
  const add = (tid: string, rationale: string) => {
    const clean = tid.trim().toUpperCase();
    if (!clean || seen.has(clean)) return;
    const meta = techniquesMap[clean];
    if (!meta) return;
    seen.add(clean);
    out.push({
      technique_id: meta.technique_id,
      technique_name: meta.technique_name,
      tactic: meta.tactic,
      rationale,
      url: meta.url,
    });
  };

  const ruleId = String(alert.ruleId || alert.rule_id || raw.rule_id || '').trim().toUpperCase();
  for (const entry of ruleMappingsMap[ruleId] || []) {
    add(entry.technique_id, entry.rationale);
  }

  const explicit = [raw.mitre_technique_id, alert.attackVector, alert.attack_vector]
    .filter(Boolean)
    .join(',');
  const matches = explicit.match(/\bT\d{4}(?:\.\d{3})?\b/gi) || [];
  for (const tid of matches) {
    add(tid, `Mapped from verified detection metadata (${ruleId || tid}).`);
  }

  return out;
}
