export type NavigationTab =
  | 'overview'
  | 'traffic'
  | 'threats'
  | 'alerts'
  | 'incidents'
  | 'rules'
  | 'sensors'
  | 'assets'
  | 'mlops'
  | 'replay'
  | 'audit'
  | 'reports';

export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type IncidentStatusType =
  | 'OPEN'
  | 'ACKNOWLEDGED'
  | 'INVESTIGATING'
  | 'CONTAINED'
  | 'RESOLVED'
  | 'FALSE_POSITIVE'
  | 'UNREVIEWED'
  | 'CONFIRMED'
  | 'MITIGATED'
  | 'DISMISSED';

export interface RelatedAlertItem {
  id: string;
  rule_id: string;
  rule_name: string;
  severity: SeverityLevel;
  confidence: number;
  source_ip: string;
  destination_ip: string;
  evidence: string;
  timestamp: string;
}

export interface CyberIncident {
  id: string;
  alert_id?: string;
  title: string;
  severity: SeverityLevel;
  status: IncidentStatusType;
  source_ip: string;
  target_asset: string;
  attack_vector: string;
  confidence: number;
  risk_score: number;
  summary?: string;
  assigned_to?: string;
  rule_ids?: string[];
  alert_count?: number;
  evidence_summary?: string;
  related_alerts?: RelatedAlertItem[];
  first_seen_at: string;
  last_seen_at: string;
  created_at: string;
  updated_at: string;
}


export type AlertStatusType = 'UNREVIEWED' | 'CONFIRMED' | 'MITIGATED' | 'DISMISSED';

export interface AlertStatusHistoryItem {
  id: string;
  alert_id: string;
  previous_status: AlertStatusType;
  new_status: AlertStatusType;
  changed_by: string;
  changed_by_name?: string | null;
  changed_by_role?: string | null;
  reason?: string | null;
  version_after: number;
  created_at: string;
}

export interface AlertNoteItem {
  id: string;
  alert_id: string;
  author_email: string;
  author_name?: string | null;
  author_role?: string | null;
  note: string;
  created_at: string;
}

export interface AnomalyEvent {
  id: string;
  severity: SeverityLevel;
  event: string;
  ip: string;
  destIp?: string | null;
  sourcePort?: number | null;
  destinationPort?: number | null;
  protocol?: string | null;
  asset: string;
  timestamp: string;
  detectedAt?: string;
  createdAt?: string;
  updatedAt?: string;
  status: AlertStatusType;
  confidence: number;
  payloadSnippet: string;
  geoOrigin: string;
  cveId?: string;
  attackVector?: string;
  ruleId?: string | null;
  ruleName?: string | null;
  source?: string | null;
  rawEvent?: Record<string, unknown> | null;
  incidentId?: string | null;
  assignedTo?: string | null;
  reviewedBy?: string | null;
  reviewedAt?: string | null;
  updatedBy?: string | null;
  version?: number;
  triage_debate?: TriageDebateResult | null;
  shap_attributions?: Record<string, number> | null;
}

export interface TriageDebateResult {
  prosecutor: {
    malicious_case: string;
    mitre_ttps: string[];
    prosecutor_confidence: number;
  };
  defender: {
    benign_case: string;
    false_positive_signals: string[];
    defender_confidence: number;
  };
  arbiter: {
    final_verdict: 'ESCALATE' | 'NEEDS_HUMAN_REVIEW' | 'LIKELY_BENIGN' | string;
    calibrated_confidence: number;
    uncertainty_score: number;
    disagreement: boolean;
    auditable_rationale: string;
  };
}

export interface TrafficPoint {
  time: string;
  throughputGbps: number;
  activeFlows: number;
  threatRequests: number;
  synPackets: number;
}

export interface SecurityRule {
  id: string;
  name: string;
  pattern: string;
  action: 'BLOCK' | 'RATE_LIMIT' | 'CHALLENGE' | 'LOG';
  status: 'ACTIVE' | 'PAUSED';
  matchesCount: number;
  priority: number;
  category: string;
  lastTriggered: string;
}

export interface ThreatVector {
  origin: string;
  target: string;
  originCode: string;
  targetCode: string;
  riskScore: number;
  riskLabel: string;
  attackType: string;
  isIsolated: boolean;
}

export interface Operator {
  id: string;
  name: string;
  role: string;
  initials: string;
  avatarColor: string;
  shift: string;
}

export interface ChatMessage {
  id: string;
  sender: 'bot' | 'user';
  text: string;
  timestamp: string;
  confidence?: number;
  citedEventIds?: string[];
  insufficientEvidence?: boolean;
  recommendedAction?: {
    action: string;
    target: string;
    reason: string;
  };
}
