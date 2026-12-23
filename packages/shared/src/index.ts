import { z } from 'zod';

export { ApiSchemas } from '../../../server/middleware/validate';
export {
  ArbiterSchema,
  CopilotReplySchema,
  DefenderSchema,
  GeneratedRuleSchema,
  PacketAnalysisSchema,
  ProsecutorSchema,
} from '../../../server/llm/gateway';
export { InvestigatorClaimSchema, InvestigatorReportSchema } from '../../../server/llm/investigator';
export { PolicyActionSchema, type AutonomyLevel, type PolicyContext, type PolicyDecision } from '../../../server/policy/engine';
export type { EvidenceRow, StructuredClaim, ValidatedClaim, ClaimValidationSummary } from '../../../server/llm/validator';
export type { ProtectedAssetEntry } from '../../../server/lib/cidr';

/**
 * Canonical Sigma-compatible detection rule schema shared across
 * services/detect (Python worker), services/api (Fastify), and apps/web.
 */
export const SigmaRuleSchema = z.object({
  id: z.string().min(1).max(64),
  title: z.string().min(1).max(200),
  status: z.enum(['experimental', 'test', 'stable', 'deprecated']).default('stable'),
  level: z.enum(['informational', 'low', 'medium', 'high', 'critical']),
  logsource: z.object({
    category: z.string().min(1).optional(),
    product: z.string().min(1).optional(),
    service: z.string().min(1).optional(),
  }),
  detection: z.record(z.string(), z.unknown()),
  tags: z.array(z.string()).default([]),
});

export type SigmaRule = z.infer<typeof SigmaRuleSchema>;

/**
 * Normalized OCSF-aligned telemetry envelope produced by services/ingest
 * and consumed by services/detect and services/api.
 */
export const OcsfEventSchema = z.object({
  event_hash: z.string().min(16).max(128).optional(),
  owner_id: z.string().min(1).max(128).optional().nullable(),
  timestamp: z.string().min(1),
  source_ip: z.string().min(1),
  destination_ip: z.string().optional().nullable(),
  source_port: z.number().int().min(0).max(65535).optional().nullable(),
  destination_port: z.number().int().min(0).max(65535).optional().nullable(),
  protocol: z.string().max(16).default('TCP'),
  event_type: z.string().min(1).max(120),
  severity: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).default('MEDIUM'),
  raw_source: z.enum(['suricata', 'zeek', 'wazuh', 'ebpf', 'pcap']).default('suricata'),
});

export type OcsfEvent = z.infer<typeof OcsfEventSchema>;
