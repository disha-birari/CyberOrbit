# CyberOrbit — Complete Codebase Audit, Functions Inventory & Improvement Roadmap

**Repository:** `https://github.com/disha-birari/CyberOrbit`  
**Inspected Commit:** `9fa3169` (`Merge pull request #1 from disha-birari/ci-fix`)  
**Audit Date:** 2026-12-30  

---

## 1. Verification Snapshot

| Check | Command | Result | Notes |
|---|---|---|---|
| **TypeScript Lint** | `npm run lint` (`tsc --noEmit`) | **PASS (exit 0)** | `tsconfig.json` does **not** enable `"strict": true`, which masks several invalid property accesses in React views. |
| **Node / API / UI Tests** | `npm test` (`node --import tsx --test "src/**/__tests__/*.test.ts"`) | **PASS (`150/150`)** | All 150 tests passed in ~123s (and `150/150` after applying `cyberorbit-fixes.patch`). |
| **Python Backend Tests** | `python -m unittest discover -s backend -p "test_*.py"` | **FAIL (`182/187` passed, `5` failed)** | Ran in ~246s. 5 tests failed locally because `.env` points to live Supabase & stream sink instead of isolated test mocks (see §3.7). |
| **GitHub Actions CI** | `CyberOrbit CI` on `main` (`9fa3169`) | **PASS** | All 4 jobs (`frontend-checks`, `backend-checks`, `docker-checks`, `e2e-checks`) passed in CI without local `.env`. |

---

## 2. Complete Architecture & Functions Inventory

### 2.1 Node / Express API (`server.ts`, `server/`, `src/lib/serverSecurity.ts`)
- **`server.ts`** (`createApiApp`, `startServer`): Configures Express (`12mb` JSON limit, `trust proxy` disabled by default via `TRUST_PROXY`), security/CORS headers, per-IP rate limiting (`120 req/min`), baseline validation, Supabase JWT verification (`REQUIRE_API_AUTH !== 'false'`), Prometheus metrics counters, and mounts 16 domain routers under `/api`:
  1. **`server/routes/auth.ts` (`createAuthRouter`)**: `GET /api/auth/me` — role & tenant scope introspection.
  2. **`server/routes/ai.ts` (`createAiRouter`)**: `POST /api/copilot` (grounded AI chat), `POST /api/analyze-packet`, `POST /api/analyze-alert` (3-agent Prosecutor/Defender/Arbiter debate + RAG + grounded investigation), `POST /api/incidents/embed`, `POST /api/rules/generate` (NL-to-WAF regex), `POST /api/knowledge/seed-mitre`.
  3. **`server/routes/assets.ts` (`createAssetsRouter`)**: `GET/POST /api/assets`, `DELETE /api/assets/:id` (critical asset inventory CRUD).
  4. **`server/routes/detection.ts` (`createDetectionRouter`)**: `POST /api/threat-intel/sync` (CISA KEV), `POST /api/threat-intel/lookup` (AbuseIPDB/VirusTotal/OTX/MISP), `POST /api/threat-intel/sync-taxii` (STIX/TAXII 2.1), `GET /api/rules/sigma`, `POST /api/rules/sigma/run`, `GET /api/detection/coverage`, `GET /api/eval/scorecards`, `POST /api/eval/run`, `GET /api/entities/:ipOrHost`, `GET /api/incidents/:id/timeline`.
  5. **`server/routes/evidence.ts` (`createEvidenceRouter`)**: `GET/POST /api/incidents/:id/evidence`, `DELETE /api/incidents/:id/evidence/:evidenceId`.
  6. **`server/routes/health.ts` (`createHealthRouter`)**: `GET /healthz`, `GET /readyz` (Supabase + Redis + worker heartbeat), `GET /metrics` (Prometheus exposition).
  7. **`server/routes/identity.ts` (`createIdentityRouter`)**: `POST /api/identity/events`, `GET /api/identity/investigate/:principal`.
  8. **`server/routes/ingest.ts` (`createIngestRouter`)**: `POST /api/simulate-attack`, `POST /api/ingest/telemetry`, `POST /api/ingest/pcap` (5 MiB limit), `GET /api/alerts/stream` (SSE), `POST /api/wazuh/alerts`.
  9. **`server/routes/investigations.ts` (`createInvestigationsRouter`)**: `GET/POST/DELETE /api/investigations/queries`, `GET/POST /api/investigations/templates`, `GET/POST/DELETE /api/investigations/pins`.
  10. **`server/routes/ml.ts` (`createMlRouter`)**: `GET /api/ml/status`, `POST /api/ml/feedback`, `POST /api/ml/retrain`, `GET /api/ml/drift`, `POST /api/ml/simulate-drift`, `GET /api/ml/registry`, `POST /api/ml/promote`, `POST /api/ml/rollback`.
  11. **`server/routes/orgs.ts` (`createOrgsRouter`)**: `GET/POST /api/orgs`, `POST /api/orgs/switch`, `GET/POST /api/orgs/:orgId/members`, `POST /api/orgs/:orgId/invite`, `GET /api/orgs/invites`, `POST /api/orgs/invites/:orgId/accept`, `PATCH /api/orgs/:orgId/members/:userId`.
  12. **`server/routes/playbooks.ts` (`createPlaybooksRouter`)**: `GET/POST /api/playbooks`, `PATCH/DELETE /api/playbooks/:id`, `POST /api/playbooks/evaluate`.
  13. **`server/routes/reports.ts` (`createReportsRouter`)**: `POST /api/reports/export-pdf`, `POST /api/integrations/notify`, `GET /api/reports/summary`, `GET/POST /api/reports/schedule`, `POST /api/reports/run-now`, `GET /api/reports/history`, `GET /api/reports/sla`, `GET /api/reports/compliance-export`.
  14. **`server/routes/response.ts` (`createResponseRouter`)**: `GET /api/audit/verify`, `GET /api/policy/autonomy`, `GET/POST /api/audit-logs`, `GET /api/response-actions`, `POST /api/response-actions/blast-radius`, `GET/POST /api/protected-assets`, `DELETE /api/protected-assets/:id`, `POST /api/response-actions/recommend`, `POST /api/response-actions/decide`, `POST /api/response-actions/sweep-expired`, `POST /api/response-actions/execute-simulated`.
  15. **`server/routes/sensors.ts` (`createSensorsRouter`)**: `GET /api/sensors/heartbeat`, `POST /api/sensors/tokens`, `DELETE /api/sensors/tokens/:id`.
  16. **`server/routes/suppression.ts` (`createSuppressionRouter`)**: `GET/POST /api/suppression-rules`, `DELETE /api/suppression-rules/:id`.
- **Core Server Libraries**:
  - `server/llm/gateway.ts` (`LlmGateway`, `redactTelemetryText`, `wrapUntrustedData`, `extractJsonFromLlmText`): Budget/rate-limited Gemini wrapper with `<untrusted_data>` wrapping, caching, and Zod output parsing.
  - `server/llm/investigator.ts` (`gatherTenantEvidence`, `runGroundedInvestigation`, `extractUntrustedFactsToolless`, `runConstrainedTriagePipeline`): Evidence-grounded investigation & tool-less prompt-injection defense.
  - `server/llm/validator.ts` (`validateClaims`) & `server/llm/copilotGrounded.ts` (`runEvidenceGroundedCopilot`).
  - `server/policy/engine.ts` (`decidePolicy`, `inferActionTier`, `deriveAutonomyFromDrift`, `computeAuditRowHash`, `verifyAuditHashChain`): Deterministic T1/T2/T3 containment gating + SHA-256 audit hash-chain.
  - `server/middleware/security.ts` & `server/middleware/validate.ts`: CORS, CSP/security headers, Zod schemas, prototype-pollution guard.
  - `server/lib/*`: `accuracyReport.ts`, `alertStream.ts`, `assetPriority.ts`, `auditLog.ts`, `caseTimeline.ts`, `cidr.ts`, `detectionCoverage.ts`, `errors.ts`, `helpers.ts`, `identityInvestigation.ts`, `mlLocal.ts`, `networkAnomalyDetector.ts`, `redisProbe.ts`, `sigmaRegistry.ts`, `suppression.ts`, `threatIntelLookup.ts`.
  - `src/lib/serverSecurity.ts`: `createRateLimiter`, `createSupabaseAuthMiddleware`, `capRoleByTeam`, `requireRole`, `retrieveSimilarSecurityCases`, `embedResolvedIncident`, `hashCollectorToken`, `resolveIngestOwnerId`, `stampTenantOwner`, `isOrgMember`, `resolveActiveOrgId`, `applyTenantOrOrgFilter`.

### 2.2 Monorepo / Microservice Packages (`services/`, `packages/`, `apps/`)
- **`services/api/src/app.ts` & `server.ts`** (`createFastifyApp`): Experimental Fastify v5 API with `/healthz`, `/readyz`, `/api/tenants`, `/api/alerts`, `/api/alerts/stream`, `/api/analyze-alert`, `/api/response-actions/recommend`, `/api/audit/verify`.
- **`services/triage/src/index.ts`**: Re-exports `gateway`, `investigator`, `validator`, and `policy/engine`.
- **`services/detect/worker.py` & `services/ingest/runner.py`**: Thin Python re-export facades over `backend.*` (no `__main__` entrypoint).
- **`packages/shared/src/index.ts`**: Shared Zod schemas (`SigmaRuleSchema`, `OcsfEventSchema`, policy/LLM schemas).
- **`apps/web/`**: Workspace stub pointing to root `src/`.

### 2.3 Python Backend (`backend/`, `eval/`, `demo/`)
- **`backend/collector/`**:
  - `stream_bus.py` (`TelemetryStreamBus`): Redis Streams (`telemetry.normalized`, `cyberorbit:events:quarantine`) with in-memory `deque` fallback, `XAUTOCLAIM`, heartbeats, and lag metrics.
  - `stream_worker.py` (`StreamTelemetryWorker`): Validates envelopes, deduplicates, runs IOC cache, `ThreatIntelMatcher`, `DetectionRules`, `BehavioralDetectorSuite`, `SigmaRunner`, `NetworkAnomalyDetector`, and `MLDetector`, builds OCSF alerts, correlates incidents, applies suppression, ships to `/api/ingest/telemetry` or Supabase, and serves `/healthz`, `/readyz`, `/metrics`.
  - `suricata_collector.py`, `wazuh_collector.py`, `zeek_collector.py`, `ebpf_collector.py`: Log tailers/parsers for Suricata EVE, Wazuh `alerts.json`, Zeek TSV/JSON, and Cilium Tetragon eBPF JSON.
- **`backend/normalizer/`**: `normalizer.py` (`normalize_suricata_event`, `normalize_zeek_event`, legacy `EventNormalizer`), `ocsf.py` (OCSF v1.1.0 classes `4001`, `2004`, `1007`), `validator.py` (`validate_telemetry_envelope`, `compute_event_hash`).
- **`backend/detection/`**:
  - `engine.py` (`DetectionEngine`), `rules.py` (`DetectionRules` `RL-2001`–`RL-2007` + custom regex rules), `correlation.py` (`IncidentCorrelator`, `EventCorrelator`, `build_provenance_chains`), `scoring.py` (`RiskScorer`), `alert_builder.py` (`ThreatAlertBuilder`), `mitre_mapping.py`, `sigma_runner.py` (`SigmaRunner`).
  - `detectors/`: `window_store.py` (`SlidingWindowStore`), `port_scan.py`, `brute_force.py`, `dns_anomaly.py`, `outbound_exfil.py`, `data_exfiltration.py`, `network_anomaly.py`.
- **`backend/ml/`**: `features.py` (`FeatureExtractor`), `train.py` (`ModelTrainer`), `detector.py` (`MLDetector`), `drift.py` (`ConceptDriftDetector`, PSI/KS), `registry.py` (`ModelRegistry`), `xai.py` (`explain_with_treeshap`), `lgbm/features.py`, `lgbm/train.py` (`CalibratedStackDetector`), `experiment.py`, `benchmark_research.py`.
- **`backend/response/`**: `actions.py` (`HumanInTheLoopResponseManager`), `firewall.py` (`SimulatedFirewallAdapter`), `soar_adapters.py` (`NftablesFirewallAdapter`, `WebhookNotifierAdapter`).
- **`backend/threat_intel/`**: `feed_sync.py` (`ThreatFeedSyncer`), `ioc_cache.py` (`TenantIOCCache`), `matcher.py` (`ThreatIntelMatcher`, `InternalDatabaseProvider`, `AbuseIPDBProvider`, `VirusTotalProvider`, `AlienVaultOTXProvider`).
- **`backend/audit/logger.py`** (`AuditLogger`), **`backend/reports/`** (`SecurityReportGenerator`, `SOCPDFReportBuilder`, `BasicPDFReportBuilder`), **`backend/ai/gemini.py`** (`GeminiSOCCopilot`), **`backend/config/settings.py`** (`Settings`).
- **`backend/eval/` & `eval/` & `demo/`**: `label_zeek.py`, `metrics.py`, `replay_dataset.py`, `run_split_eval.py`, `bench_injection.py`, `bench_throughput.py`, `triage_experiment.py`, `soc_triage_harness.py`, `eval/run_all.py`, `demo/run_scorecard.py`.

### 2.4 React Frontend (`src/`) & Database (`database/migrations/001`–`028`)
- **App & Context**: `src/App.tsx`, `src/context/AuthContext.tsx` (`AuthProvider`, `ROLE_PERMISSIONS`, `DEMO_PROFILES`), `src/context/TimezoneContext.tsx`.
- **12 Views**: `OverviewView`, `IncidentsView`, `LiveTrafficView`, `ThreatIntelView`, `AlertsConsoleView`, `RulesEngineView`, `SensorsView`, `AssetsView`, `MlOpsView`, `AttackReplayView`, `AuditLogsView`, `ReportsView`.
- **22 Components**: `Sidebar`, `TopHeader`, `Toast`, `RealtimeStatusBanner`, `MetricsBar`, `ServiceHealthStrip`, `LiveEventPreviewCard`, `ThreatVectorRadar`, `PriorityTriageStream`, `OrbitCopilotCard`, `LiveGeoAttackMap`, `TrafficVelocityCard` *(unused)*, `AlertDetailDrawer`, `IncidentDetailDrawer`, `EntityDossierDrawer`, `IpHoverPreview`, `LoginFormModal`, `UserProfileModal`, `HumanInTheLoopResponsePanel`, `SoarPlaybooksPanel`, `AttackTopologyGraph`, `MitreAttackMatrix`.
- **6 Hooks & 14 Client Libs**: `useRealtimeController`, `useRealtimeAlerts`, `useRealtimeIncidents`, `useRealtimeNetworkEvents`, `useRealtimeRules`, `useRealtimeThreatIntel`; `supabase.ts`, `apiClient.ts`, `realtimeStream.ts`, `alertWorkflow.ts`, `alertEventStream.ts`, `socMetrics.ts`, `trafficAnalytics.ts`, `incidentQueue.ts`, `attackReplay.ts`, `entityDossier.ts`, `auditLogger.ts`, `mitreAttack.ts`, `shareableLinks.ts`, plus server-only `pcapParser.ts` and `serverSecurity.ts`.
- **Database (`001`–`028`)**: 20+ tables with Supabase RLS, `pgvector` embeddings (`security_knowledge_embeddings`), `organization_members` & `organization_invites` multi-tenancy, `alert_status_history` optimistic locking, `audit_logs` hash-chaining, `model_registry`, `protected_assets`, `assets`, `incident_evidence`, `alert_suppression_rules`, and `028` `RESTRICTIVE` role write/delete checks.

---

## 3. All Identified Issues & Problems

### 3.1 Critical & High Severity Security / Auth / RBAC Issues
1. **Unverified Auth & Header Spoofing in Fastify API (`services/api/src/app.ts`)**:
   - `resolveActor` (`L30–49`) accepts any `Bearer <token>` (except `'invalid'`) without JWT signature verification and trusts client-supplied `x-actor-role` and `x-tenant-id` headers (full tenant impersonation + `ADMIN` escalation).
   - `requireActor` (`L81–86`) defaults anonymous requests to `role: 'ADMIN'` when `requireAuth` is false, and `cors` (`L53`) sets `origin: true`.
2. **PostgREST `.or()` Filter Injection**:
   - `server/llm/investigator.ts:78,86`, `server/routes/response.ts:211,219`, and `server/routes/detection.ts:450,458,466,474` interpolate user/alert strings directly into PostgREST `.or(...)` filter strings without strict IP/hostname validation.
3. **Database RLS Allows `VIEWER`s to Mutate Org-Shared Tables**:
   - `database/migrations/008_organizations_and_sla.sql:79–93`, `010_soar_playbooks.sql:31–33`, and `013_org_rls_complete.sql:7–17` create permissive `FOR ALL` policies checking only `org_id IN (SELECT public.user_org_ids())` with **no role check**. *(Fixed by `028_role_checks_and_invites.sql`.)*
4. **VirusTotal URL Path Injection (`server/lib/threatIntelLookup.ts:213`)**:
   - `vtPath` interpolates `indicator` unencoded (`domains/${indicator}`), unlike `vtGuiPath` (`L224`) which uses `encodeURIComponent`.
5. **Audit Hash-Chain Tamper Bypass & Chain Corruption**:
   - `server/policy/engine.ts:221`: `verifyAuditHashChain` skips rows with `null` `row_hash` (`if (!row.row_hash) continue;`) and still returns `intact: true`.
   - `server/routes/ml.ts:195–196` and `server/routes/orgs.ts:179–189, 222–232` insert directly into `audit_logs` with `prev_hash: null` / no `row_hash`, breaking the hash chain.
   - `server/lib/auditLog.ts:25–51`: Non-atomic read-then-insert forks the chain under concurrency, and queries `prev_hash` by `owner_id` while `response.ts:65` verifies by `applyTenantOrOrgFilter`.
   - `services/api/src/app.ts:63–69` vs `234–240`: Chains across all tenants in memory, then verifies per tenant, guaranteeing `prev_hash mismatch`.
6. **Cross-Tenant LLM Cache Leakage & Spoofed Grounded Evidence**:
   - `server/llm/gateway.ts:168–173, 220`: `computeCacheKey` omits `tenantId` and `sendRawIdentifiers`, allowing cross-tenant cache hits.
   - `server/llm/copilotGrounded.ts:76–95`: `gatherTenantCopilotEvidence` ingests client-supplied `context.evidenceRows` / `context.topAlerts`, allowing callers to fabricate cited IDs/IPs.
7. **Cross-Tenant Leaks in In-Memory / Global State**:
   - `server/routes/detection.ts:427` (`memoryResponseActions`), `server/routes/playbooks.ts:107,124`, and `server/routes/response.ts:328–330` lack `owner_id`/`org_id` checks in memory mode.
   - `server/routes/detection.ts:115` (`sigmaRegistry`) and `server/lib/mlLocal.ts` (`registry.json`) are global across all tenants.
   - `backend/threat_intel/matcher.py:112–124`: `InternalDatabaseProvider.sync_from_supabase` fetches all `threat_indicators` without `owner_id` filtering or `.limit()`.
8. **Policy Hourly Rate Cap Non-Functional (`server/routes/response.ts:363–365, 512, 865`)**:
   - `actionsLastHour` only checked `memoryResponseActions` in `/recommend` and was hardcoded to `0` in `/decide` and `/execute-simulated`. *(Fixed in `cyberorbit-fixes.patch`.)*
   - `server/policy/engine.ts:120`: `observe` mode blocks `MONITOR_HOST` (tier 1).
9. **SSRF DNS Rebinding, CSV Formula Injection & Other Security Gaps**:
   - `server/lib/helpers.ts:89–134`: `validateExternalTaxiiUrl` is vulnerable to DNS rebinding TOCTOU and misses `::127.0.0.1` / `64:ff9b::` / `ff00::/8`.
   - `server/middleware/validate.ts:6–16`: `hasDangerousKeys` stops checking prototype-pollution keys at `depth > 8`.
   - `server/routes/reports.ts:543–552`: CSV export does not neutralize `=`, `+`, `-`, `@` formula prefixes.
   - `server/routes/identity.ts:99`: `.ilike('user', principal)` does not escape `%` or `_`.
   - `backend/ai/gemini.py:307`: Passes Gemini API key in URL `?key=...` instead of `x-goog-api-key` header, and `L289–296, 451–465` injects raw alert JSON into prompts without `<untrusted_data>` delimiters.
   - `src/lib/serverSecurity.ts:91–94`: SSE `/api/alerts/stream` accepts JWT in `?token=` query string.
   - `server/routes/health.ts:74–77`: `/metrics` is unauthenticated when `METRICS_TOKEN` is unset.

### 3.2 Frontend TypeScript, State & Runtime Bugs
1. **`tsconfig.json` Lacks `"strict": true`**: Masks type bugs that would otherwise fail `tsc --noEmit`.
2. **Non-existent RBAC Permission Keys**:
   - `src/views/AssetsView.tsx:125` checks `permissions.canManageRules !== false` (doesn't exist on `ROLE_PERMISSIONS`; evaluates `true` even for `VIEWER`).
   - `src/views/SensorsView.tsx:236` checks `!permissions.canModifyData` (doesn't exist on `ROLE_PERMISSIONS`).
3. **Broken Replay Labeling (`src/views/AttackReplayView.tsx:107–117`)**:
   - Reads `ev.kind`, `ev.label`, `ev.detail`, and `dataset?.incidentId`, whereas `ReplayTimelineEvent` (`src/lib/attackReplay.ts:64–91`) uses `sourceTable`, `title`, `subtitle` and `AttackReplayDataset` has no `incidentId`. Sends `label: 0` for all alerts.
4. **Wrong Org Column in `AuthContext` (`src/context/AuthContext.tsx:172`)**:
   - Reads `data.active_org_id` instead of `data.org_id` (`008_organizations_and_sla.sql:58`), leaving `profile.orgId` always `null`.
5. **Other Frontend Bugs**:
   - `src/views/AlertsConsoleView.tsx:586`: Calls optional `onInspectEntity(p.entity)` without `?.`.
   - `src/lib/shareableLinks.ts:9–21`: `VALID_TABS` omits `'assets'`.
   - `src/App.tsx:578–585`: Drops `citedEventIds`, `confidence`, and `insufficientEvidence` from Copilot replies even though `OrbitCopilotCard.tsx:134–146` renders them.
   - `src/components/IpHoverPreview.tsx:5,24`: Global `dossierPreviewCache` is never cleared on tenant switch and state doesn't reset when `ip` prop changes.
   - `src/views/RulesEngineView.tsx:249–253`: `handleMarkFalsePositive` mutates `alerts` directly via Supabase client, bypassing `executeAlertStatusTransition` (no `version` check, no history/audit log).
   - `src/views/ThreatIntelView.tsx:26,307`: `selectedRecord` typed `any`, masking `activeRecord.ip` mismatch with `ThreatIndicatorRecord`.

### 3.3 Schema Mismatches & Data Pipeline Bugs
1. **Zeek `bytes_in`/`bytes_out` Direction Inversion**:
   - `backend/normalizer/normalizer.py:114–117` and `backend/eval/label_zeek.py:89–92` map `orig_bytes -> bytes_in`, `resp_bytes -> bytes_out`.
   - `backend/ml/lgbm/features.py:37–40` maps `bytes_out -> orig_bytes`, `bytes_in -> resp_bytes` — exact opposite.
2. **`audit_logs` Schema Conflict in Python**:
   - `backend/response/actions.py:351–359` writes `{operator_name, entity_type, entity_id, details, created_at}` while `backend/audit/logger.py:169–177` writes `{user, entity, old_value, new_value, timestamp}`.
   - Both `actions.py:329` and `logger.py:170` drop 12-char `act-...`/`audit-...` IDs (`if len(id) == 36 else None`), causing `.upsert()` to insert duplicate rows instead of updating.
   - `actions.py:290–299`: `decide_action("APPROVED")` calls `execute_simulated_action`, creating a *second* `ResponseActionRecord` and syncing both.
3. **`ThreatIntelMatcher` & `TenantIOCCache` Column Mismatches**:
   - `backend/threat_intel/matcher.py:120`: `"." in origin` classifies every domain as `"IP"`, breaking domain lookups and misclassifying hashes as `"DOMAIN"`.
   - `backend/threat_intel/ioc_cache.py:106` selects `indicator, indicator_type`, which `feed_sync.py:68–79` never writes.
   - `server/routes/playbooks.ts:169` queries `threat_indicators.eq('indicator', ip)` while writers populate `origin`.
4. **Database Migration & RPC Gaps**:
   - `004_multi_tenant_user_isolation.sql:238,266,331` (`transition_alert_status`, `add_alert_note`) and `007_pgvector_tenant_fix.sql:111` (`match_security_knowledge`) check `owner_id` only, blocking org teammates.
   - `022_profiles_and_team_stamping.sql:13–19`: Restricts admin profile view to `shares_org()`, hiding solo users; `L62` omits `stamp_owner_org()` from `traffic_metrics`, `threat_indicators`, `security_rules`, `response_actions`, `audit_logs`, `assets`, `incident_evidence`.
   - `017_policy_and_audit_chain.sql`: `autonomy_policies` lacks `UNIQUE(org_id)`/`UNIQUE(owner_id)`. `024_assets.sql` & `025_incident_evidence.sql` lack `REFERENCES` FKs and `DEFAULT auth.uid()`.
5. **`server/llm/validator.ts:67`**: Rejects evidence rows where `row.owner_id !== tenantId`, dropping valid team (`org_id`) evidence.

### 3.4 Collector, Stream Worker & Detector Reliability Bugs
1. **Unbounded Memory Leaks**:
   - Python: `EbpfTetragonCollector.seen_ids` (`ebpf_collector.py:53`), `ZeekCollector.ingested_hashes` (`zeek_collector.py:49`), `IncidentCorrelator.incidents` (`correlation.py:84`, $O(N)$ scan per alert), `PortScanDetector`, `OutboundExfilDetector`, `DataExfiltrationDetector`, `NetworkAnomalyDetector`, `SlidingWindowStore._mem_*`, `AuditLogger.logs_registry` ($O(N)$ `insert(0)`).
   - Node: `networkAnomalyDetector.ts:42,98` (`scanWindows`), `gateway.ts:134` (`callTimestampsByTenant`), `auditLog.ts:60` (`memoryAuditLogs`), `investigations.ts:102–103`, `reports.ts:97–99`, `services/api/src/app.ts:59–61`.
2. **File Rotation & Missing File Crashes**:
   - `watch()` in `ebpf_collector.py:268`, `suricata_collector.py:557`, `wazuh_collector.py:315` crashes on `FileNotFoundError` and stalls permanently after logrotate; `ZeekCollector.parse_zeek_file` (`zeek_collector.py:147`) doesn't reset offset on truncation.
3. **`TelemetryStreamBus` & `StreamTelemetryWorker` Gaps**:
   - `stream_bus.py:108–110, 155–156`: Unhandled `json.loads` crash on malformed Redis entry; `reclaim_pending` swallows all exceptions.
   - `suricata_collector.py:449`: `requests.post` has **no `timeout`**.
   - `stream_worker.py:368–369`: ML alerts skip `ThreatAlertBuilder.build_alert` (no `ocsf_finding` or MITRE mapping) and hardcode `severity: "MEDIUM"` at threshold `0.7`.
   - `stream_worker.py:349–351`: Calls `evaluate_single_event` only, so batch `DetectionRules` (`RL-2003/2004/2006`) never fire in the worker.
   - `stream_worker.py:557–582`: Skips `_apply_suppression_rules()` when `ingest_url` is configured.
   - `stream_worker.py:732–735`: `run_forever` has no `try/except` around `process_once()`.
   - `stream_worker.py:249–250`: Synchronous `enrich_reputation()` on the hot path (including private IPs), blocking up to `6s * providers` per cache miss.
4. **Detector Bugs & Overlaps**:
   - `BehavioralDetectorSuite` runs both `OutboundExfilDetector` and `DataExfiltrationDetector` on every event (duplicate alerts).
   - `DetectionRules.evaluate_batch_events` (`rules.py:295`) does `int(dest_port)` without `try/except`; custom regex rules (`L137–156`) have no ReDoS protection.
   - `NetworkAnomalyDetector` (`network_anomaly.py:213, 293`) allows cold-start baseline poisoning and permanently accumulates `unseen_pair_counts` on benign traffic.
   - `SigmaRunner` (`sigma_runner.py:121, 173–178`): Unhandled `re.error` on invalid rule regex; quantifier `replace(..., 1)` and token regex don't handle hyphenated selection names.
   - `ebpf_collector.py:117,140`: Hardcodes `127.0.0.1` for `process_exec`, polluting IP detectors; `int(pid)` at `L91,169` crashes on non-numeric `pid`.
5. **Race Conditions**:
   - `server/routes/response.ts:781–784`: `sweepExpiredBlockIps` lacks `.in('status', ['SIMULATED', 'EXECUTED', 'APPROVED'])`, allowing concurrent sweeps to double-unblock.
   - `server/lib/mlLocal.ts:33–210` & `backend/ml/registry.py:42–44`: Unlocked read-modify-write on `registry.json`.

### 3.5 ML Pipeline & Evaluation Harness Issues
1. **Severe ML Inference Bottleneck (`backend/ml/detector.py:123–125`, `xai.py:75`)**:
   - `MLDetector.detect_anomaly` calls `explain_with_treeshap` on **every** event (even normal ones), and `xai.py:75` instantiates a new `shap.TreeExplainer(model)` on every single call.
2. **XAI Template Mismatch (`backend/ml/xai.py:12–40` vs `features.py`)**:
   - `FEATURE_SENTENCE_TEMPLATES` uses `ZEEK_FEATURE_NAMES`, which don't match `MLDetector`'s 7 `FEATURE_NAMES`, forcing generic fallback sentences.
3. **In-Sample Data Leakage in `CalibratedStackDetector.fit` (`backend/ml/lgbm/train.py:148–156`)**:
   - Evaluates `calibrated_gbdt` and `iso_forest` in-sample on `X` to train the `LogisticRegression` meta-stacker and pick `self.threshold`, overestimating PR-AUC and underestimating FPR. `tree_explainer_model` is also fit separately from `calibrated_gbdt`.
4. **Throughput Benchmark Drops All Events (`backend/eval/bench_throughput.py:25–41, 59`)**:
   - Passes `source_type="zeek"` with canonical keys (`source_ip`, `bytes_in`) instead of Zeek keys (`id.orig_h`, `orig_bytes`), so `normalize_zeek_event` returns `source_ip=None` and `DetectionEngine` drops 100% of events before detection.
5. **Simulated Eval Harnesses**:
   - `backend/eval/bench_injection.py:61–78` (`defenses_on=True` hardcodes `return "MALICIOUS"`), `eval/soc_triage_harness.py:34–64` (pure `if/else` stubs), `backend/eval/triage_experiment.py:147–198` (heuristic stubs + `api_key=""`), and `demo/run_scorecard.py:46–47` (floors `stack_recall >= 0.85`, `stack_fpr >= 0.001`) do not measure real LLM/model behavior.

### 3.6 Dead Code, UX Gaps & Reports Issues
1. **Unused UI & Duplication**:
   - `TrafficVelocityCard.tsx` is unused; `App.tsx` computes `trafficAnalytics` and passes 9 unused props to `OverviewView.tsx`.
   - `TopHeader.tsx:27–28` ignores `onRunSimulation` / `isSimulating`.
   - `MlOpsView.tsx` renders `Quantitative Research Benchmark Suite` twice (`L511–599` & `L737–825`).
   - `AlertsConsoleView.tsx` ignores `anomalies`, `onReviewAnomaly`, `onAnalyzePayload` passed from `App.tsx`.
   - `server/routes/detection.ts:405–406` has unused `memoryReportSchedules`/`reportScheduleTimers`.
2. **Misleading Hardcoded Status Badges**:
   - `TopHeader.tsx:148–150` hardcodes `SSE LIVE`; `OrbitCopilotCard.tsx:99–102` hardcodes green `ONLINE`; `App.tsx:119` hardcodes `10:00`.
3. **PDF Report Fallback (`backend/reports/pdf_builder.py:320–362`)**:
   - `BasicPDFReportBuilder` returns UTF-8 plain text instead of PDF bytes with hardcoded fake metrics (`12480`, `38`, `5`), and `L157–158` lacks `xml_escape` on `report_date`/`report_type`.
4. **Bundle Separation**: Server-only `pcapParser.ts` and `serverSecurity.ts` live in `src/lib/` alongside browser code.

### 3.7 Local Test Suite Failure Root Cause
- The 5 failing Python unit tests (`test_ebpf_collector_publishes_to_stream_and_worker_evaluates`, `test_wazuh_source_is_accepted_and_not_quarantined`, `test_domain_match`, `test_payload_hash_match`, `test_source_ip_match`) fail when `.env` is present because `ThreatIntelMatcher` and `StreamTelemetryWorker` connect to the live Supabase project (`mvihfobmtejywbfkpmuq.supabase.co`) and live sink instead of running against isolated mocks/in-memory stores.

---

## 4. Verification of the 10 Reported Issues & `cyberorbit-fixes.patch` Analysis

All 10 issues raised in your review were **verified directly against `9fa3169` (`main`)** — **all 10 existed in the repository** and were **patched via `cyberorbit-fixes.patch`**:

| # | Reported Issue | Existed in `main`? | Verified Location & Cause | Status in `cyberorbit-fixes.patch` |
|---|---|---|---|---|
| **1** | Read-only `VIEWER` can change team data (`008`, `010`, `013`, `014`, `017`) | **YES** | Permissive `FOR ALL` policies checked `org_id IN (SELECT public.user_org_ids())` without role checks. | **Fixed** — `028_role_checks_and_invites.sql` (`effective_role_rank()` + `RESTRICTIVE` policies on 22 tables) + `database/test_028_roles.sql`. |
| **2** | Anyone can pull another user into their team (`server/routes/orgs.ts`) | **YES** | `POST /api/orgs/:orgId/invite` (`orgs.ts:167–178`) inserted directly into `organization_members` and overwrote `user_profiles.org_id`. | **Fixed** — `organization_invites` table, `GET /api/orgs/invites`, `POST /api/orgs/invites/:orgId/accept`, and `UserProfileModal.tsx` UI. *(Invite audit log at `orgs.ts:229` still writes without `prev_hash`/`row_hash`.)* |
| **3** | `"EXECUTED"` shown even when block failed (`server/routes/response.ts`) | **YES** | `decide` (`response.ts:610–617`) ignored `spawn` exit code/stdout and set `nextStatus = 'EXECUTED'`. | **Fixed** — checks `code === 0 && /"status": "EXECUTED"/.test(out)`, sets `nextStatus = 'FAILED'`, and skips `updateIncidentStatusIfPresent` on `FAILED`. |
| **4** | A decided action can be rewritten (`server/routes/response.ts`) | **YES** | `response.ts:468` skipped the status guard when `dry_run` was true, so `decision: "REJECTED", dry_run: true` overwrote `SIMULATED` → `REJECTED`. | **Fixed** — returns early before any DB write when `decision === 'REJECTED' && dry_run`. |
| **5** | `VIEWER` can inject fake alerts (`resolveIngestOwnerId` in `src/lib/serverSecurity.ts`) | **YES** | `resolveIngestOwnerId` (`serverSecurity.ts:380–406`) checked `token_hash` & `is_active` without checking owner role. | **Fixed** — checks `user_profiles` + `capRoleByTeam` (returns 403 for `VIEWER`) and restricts `collector_tokens` writes in `028`. |
| **6** | Hourly block limit skipped on approval (`response.ts:512, 865`) | **YES** | `decide` (`L512`) and `execute-simulated` (`L865`) passed `actionsLastHour: 0`; `recommend` (`L349`) only counted `memoryResponseActions`. | **Fixed** — `actionsLastHour(userId)` queries `response_actions` (failing closed with `Number.MAX_SAFE_INTEGER` on DB error). |
| **7** | New users stuck as `VIEWER` with no `ADMIN` setup step | **YES** | `006`/`022` defaulted sign-ups to `VIEWER` with `trg_prevent_self_role_escalation`; `README.md` lacked `ADMIN` promotion SQL. | **Fixed** — documented in `README.md`. |
| **8** | `ai_analyses` readable without logging in (`001_security_monitoring.sql`) | **YES** | `001_security_monitoring.sql:290–292` created `"Public select access for ai_analyses" FOR SELECT USING (true)`. | **Fixed** — `028_role_checks_and_invites.sql` drops `"Public select access for ai_analyses"`. |
| **9** | Analysts can write false audit entries (`POST /api/audit-logs`) | **YES** | `response.ts:141–165` accepted `RESPONSE_*` / `USER_ROLE_CHANGED` actions and trusted client `timestamp`. | **Fixed** — returns `403` for `RESPONSE_*` and `USER_ROLE_CHANGED`, forces server `new Date().toISOString()`, and adds `server_only_actions` RLS in `028`. |
| **10** | Built server code downloadable in production (`dist/server.cjs`) | **YES** | `package.json:13` output `dist/server.cjs` + `.map` into `dist/`, served publicly by `server.ts:322`. | **Fixed** — moved esbuild output to `build/server.cjs` in `package.json`, `Dockerfile.web`, `playwright.config.ts`, `.gitignore`, and `.dockerignore`. |

---

## 5. How We Can Do Better — Prioritized Improvement Roadmap

### P0 — Immediate Security, Auth & Data Integrity Fixes
1. **Harden Fastify Auth (`services/api/src/app.ts`)**: Replace header-trusting `resolveActor` with real JWT verification (`createSupabaseAuthMiddleware`), remove the `ADMIN` fallback, restrict CORS origins, or retire the duplicate Fastify stub if Express is canonical.
2. **Update Org RPCs (`database/migrations/`)**: Update `transition_alert_status`, `add_alert_note`, and `match_security_knowledge` RPCs to authorize org members (`org_id IN (SELECT public.user_org_ids())`), not just `owner_id`.
3. **Eliminate Filter & URL Injections**: Validate IPs/hostnames strictly before PostgREST `.or()` calls (`investigator.ts`, `response.ts`, `detection.ts`), `encodeURIComponent(indicator)` in `threatIntelLookup.ts:213`, escape `%`/`_` in `identity.ts:99`, sanitize CSV formula prefixes in `reports.ts:543`, and move Gemini API key to `x-goog-api-key` + `<untrusted_data>` wrapping in `backend/ai/gemini.py`.
4. **Repair Audit Hash Chain**: Fail verification if `row_hash` is null (`engine.ts:221`), route `ml.ts`/`orgs.ts` through `persistAuditEntry` with DB-level serialization, and allow `MONITOR_HOST` under `observe` mode.
5. **Fix Cross-Tenant Isolation**: Include `tenantId` + `sendRawIdentifiers` in `LlmGateway.computeCacheKey`, stop trusting client `evidenceRows` in `copilotGrounded.ts`, accept org-matched evidence in `validator.ts:67`, and add tenant filters to all memory fallbacks + `InternalDatabaseProvider.sync_from_supabase`.

### P1 — Bug Fixes, Schema Alignment & TypeScript Strictness
1. **Enable `"strict": true` in `tsconfig.json`** and fix all surfaced bugs: `AssetsView.tsx` (`canManageSecurityRules`), `SensorsView.tsx` (`canTriageAlerts`), `AttackReplayView.tsx` (`sourceTable`/`title`/`subtitle`), `AuthContext.tsx` (`data.org_id`), `AlertsConsoleView.tsx` (`onInspectEntity?.`), `shareableLinks.ts` (`'assets'`), and `App.tsx` (Copilot `citedEventIds`).
2. **Fix Zeek Byte-Direction Inversion**: Align `backend/ml/lgbm/features.py:37–40` with `normalize_zeek_event` (`orig_bytes == bytes_in`, `resp_bytes == bytes_out`).
3. **Unify `audit_logs` & `ResponseActionRecord` UUIDs in Python**: Standardize on the Supabase schema (`operator_name`, `entity_type`, `entity_id`, `details`, `created_at`), use 36-char UUIDs, and fix `decide_action` creating duplicate records.
4. **Fix `ThreatIntelMatcher` Classification & Idempotent Sweeps**: Use `ipaddress.ip_address()` instead of `"." in origin` in `matcher.py:120`; add `.in('status', ['SIMULATED', 'EXECUTED', 'APPROVED'])` to `sweepExpiredBlockIps`.

### P2 — ML Rigor, Evaluation Validity & 24/7 Collector Resilience
1. **Speed Up ML Inference 10–50x**: Cache `shap.TreeExplainer` once at model load in `MLDetector` and compute SHAP only when `is_anomaly=True`; align `xai.py` templates with `FEATURE_NAMES`.
2. **Fix `CalibratedStackDetector` & Benchmarks**: Use out-of-fold (`cross_val_predict`) predictions for meta-stacker training and tune thresholds on `val_flows`; fix `bench_throughput.py` event format so `DetectionEngine` actually processes events; wire `bench_injection.py` and `soc_triage_harness.py` to real `LlmGateway` / `GeminiSOCCopilot` calls.
3. **Harden Collectors & Stream Worker**: Add `timeout=` to `SuricataCollector` HTTP posts, wrap `StreamTelemetryWorker.run_forever` and `TelemetryStreamBus` JSON decoding in `try/except`, handle logrotate/truncation in `watch()`, bound all in-memory dedupe/correlator caches with LRU/TTL eviction, and move external TI enrichment off the stream hot path into an async worker.

### P3 — UX Cleanup, Observability & Test Isolation
1. **Clean Up Frontend Dead Code & Badges**: Mount `TrafficVelocityCard` (or remove dead `trafficAnalytics` props), remove duplicate benchmark block in `MlOpsView.tsx`, drive `SSE LIVE` and `ONLINE` badges from real connection/health state, and move `pcapParser.ts`/`serverSecurity.ts` out of `src/lib/`.
2. **Isolate Python Unit Tests from `.env`**: Add a test-mode flag or fixture in `backend/config/settings.py` so `unittest` runs deterministically without hitting live Supabase when `.env` exists locally.
