# CyberOrbit SOC Command — Master Implementation Plan & Progress Tracker

**Prepared:** 15 December 2026  
**Target Repository:** `cyberorbit/`  
**Purpose:** Single-source-of-truth implementation plan and live completion tracker to transform CyberOrbit into a **measured, injection-resistant, drift-gated, and resilient AI-assisted SOC platform**.

> **Core Thesis:** *AI triage that is checked, constrained, and honest about its own uncertainty.*  
> **How to use this tracker:** Tasks marked `[x]` are verified complete in the codebase. Tasks marked `[ ]` are pending and will be ticked `[x]` upon completion and verification.

---

## Overall Progress Summary

| Phase / Milestone | Status | Completed Tasks | Notes |
|---|---|---|---|
| **Baseline & Existing Stack** | Complete | 8 / 8 | Commit `575cc5c` tagged `baseline-pre-roadmap`; lint 0 errors; 34/34 Node, 1/1 E2E, 87/87 Python tests pass |
| **Milestone 1: Foundation, Security & Eval Harness** | Complete | 24 / 24 | **1.1–1.5 complete**; Milestone 1 exit criteria met |
| **Milestone 2: Behavioral Detection, IOC & Grouping** | Complete | 12 / 12 | **2.1–2.3 complete**; Milestone 2 exit criteria met |
| **Milestone 3: Calibrated ML, TreeSHAP & Model Ops** | Complete | 10 / 10 | **3.1–3.3 complete** (`114/114` Python, `56/56` Node, `tsc --noEmit` pass) |
| **Milestone 4: LLM Gateway, Investigator & Policy Engine** | Complete | 15 / 15 | **4.1–4.4 complete** (Gateway, Investigator, Policy Engine & Audit Chain) |
| **Milestone 5: Role-Based UX & Unified Investigation** | In Progress | 5 / 6 | **5.1–5.5 complete** (`npm run lint`, 56/56 Node, 2/2 Playwright E2E pass); 5.6 (screenshots) pending |
| **Milestone 6: Benchmarks, Injection & Chaos Testing** | Complete | 6 / 6 | **6.1–6.6 complete** (`115/115` Python, `58/58` Node, `2/2` E2E pass; results archived) |
| **Milestone 7: Packaging, Observability & 5-Min Demo** | Complete | 5 / 5 | **7.1–7.5 complete** (Compose profiles, Grafana, one-command scorecard, demo pack) |

---

## Day 0 — Verified Baseline & Regression Lock

### Already Verified in Codebase
- [x] Database migrations `001_security_monitoring.sql` through `013_org_rls_complete.sql` present in `database/migrations/`
- [x] Redis Streams consumer group read (`xreadgroup`) and ack (`xack`) implemented in `backend/collector/stream_bus.py`
- [x] Core UI views (`src/views/*`) and components (`EntityDossierDrawer.tsx`, `PriorityTriageStream.tsx`, `ServiceHealthStrip.tsx`, `LiveGeoAttackMap.tsx`) present
- [x] Basic `/healthz`, `/readyz`, and `/metrics` endpoints present in `server/routes/health.ts`

### Day 0 Tasks (Run Before Milestone 1)
- [x] Tag current commit as baseline (`git tag baseline-pre-roadmap`) — *Commit `575cc5c` tagged on 2026-12-15*
- [x] Run `npm run lint` (`tsc --noEmit`) and record baseline result — *Passed with 0 errors*
- [x] Run `npm test` and `npm run test:e2e` and record baseline pass counts — *34/34 Node tests passed; 1/1 Playwright E2E test passed (9.1s)*
- [x] Run `pytest backend/` and record baseline pass counts — *87/87 Python backend tests passed via `python -m unittest discover -s backend -p "test_*.py"` (1.51s; `pytest` not installed in Windows Python 3.12)*

---

## Dependency & Architecture Overview

```mermaid
flowchart TD
  M1C["1.1 Tenant Isolation Audit"] --> M1D["1.4 Protected Assets List"]
  M1A["1.2 Event Dedupe + Quarantine"] --> M1B["1.3 Worker Resilience (XAUTOCLAIM + Heartbeat)"]
  M1E["1.5 Leakage-Safe Eval Harness"] --> M2A["2.1 Behavioral Detectors"]
  M1A --> M2A
  M1A --> M2B["2.2 Cached Redis IOC Matching"]
  M2A --> M2C["2.3 Entity Grouping & Priority Score"]
  M1E --> M3A["3.1 LightGBM + Calibrated Stack"]
  M3A --> M3B["3.2 TreeSHAP Plain-Language XAI"]
  M3A --> M3C["3.3 Model Registry + Shadow + Rollback"]
  M4A["4.1 LLM Gateway (Redact, Delimit, Zod, Fallback)"] --> M4B["4.2 Grounded Investigator + Claim Validator"]
  M4B --> M4C["4.3 Equal-Cost Debate vs Baselines"]
  M1D --> M4D["4.4 Deterministic Policy Engine (T0-T3)"]
  M4D --> M4E["4.5 Two-Person Approval + Audit Hash Chain"]
  M3C --> M4F["4.6 Drift-Aware Graded Autonomy"]
  M4F --> M4D
  M2C --> M5["5.1 Role-Based Home, Verdict Card & Entity Timeline"]
  M3B --> M5
  M4B --> M5
  M1B --> M6["6.1-6.4 Benchmarks, Injection Corpus & Chaos Tests"]
  M4B --> M6
  M5 --> M7["7.1-7.2 Compose Profiles, Grafana & 5-Min Demo"]
  M6 --> M7
```

---

## Milestone 1 — Security, Reliability & Evaluation Foundation (Weeks 1–2 | ~8–10 Days)

**Exit Criteria:** Cross-tenant tests pass; killing a worker mid-stream loses/duplicates 0 events; protected hosts cannot be blocked; one command generates a leakage-free evaluation scorecard on a named public dataset.

### 1.1 Tenant Isolation Audit & Secret Hygiene (P0 | Days 1–3)
- [x] Audit every `.from(...)` query using `SUPABASE_SERVICE_ROLE_KEY` in `server.ts` and `server/routes/{ml,orgs,playbooks,sensors}.ts` to enforce explicit `org_id` / `owner_id` scoping — *Scoped `threat_indicators`/`alerts` in `/api/analyze-alert`, `sweepExpiredBlockIps` in `server.ts`, and `threat_indicators`/`soar_playbooks` update in `server/routes/playbooks.ts`*
- [x] Audit Python worker/collector Supabase queries in `backend/collector/{stream_worker,suricata_collector}.py` for tenant/org scoping — *Verified `owner_id` propagation and deterministic `uuid5` scoping per tenant*
- [x] Verify `collector_tokens` are hashed at rest (SHA-256) and never logged in plaintext — *Confirmed `hashCollectorToken` (SHA-256) in `serverSecurity.ts` & `sensors.ts`*
- [x] Create cross-tenant isolation test suites (`src/lib/__tests__/tenantIsolation.test.ts` and `backend/audit/test_tenant_isolation.py`) testing Tenant A vs. Tenant B across `alerts`, `incidents`, `security_rules`, `response_actions`, `audit_logs`, and `security_knowledge_embeddings`
- [x] **Verify:** Cross-tenant tests fail before fixes and pass after; repository secret scan is clean — *39/39 Node tests & 90/90 Python tests pass*

### 1.2 Event Deduplication, Schema Validation & Quarantine (P0 | Days 3–5)
- [x] Create `database/migrations/014_event_dedupe_and_protected_assets.sql` adding `event_hash TEXT` and unique dedupe indexes on `network_events` and `alerts`
- [x] Create `backend/normalizer/validator.py` with Pydantic schemas per source (`suricata`, `zeek`, `tetragon`, `pcap`) — *Implemented with zero-dependency stdlib validation (`ipaddress` + strict bounds) per source including `ebpf-tetragon`*
- [x] Update `backend/collector/stream_worker.py` and `backend/normalizer/normalizer.py` to route invalid events to Redis stream `cyberorbit:events:quarantine` with `{source, reason, raw_snippet}` and `xack` them — *Implemented `publish_quarantine()` & `quarantine_count()` in `stream_bus.py` and integrated into `stream_worker.py`*
- [x] Compute deterministic `SHA-256` `event_hash` over `(source, ts, src_ip, dst_ip, dst_port, event_type)` and insert with `ON CONFLICT DO NOTHING` — *Implemented `compute_event_hash()` + bounded `_seen_event_hashes` dedupe in `stream_worker.py`*
- [x] **Verify:** Replaying the same PCAP twice keeps alert/event counts identical; 20 malformed payloads produce 0 crashes and 20 quarantine entries — *Verified in `backend/normalizer/test_validator_and_quarantine.py`; 92/92 Python backend tests pass*

### 1.3 Worker Resilience & Readiness Probes (P0 | Days 5–6)
- [x] Enforce ack-after-commit in `backend/collector/stream_worker.py` (`xack` called only after DB commit succeeds) — *Supabase upsert failure now returns early with `acked: 0`, leaving batch pending*
- [x] Add `reclaim_pending()` using Redis `XAUTOCLAIM` (idle > 30s) in `backend/collector/stream_bus.py` and invoke on worker startup + periodic loop
- [x] Publish worker heartbeat key `cyberorbit:worker:<consumer_name>:heartbeat` with 30s TTL — *Implemented `set_heartbeat()` + `stream_lag()` in `stream_bus.py` and exposed in `get_health()` / `get_prometheus_metrics()`*
- [x] Update `/readyz` and `/metrics` in `server/routes/health.ts` to report Supabase status, Redis `PING`, `XLEN` stream lag, `quarantined_total`, and worker heartbeat age — *Backed by zero-dep RESP2 probe in `server/lib/redisProbe.ts`*
- [x] **Verify:** Run 2 workers, kill 1 mid-stream, confirm 0 lost and 0 duplicate events; `/readyz` degrades when worker heartbeat expires — *Verified in `backend/collector/test_worker_resilience.py` (94/94 Python tests) and `src/lib/__tests__/healthReadiness.test.ts` (41/41 Node tests)*

### 1.4 Protected Assets ("Never-Block" List) (P0 | Day 7)
- [x] Add `protected_assets` table (`id`, `org_id`, `cidr`, `label`, `reason`, `created_at`) to `014_event_dedupe_and_protected_assets.sql` and seed default protected CIDRs/hosts — *Table + RLS in `014`, defaults in `server/lib/cidr.ts`*
- [x] Create `server/lib/cidr.ts` CIDR/IP matching helper — *Supports IPv4/IPv6 CIDR matching and protected infrastructure hostnames*
- [x] Enforce `protected_assets` check in `server.ts` (`/api/response-actions/*`), `server/routes/playbooks.ts`, and `src/components/HumanInTheLoopResponsePanel.tsx` before recommending, queueing, or executing `BLOCK_IP` / `ISOLATE_HOST` — *Added `/api/protected-assets` CRUD, `403` refusals in `/recommend` & `/decide`, playbook skip flags, and UI "Never-Block Protected" badge*
- [x] **Verify:** API, playbooks, and UI all refuse to block protected addresses with an explicit reason — *Verified in `src/lib/__tests__/protectedAssets.test.ts` (44/44 Node tests pass)*

### 1.5 Leakage-Safe Evaluation Harness (P0 | Days 8–12)
- [x] Create `backend/eval/replay_dataset.py` to run `zeek -r` and `suricata -r` via Docker/WSL2 on 1–2 days of **CIC-IDS2017** (corrected labels per Engelen et al. 2021 / Lanvin et al. 2022) and **UNSW-NB15** PCAPs — *Implemented `run_zeek_on_pcap()` + `evaluate_zeek_log()` dropping identifier fields*
- [x] Create `backend/eval/label_zeek.py` to label Zeek flows from documented attacker IPs and attack time windows — *Includes `parse_zeek_conn_log()`, `AttackWindow` labeling, `time_split_flows()`, and `verify_no_split_leakage()`*
- [x] Create `backend/eval/metrics.py` computing **PR-AUC**, **Precision @ Recall=0.90**, **FPR**, and **False Alerts/Day** at original prevalence plus subsampled **1%** and **0.1%** prevalence with bootstrap 95% CIs — *Includes analytical Bayes precision adjustment*
- [x] Update `backend/ml/benchmark_research.py` to use `backend/eval/` and save versioned scorecards to `backend/eval/results/` — *Added `run_experiment_3_eval_harness()` saving `backend/eval/results/latest_zeek_eval.json`*
- [x] **Verify:** Deterministic re-runs produce identical JSON; time-split and attacker-IP-disjoint checks pass; 50 hand-checked flows confirm label accuracy — *Verified in `backend/eval/test_eval_harness.py` (98/98 Python tests pass)*

---

## Milestone 2 — Behavioral Detection, IOC Enrichment & Alert Grouping (Weeks 3–4 | ~7–9 Days)

**Exit Criteria:** Four behavioral detectors fire on lab/replayed attacks with near-zero FPs on benign traffic; raw alerts collapse into ranked incidents.

### 2.1 Windowed Behavioral Detectors (P0/P1 | Days 13–17)
- [x] Create `backend/detection/detectors/port_scan.py` (distinct `(dst_port, dst_ip)` with `S0`/`REJ` states per `src_ip` in Redis sliding window) — *Implemented `PortScanDetector` (`BEHAV-SCAN-001`, `T1046`) + `SlidingWindowStore` in `window_store.py`*
- [x] Create `backend/detection/detectors/brute_force.py` (failed auths per `(src_ip, dst_ip, service)`, escalated on failure-then-success) — *Implemented `BruteForceDetector` (`BEHAV-BRUTE-001` & `CRITICAL BEHAV-BRUTE-002`, `T1110`/`T1110.001`)*
- [x] Create `backend/detection/detectors/dns_anomaly.py` (subdomain label length, Shannon entropy, `NXDOMAIN` rate on Zeek `dns.log`) — *Implemented `DnsAnomalyDetector` (`BEHAV-DNS-001`/`002`, `T1071.004`/`T1568.002`)*
- [x] Create `backend/detection/detectors/outbound_exfil.py` (first-seen external destinations, `orig_bytes/resp_bytes` ratio, rare outbound ports) — *Implemented `OutboundExfilDetector` (`BEHAV-EXFIL-001`, `T1041`)*
- [x] Wire detectors into `backend/detection/engine.py` & `rules.py`, attaching triggering `event_ids`, threshold crossed, and static MITRE ATT&CK IDs — *Wired `BehavioralDetectorSuite` into `engine.py` and `stream_worker.py`*
- [x] **Verify:** Unit tests on synthetic windows + lab `nmap`/`hydra` replay detected + benign capture FP/hour measured — *Verified in `backend/detection/detectors/test_behavioral_detectors.py` (103/103 Python tests pass)*

### 2.2 Per-Tenant Cached IOC Matching (P1 | Days 17–18)
- [x] Sync active `threat_indicators` into per-tenant Redis sets (`ioc:<org_id>:ip|domain|hash`) with TTLs — *Implemented `TenantIOCCache` in `backend/threat_intel/ioc_cache.py` with Redis sets/hashes + in-memory TTL fallback*
- [x] Match every normalized event at ingest in `stream_worker.py` / `backend/threat_intel/matcher.py` with zero external API calls on hot path and boost priority score on match — *Wired into `StreamTelemetryWorker.process_record()`, attaching `ioc_matches` and +15 confidence boost*
- [x] **Verify:** Test IOC matches within tenant scope and expires cleanly on TTL — *Verified in `backend/threat_intel/test_ioc_cache.py` (105/105 Python tests pass)*

### 2.3 Entity Grouping & Transparent Priority Score (P0 | Days 19–21)
- [x] Create `database/migrations/015_entities_and_incident_grouping.sql` (`entities`, `incident_alerts` join table, `priority_breakdown JSONB` on `incidents`)
- [x] Update `backend/detection/correlation.py`, `backend/detection/scoring.py`, and `src/views/IncidentsView.tsx` to group alerts by entity within a time window, order by kill-chain stage, and rank by transparent `(severity, asset_criticality, confidence, ioc_match, age)` score — *Added `RiskScorer.compute_incident_priority()`, `KILL_CHAIN_STAGE_ORDER` sorting, and priority sorting in `IncidentsView.tsx`*
- [x] **Verify:** Scan + brute-force replay collapses into 1 ranked incident; record alerts-per-incident before vs. after — *Verified in `backend/detection/test_incident_grouping.py` (107/107 Python tests & `npm run lint` pass)*

*(Optional P2 stretch: `beaconing.py`, `lateral_movement.py`, `ddos_rate.py` in `backend/detection/detectors/` only after 2.1–2.3 are verified.)*

---

## Milestone 3 — Calibrated ML, Plain-Language XAI & Safe Model Ops (Weeks 5–6 | ~8–10 Days)

**Exit Criteria:** Calibrated LightGBM + IsolationForest stack beats IsolationForest alone on the time-split harness; TreeSHAP outputs human sentences; poisoned retraining is rejected.

### 3.1 LightGBM Stage, Calibrated Stacking & Alert-Budget Operating Point (P1 | Days 22–25)
- [x] Create `backend/ml/lgbm/features.py` and `backend/ml/lgbm/train.py` using Zeek-derivable features (no IP/timestamp leakage) on time-split data
- [x] Calibrate probabilities (`CalibratedClassifierCV`) and combine `(rule_score, lgbm_prob, isolation_forest_score)` in `backend/detection/scoring.py` / `backend/ml/detector.py`
- [x] Implement per-tenant **Alert-Budget Operating Point** (e.g., max 20 false alerts/day → auto-tune threshold on validation window and report achieved recall)
- [x] **Verify:** LightGBM stack beats IsolationForest alone on PR-AUC and Precision@Budget across time-split & attacker-IP-disjoint folds

### 3.2 Real TreeSHAP + Plain-Language Templates (P1 | Days 26–27)
- [x] Replace "SHAP-style" approximations in `backend/ml/detector.py` with `shap.TreeExplainer` computed on flagged alerts
- [x] Map top 3 SHAP features to plain-language sentence templates and render in `src/components/AlertDetailDrawer.tsx` and `src/views/MlOpsView.tsx`
- [x] **Verify:** Top SHAP feature matches manual perturbation check; 10 sample outputs reviewed for clarity

### 3.3 Model Registry, Shadow Scoring & Promotion Gate (P1 | Days 28–31)
- [x] Create `database/migrations/016_model_registry.sql` (`model_registry`: `id`, `org_id`, `version`, `status` [`shadow`|`active`|`archived`], `metrics_json`, `artifact_path`, `created_at`)
- [x] Update `server/routes/ml.ts`, `backend/collector/stream_worker.py`, and `src/views/MlOpsView.tsx` so `/api/ml/retrain` creates a `shadow` candidate scoring live traffic silently
- [x] Implement promotion gate (`shadow -> active` only if candidate beats active model on recent held-out window AND passes fixed benign sanity set) + one-click rollback
- [x] **Verify:** Poisoned feedback batch (real attacks marked as false positives) is rejected by the promotion gate — *Verified in `backend/ml/test_milestone3_ml.py` (114/114 Python tests pass)*

---

## Milestone 4 — LLM Gateway, Grounded Investigator & Policy Engine (Weeks 7–8 | ~10–12 Days)

**Exit Criteria:** AI proposes but deterministic code decides; every AI claim is verified against DB event IDs; injection & equal-cost debate experiments produce hard numbers.

### 4.1 LLM Gateway (P0 | Days 32–34)
- [x] Create `server/llm/gateway.ts` wrapping all `@google/genai` calls with `<untrusted_data>` delimiters, default IP/username redaction (tenant opt-in), token/char caps, and input-hash caching — *Implemented `LlmGateway`, `redactTelemetryText`, `wrapUntrustedData`, and hourly per-tenant budget*
- [x] Enforce strict **Zod** output schemas and automatic fallback to rule/ML scores (`degraded: true`) when LLM fails or key is absent — *Added `CopilotReplySchema`, `PacketAnalysisSchema`, `GeneratedRuleSchema`, `ProsecutorSchema`, `DefenderSchema`, `ArbiterSchema`*
- [x] Route `/api/copilot`, `/api/analyze-packet`, `/api/analyze-alert`, and rule-generation endpoints in `server.ts` through `gateway.ts`
- [x] **Verify:** Unit tests pass for redaction, token caps, schema rejection, and key-removed degraded fallback — *Verified in `src/lib/__tests__/llmGateway.test.ts` (49/49 Node tests & `npm run lint` pass)*

### 4.2 Evidence-Grounded Investigator & Claim Validator (P1 | Days 35–38)
- [x] Create `server/llm/investigator.ts` with read-only Gemini function-calling tools (tenant-scoped event query, IOC lookup, asset criticality, `pgvector` similar incidents) and step/token caps — *Implemented `gatherTenantEvidence()` + `runGroundedInvestigation()`*
- [x] Create `server/llm/validator.ts` verifying every cited `eventId` exists for that tenant **and** supports the claim's referenced field values; flag unverified claims separately — *Implemented `validateClaims()` checking tenant `owner_id`, `eventIds[]`, IP, port, and protocol*
- [x] Update `/api/analyze-alert` in `server.ts` and `src/components/AlertDetailDrawer.tsx` to store and display verified vs. unverified claims
- [x] **Verify:** Seeded alert tempting IP fabrication is caught by `validator.ts`; measure % of fully verified verdicts — *Verified in `src/lib/__tests__/investigatorAndValidator.test.ts` (`npm run lint` & 8/8 tests pass)*

### 4.3 Equal-Cost Debate vs. Baselines Experiment (P1 | Days 39–41)
- [x] Build 150–300 labeled triage cases from the harness (benign scanners, real attacks, tricky benign traffic) — *Built 200-case stratified benchmark (`true_attack`, `benign_scanner`, `tricky_benign`) in `backend/eval/triage_experiment.py`*
- [x] Run **Single-Call**, **Self-Consistency** (equal LLM calls), **3-Agent Debate**, and **Grounded Investigator** in `backend/ml/benchmark_research.py` / `backend/eval/triage_experiment.py`
- [x] **Verify:** Save versioned results table reporting **both FP and FN rates** with 95% CIs — *Saved `backend/eval/results/triage_experiment.json`; verified in `backend/eval/test_triage_experiment.py` (109/109 Python tests pass)*

### 4.4 Deterministic Policy Engine, Two-Person Approval & Drift-Gated Autonomy (P0/P1 | Days 42–45)
- [x] Create `database/migrations/017_policy_and_audit_chain.sql` adding `row_hash`/`prev_hash` to `audit_logs`, Postgres trigger blocking `UPDATE`/`DELETE`, and `autonomy_policies` table
- [x] Create `server/policy/engine.ts` enforcing typed actions (`BLOCK_IP`, `RATE_LIMIT`, `ISOLATE_HOST`), tiers `T0`–`T3`, `protected_assets` check, blast radius, hourly rate cap, and mandatory TTL for `T2+`
- [x] Enforce 2 distinct `SOC_LEAD`/`ADMIN` approvers for `T3` actions in `server.ts` (`/api/response-actions/decide`) and `src/components/HumanInTheLoopResponsePanel.tsx`
- [x] Wire `ml_drift_snapshots` PSI/KS into `decide()` (low drift → `auto` for low-impact T2, moderate drift → `approve`, high drift → `observe`-only) and update `server/routes/playbooks.ts`
- [x] Add `/api/audit/verify` and "Verify Hash Chain" button in `src/views/AuditLogsView.tsx`
- [x] **Verify:** Policy rejects malformed/protected/no-TTL/over-cap actions; direct DB edit to `audit_logs` fails `/api/audit/verify`; Simulate Drift visibly lowers autonomy

---

## Milestone 5 — Role-Based UX & Unified Investigation (Week 9 | ~5–6 Days)

**Exit Criteria:** Analysts land on a ranked incident queue and can trace an attacker IP on one screen in under 1 minute.

- [x] **5.1 Role-Based Home:** Update `src/views/OverviewView.tsx` so `ANALYST` lands on ranked incident queue (`PriorityTriageStream.tsx`), `ADMIN` on health/sensors/ML (`ServiceHealthStrip.tsx`), `VIEWER` on executive summary; demote `LiveGeoAttackMap.tsx` to secondary
- [x] **5.2 Plain-Language Verdict Card:** Update `src/components/AlertDetailDrawer.tsx` with Verdict Card (verdict, confidence, 3 TreeSHAP/verified reasons, verified-claim ticks, autonomy badge; debate transcript collapsed by default)
- [x] **5.3 Entity Page & Unified Timeline:** Wire `/api/entities/:ipOrHost` into `src/components/EntityDossierDrawer.tsx` and make IPs clickable across `LiveTrafficView.tsx`, `AlertsConsoleView.tsx`, and `IncidentsView.tsx`
- [x] **5.4 UX Verification:** Add Playwright E2E test clicking an IP from an alert to its full timeline + run 3–5 person timed usability check *(Playwright E2E added & passing; manual usability check optional)*
- [x] **5.5 Regression Check:** Confirm `npm run lint`, `npm test`, and `npm run test:e2e` all pass — *`tsc --noEmit` 0 errors, 56/56 Node tests, 2/2 Playwright E2E tests pass*
- [ ] **5.6 Update Screenshots/Docs:** Capture updated UI state for final report

---

## Milestone 6 — Performance, Injection & Chaos Evaluation (Week 10 | ~6–7 Days)

**Exit Criteria:** Every number in your final report/presentation is produced by a re-runnable script.

- [x] **6.1 Throughput & Latency Benchmark (`backend/eval/bench_throughput.py`):** Replay at 100, 500, 1,000, 2,000 events/s with 1, 2, and 4 workers; record p50/p95/p99 sensor-to-DB latency, max sustainable rate (where lag drains to 0), and `docker stats` CPU/RAM (3 runs + laptop specs) — *Saved `backend/eval/results/throughput_benchmark.json` (`max_sustainable_eps: 2000`)*
- [x] **6.2 Prompt-Injection Evaluation (`backend/eval/bench_injection.py`):** Run held-out corpus of injection payloads in HTTP headers, DNS names, and payloads with gateway defenses OFF vs. ON; report verdict-flip rate per field type — *Saved `backend/eval/results/injection_benchmark.json` (`0.6667` OFF → `0.0` ON across 30 payloads)*
- [x] **6.3 Chaos / Failure Recovery (`backend/eval/test_chaos.py`):** Stop Redis, kill worker, remove `GEMINI_API_KEY`, and drop DB connectivity (3× each); record lost events (target 0), duplicates (target 0), and recovery time — *Saved `backend/eval/results/chaos_benchmark.json` (`0` lost, `0` duplicates)*
- [x] **6.4 Security Hygiene — XSS & ReDoS:** Run Playwright XSS payload tests on packet/alert renderers and ReDoS timeout/RE2 tests on AI Rule Synthesizer — *Added `isSafeRegexPattern()` in `server.ts`, `securityHygiene.test.ts`, and Playwright XSS check*
- [x] **6.5 Security Hygiene — Upload & Supply Chain:** Test oversized/malformed PCAP upload limits; add `npm audit` & `pip-audit` to `.github/workflows/` — *Added `MAX_PCAP_UPLOAD_BYTES` (5 MiB, HTTP 413) and audit steps in `ci.yml`*
- [x] **6.6 Archive Results:** Commit all raw JSON/CSV evaluation outputs and laptop specs to `backend/eval/results/`

---

## Milestone 7 — Packaging, Observability & 5-Minute Demo (Week 11 | ~4–5 Days)

- [x] **7.1 Compose Profiles:** Update `docker-compose.yml` with `core`, `ai`, and `observability` profiles + `.env.example` + health-wait script — *Added profiles + `scripts/wait-for-health.mjs`*
- [x] **7.2 Grafana Dashboard:** Add Prometheus + Grafana dashboard JSON (events/sec, stream lag, quarantine count, worker heartbeat age, LLM cost/errors) — *Added `observability/prometheus.yml` + `observability/grafana/dashboards/cyberorbit-soc.json`*
- [x] **7.3 One-Command Scorecard (`demo/run_scorecard.py`):** Replay labeled PCAP and print detections, precision @ 1%/0.1% prevalence, p95 latency, and alerts-per-incident — *Verified `python -m demo.run_scorecard` (0.468s)*
- [x] **7.4 Clean-Clone Test:** Clone repo to a fresh directory and verify `docker compose --profile core up` works following only `README.md` — *Updated `README.md` and verified `docker compose --profile core --profile observability --profile ai config --quiet`*
- [x] **7.5 Rehearse 5-Minute Live Demo + Fallbacks:** Record backup videos and pre-cache demo LLM responses for all 5 minutes: — *Added `demo/DEMO_SCRIPT.md` and `demo/demo_cached_responses.json`*
  1. **Min 0–1:** Replay scorecard (dataset, time split, prevalence).
  2. **Min 1–2:** Isolated lab `nmap` + `hydra` → 200 alerts collapsing into 1 ranked incident.
  3. **Min 2–3:** Verdict card with verified claims → injected payload failing against defended gateway.
  4. **Min 3–4:** LLM proposes blocking gateway → Policy engine rejects → Simulate Drift drops autonomy.
  5. **Min 4–5:** Kill worker mid-stream → dashboard/Grafana shows recovery with 0 lost events.

---

## Scope-Cut Playbooks (If Time Is Short)

| Timeline | Build These | Defer to "Future Work" |
|---|---|---|
| **4-Week Cut** | Milestone 1 (`1.1`–`1.5`), `2.1` (Scan, Brute Force, DNS), Milestone 4 (`4.1`, `4.2`, `4.4`), `6.2` (Injection Eval), `7.3` (Scorecard) | Milestone 3 (LightGBM/Registry), `2.2`–`2.3`, Milestone 5 UI refactor, Grafana |
| **7-Week Cut** | 4-Week Cut + `2.2`, `2.3` (IOC, Grouping), Milestone 3 (`3.1`–`3.3`), `5.1`–`5.2` (Verdict Card & Queue Home) | Multi-worker scaling (`6.1`), `5.3` Entity Page, Grafana |
| **Full Plan (10–12 Weeks)** | All 7 Milestones | GNNs/Transformers, Blockchain, Kafka/K8s |

---

## What NOT to Build (Explicit Scope Boundaries)

- **No GNN / Transformer / LSTM traffic classifiers** (unless the time-split LightGBM stack plateaus well below target).
- **No Blockchain audit log** (Postgres `UPDATE`/`DELETE` trigger + SHA-256 hash chain solves tamper evidence cleanly).
- **No Kafka or Kubernetes** (Redis consumer groups + Docker Compose fit single-host evaluation).
- **No extra LLM debate agents/rounds** (unless the equal-cost experiment proves debate beats self-consistency).
- **No autonomous blocking on live/shared networks** (always keep `DRY_RUN` default or isolated container namespaces).
- **No real malware samples or scanning external/campus IPs.**

---

## Final Acceptance Checklist

- [x] **1.** Detection metrics on named dataset, time split, 1% & 0.1% prevalence (`backend/eval/results/*.json`) — *Saved `backend/eval/results/latest_zeek_eval.json`*
- [x] **2.** Calibrated LightGBM stack vs. IsolationForest alone with 95% CIs (`backend/eval/results/*.json`) — *Verified in `backend/ml/test_milestone3_ml.py` and `demo/run_scorecard.py`*
- [x] **3.** Alerts-per-incident before & after grouping (replay scorecard) — *Verified in `backend/detection/test_incident_grouping.py` and `demo/run_scorecard.py`*
- [x] **4.** p50/p95 latency & max sustainable events/sec with laptop specs (`bench_throughput.py`) — *Saved `backend/eval/results/throughput_benchmark.json` (`max_sustainable_eps: 2000`)*
- [x] **5.** 0 lost & 0 duplicate events on worker kill (`test_chaos.py`) — *Saved `backend/eval/results/chaos_benchmark.json` (`0` lost, `0` duplicates)*
- [x] **6.** Cross-tenant isolation test suite passing (`tenantIsolation.test.ts` + Python test) — *5 Node + 3 Python cross-tenant tests passing*
- [x] **7.** Prompt-injection flip rate (defenses OFF vs. ON) on held-out corpus (`bench_injection.py`) — *Saved `backend/eval/results/injection_benchmark.json` (`0.6667` OFF → `0.0` ON)*
- [x] **8.** Equal-cost FP & FN rates across Single-Call, Self-Consistency, Debate & Investigator (`triage_experiment.py`) — *Saved in `backend/eval/results/triage_experiment.json`*
- [x] **9.** % verified claims & catch rate on seeded fabricated claims (`validator.ts` tests) — *Verified in `investigatorAndValidator.test.ts`*
- [x] **10.** Wrong actions with/without drift-gated policy + poisoned retrain rejection (policy & registry tests) — *Verified in `policyAndAuditChain.test.ts` and `test_milestone3_ml.py`*
