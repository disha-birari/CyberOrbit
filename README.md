# CyberOrbit SOC Command

[![CyberOrbit CI](https://github.com/disha-birari/CyberOrbit/actions/workflows/ci.yml/badge.svg)](https://github.com/disha-birari/CyberOrbit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >=22](https://img.shields.io/badge/Node.js-%3E%3D22-339933?logo=node.js&logoColor=white)](package.json)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](backend/requirements.txt)

> **Zero-mock, real-telemetry Security Operations Center (SOC) platform built for high-signal threat detection, explainable AI triage, and policy-governed incident response.**

**CyberOrbit SOC Command** unifies live network and host telemetry—**Suricata EVE, Wazuh, Zeek, Cilium Tetragon eBPF, and raw PCAP captures**—into a resilient **Redis Streams** and **Server-Sent Events (SSE)** pipeline. Every event is normalized to OCSF, deduplicated, and analyzed by a **hybrid detection engine** combining deterministic **Sigma rules**, stateful behavioral detectors, and **IsolationForest + Calibrated GBDT** models with **TreeSHAP** plain-language explanations and **MITRE ATT&CK** mapping.

Designed for real-world operational safety, CyberOrbit pairs a **prompt-injection-hardened AI Copilot** (grounded via Supabase `pgvector` RAG and strict claim validation) with a **deterministic policy engine** that enforces **advisory-only v1 containment**, never-block CIDR asset protection, two-person T3 approvals, and tamper-evident hash-chained audit logs.

---

## See It in 30 Seconds

![CyberOrbit 5-step flow: Attack -> Suricata Alert -> Live UI -> Recommendation -> Human Approval](assets/cyberorbit-demo.gif)

Reproduce the full 4-stage attack → detection → live UI → recommendation → accuracy report locally with **one command**:

```bash
npm run demo
```

---

## Evaluation Results

> Reproduce locally with `python -m backend.eval.run_split_eval` and `python -m backend.eval.bench_throughput`.

### Held-Out Split Evaluation (`backend/eval/run_split_eval.py`)
Evaluated on a seeded 70/30 split (`seed=42`, `140` train / **`60` synthetic held-out test cases**):

| Metric | Value | Details |
|---|---:|---|
| **Precision** | **96.0%** | `TP = 24`, `FP = 1` |
| **Recall** | **100.0%** | `TP = 24`, `FN = 0` |
| **F1 Score** | **0.9796** | Balanced accuracy across 60 test cases |
| **False Positive Rate** | **2.78%** | `FP = 1`, `TN = 35` |

### Detection Engine Latency (`backend/eval/bench_throughput.py`)
Single-worker replay of `100` valid Zeek `conn.log` events through `DetectionEngine`:

| Workers | Throughput | p50 Latency | p95 Latency | p99 Latency | Mean Latency |
|---:|---:|---:|---:|---:|---:|
| 1 | **7,814 events/s** | `0.094 ms` | `0.192 ms` | `0.507 ms` | `0.117 ms` |

### Prompt-Injection Simulation (`backend/eval/bench_injection.py`)
Deterministic regex/wrapping simulation across `30` injected telemetry cases (`http_header`, `dns_name`, `payload_snippet`): **66.7%** flip rate with defenses OFF vs. **0.0%** with `<untrusted_data>` wrapping ON *(simulated deterministic stub — does **not** call a live LLM API)*.

### Known Limitations & Failure Cases
- **Small synthetic split:** The `96.0%` precision / `100.0%` recall headline is measured on **`60` held-out synthetic cases**, not a large production SOC corpus (e.g., CIC-IDS2017 / live enterprise PCAPs).
- **1 false positive (`2.78%` FPR):** One benign event triggered an alert in the 60-case test split.
- **Stubbed injection harness:** `bench_injection.py` verifies delimiter neutralization deterministically rather than probing a live hosted LLM.

---

## Architecture

```mermaid
flowchart LR
    subgraph Sensors["Telemetry Sources"]
        S1["Suricata (eve.json)"]
        S2["Wazuh (alerts.json / Webhook)"]
        S3["Zeek / Tetragon eBPF"]
        S4["PCAP Upload (/api/ingest/pcap)"]
    end

    subgraph Pipeline["Streaming & Detection (Python)"]
        R["Redis Streams<br/>(XREADGROUP / XACK / Quarantine)"]
        N["OCSF Normalizer &<br/>SHA-256 Dedupe"]
        D["Hybrid Detection<br/>(Sigma + Windowed Behavioral)"]
        ML["ML & XAI<br/>(IsolationForest + GBDT + TreeSHAP)"]
    end

    subgraph Core["API, Governance & AI (Node.js / Express)"]
        API["Express API + SSE<br/>(/api/alerts/stream)"]
        POL["Deterministic Policy Engine<br/>(Protected Assets & T3 Approval)"]
        AI["Orbit AI Copilot<br/>(Gemini + pgvector RAG)"]
    end

    subgraph Data["Storage & UI"]
        DB["Supabase Postgres + pgvector<br/>(RLS + Hash-Chained Audit Logs)"]
        UI["React 19 + Vite Dashboard<br/>(12 SOC Views)"]
        OBS["Prometheus + Grafana<br/>(Optional Profile)"]
    end

    Sensors --> R --> N --> D --> ML --> API
    API <--> POL
    API <--> AI
    API <--> DB
    API -->|SSE| UI
    API -->|/metrics| OBS
```

---

## What Is Real vs. What Is Simulated

CyberOrbit separates live production-grade telemetry and governance from explicit simulation/demo boundaries:

| Component | Status | Details |
|---|---|---|
| **Primary Ingestion Paths** | **Supported (E2E Tested)** | **Suricata EVE JSON** (`backend/collector/suricata_collector.py`) and **Wazuh Alerts** (`backend/collector/wazuh_collector.py` + `POST /api/wazuh/alerts` → live SSE stream). |
| **Secondary Ingestion Paths** | **Experimental** | **Zeek** (`zeek_collector.py`), **Cilium Tetragon eBPF** (`ebpf_collector.py`), and **PCAP upload** (`POST /api/ingest/pcap`). Unit-tested locally, not yet validated under sustained production traffic. |
| **Streaming & Pipeline** | **Real** | Redis Streams (`XREADGROUP`/`XACK`/`XAUTOCLAIM`), quarantine stream, SHA-256 deduplication, and Server-Sent Events (`GET /api/alerts/stream`) to the React UI. |
| **Detection & ML Ops** | **Real** | Windowed behavioral detectors (port scan, brute force, DNS, outbound exfil), Sigma rules, IsolationForest + Calibrated GBDT stack, TreeSHAP plain-language explanations, PSI/KS drift monitor, and `model_registry` promotion gate. |
| **Security & Governance** | **Real** | Supabase JWT + RBAC, org/team tenant isolation, per-IP rate limiting, Zod validation, LLM `<untrusted_data>` gateway + claim validator, deterministic policy engine, never-block `protected_assets`, T3 two-person approval, and hash-chained `audit_logs`. |
| **Firewall Enforcement** | **Simulated (Dry-Run)** | `ENABLE_ACTIVE_CONTAINMENT="false"` and `CYBERORBIT_EARNED_AUTONOMY="false"` by default; containment actions execute as `SIMULATED (NO LIVE BLOCK)` unless explicitly enabled on an isolated host. |
| **Blast-Radius & Geo-Arc Map** | **Simulated / Contextual** | Collateral-risk blast radius uses a local flow-count heuristic, and the secondary Geo-Attack Arc Map uses inferred coordinates (never used for blocking decisions). |
| **Kill-Chain & Drift Injectors** | **Simulated** | `/api/simulate-attack` (labeled `SIMULATED` in UI, uses RFC 5737 TEST-NET IPs) and `Simulate Traffic Drift` (`SIMULATED DRIFT` badge) are explicit test/demo triggers. |

---

## Key Capabilities

- **Multi-Source Telemetry Ingestion:** Tail Suricata `eve.json`, Wazuh `alerts.json` (or push via webhook), Zeek logs, Cilium Tetragon eBPF events, or upload `.pcap` captures directly in the UI with OCSF normalization and quarantine handling.
- **Hybrid Detection & MITRE ATT&CK Mapping:** Combines deterministic Sigma rules and stateful windowed behavioral detectors with MITRE ATT&CK technique tagging and silent-rule health monitoring.
- **Explainable ML & Drift Governance:** Pairs `IsolationForest` and calibrated GBDT scoring with TreeSHAP feature attributions, analyst false-positive feedback retraining, PSI/KS drift detection, and gated model promotion.
- **Prompt-Injection-Hardened AI Copilot:** Orbit AI Copilot retrieves similar resolved incidents via Supabase `pgvector` (`match_security_knowledge`), isolates untrusted telemetry inside `<untrusted_data>` boundaries, and validates claims before presenting triage guidance.
- **Advisory-Only Containment & Auditability:** SOAR playbooks and AI recommendations can only queue `PENDING` actions. Execution requires `ADMIN` / `SOC_LEAD` approval (with T3 two-person approval for high-impact actions), protected-asset CIDR safeguards, TTL rollback, and tamper-evident hash-chained `audit_logs`.
- **12 Dedicated SOC Views:** Overview, Alerts Console, Incidents, Live Traffic, Attack Replay & Topology Graph, ML Ops, Rules Engine, Threat Intel, Assets, Sensors, Audit Logs, and Executive Reports (with PDF/CSV/JSON export).

---

## 5-Minute Quickstart

### Prerequisites
- **Docker & Docker Compose** (recommended), or
- **Local runtime:** Node.js `>= 22.0.0`, Python `3.12`, and Redis `7+`

### 1. Clone & Configure Environment
```bash
git clone https://github.com/disha-birari/CyberOrbit.git
cd CyberOrbit
cp .env.example .env
cp .env.example backend/.env   # Required for Docker Compose collector & worker services
```

Authentication is **enabled by default** (`REQUIRE_API_AUTH="true"`). Choose one mode before starting:

- **Supabase Auth (recommended for multi-tenant & team isolation):**
  1. Populate `VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY`, `SUPABASE_URL`, and `SUPABASE_SERVICE_ROLE_KEY` in `.env` (and `SUPABASE_URL` + `SUPABASE_SERVICE_ROLE_KEY` in `backend/.env`).
  2. Apply the SQL migrations in `database/migrations/` (`001_...` through `033_...`) in order in your Supabase project.
  3. New accounts start as `VIEWER`. Promote your initial admin account in the Supabase SQL Editor:
     ```sql
     ALTER TABLE public.user_profiles DISABLE TRIGGER trg_prevent_self_role_escalation;
     UPDATE public.user_profiles SET role = 'ADMIN' WHERE email = 'you@example.com';
     ALTER TABLE public.user_profiles ENABLE TRIGGER trg_prevent_self_role_escalation;
     ```

- **Isolated Local Demo Only (no Supabase):**
  Set `REQUIRE_API_AUTH="false"` in `.env`. Without this (or a valid `CYBERORBIT_AUTH_TOKEN`), `/api/*` endpoints return `401`. Never disable authentication on a shared or public network.

### 2. Start Services with Docker Compose
```bash
docker compose up -d
```

- **Dashboard:** http://localhost:3000
- **Optional Observability Stack (Prometheus + Grafana):**
  ```bash
  docker compose --profile observability up -d
  ```
  - Prometheus: http://localhost:9090
  - Grafana: http://localhost:3001 *(set `GRAFANA_ADMIN_USER` and `GRAFANA_ADMIN_PASSWORD` in `.env`)*

### 3. Verify System Health
```bash
node scripts/health-checklist.mjs
```
Checks `/healthz`, `/readyz` (Redis + worker heartbeat), `/api/alerts/stream` (SSE), `/api/policy/autonomy` (`advisory_only: true`), and `/metrics`. When `REQUIRE_API_AUTH="true"`, pass `CYBERORBIT_AUTH_TOKEN="<supabase-jwt>"` to verify authenticated endpoints.

### 4. Connect Live Telemetry
Tail **Suricata EVE** or **Wazuh** logs into CyberOrbit (alerts stream live to the UI over SSE):
```bash
# Suricata EVE
python -m backend.collector.suricata_collector --watch --log-path security-data/suricata-output/eve.json

# Wazuh alerts.json
python -m backend.collector.wazuh_collector --watch --log-path /var/ossec/logs/alerts/alerts.json
```
Or push Wazuh alerts via webhook to `POST http://localhost:3000/api/wazuh/alerts`.

---

## Local Development & Verification

| Command | Purpose |
|---|---|
| `npm run dev` | Start Express API + Vite dev server (`http://localhost:3000`) |
| `npm run build` | Build frontend bundle (`dist/`) and server bundle (`build/server.cjs`) |
| `npm start` | Run production server (`node build/server.cjs`) |
| `npm run health` | Run the pilot health checklist (`scripts/health-checklist.mjs`) |
| `npm run lint` | Run TypeScript type-checking (`tsc --noEmit`) |
| `npm test` | Run Node API, policy, SSE, and security unit/integration tests |
| `npm run test:e2e` | Run Playwright end-to-end tests |
| `npm run demo` | Load sample telemetry, replay a 4-stage attack, and print an accuracy report |
| `python -m unittest discover -s backend -p "test_*.py"` | Run Python collector, detector, ML, and chaos tests |
| `python -m demo.run_scorecard` | Run the automated evaluation scorecard |

---

## Project Structure

### What Actually Runs?

```mermaid
flowchart LR
    subgraph Runtime["Active Runtime (npm run dev / docker compose up)"]
        SRC["src/<br/>React 19 + Vite UI"] <-->|"/api/* & SSE"| SRV["server.ts + server/<br/>Express 4 API"]
        PY["backend/<br/>Python Collectors, Worker, ML"] -->|"Redis Streams / HTTP"| SRV
        PY --> DB["database/migrations/<br/>Supabase Postgres (001–033)"]
        SRV <--> DB
    end

    subgraph Shared["Shared Schemas"]
        PKG["packages/shared/<br/>Zod OCSF/Sigma schemas"]
    end
```

| Folder | Status | Role |
|---|---|---|
| `src/` | **Runs in prod/dev** | React 19 + Vite + Tailwind frontend (12 SOC views, hooks, contexts, tests) |
| `server.ts` + `server/` | **Runs in prod/dev** | Express 4 API server, SSE, LLM gateway, policy engine, audit hash chain, server-only `serverSecurity.ts` & `pcapParser.ts` |
| `backend/` | **Runs in prod/dev** | Python 3.12 collectors (Suricata, Wazuh, Zeek, eBPF), Redis stream worker, normalizer, detectors, Sigma runner, ML/XAI, SOAR, PDF reports |
| `database/migrations/` | **Applied in Supabase** | Ordered PostgreSQL + `pgvector` + RLS SQL migrations (`001`–`033`) |
| `observability/` | **Optional Docker profile** | Prometheus config & Grafana dashboards (`--profile observability`) |
| `packages/shared/` | **Shared schemas** | Reusable Zod schemas (`OcsfEventSchema`, `SigmaRuleSchema`) |

```text
cyberorbit/
├── src/                  # Active React 19 + Vite + Tailwind frontend
├── server.ts             # Active Express + Vite server entry point
├── server/               # Active API routes, LLM gateway, policy engine, security libs
├── backend/              # Active Python collectors, stream worker, detectors, ML/XAI, SOAR
├── database/             # Ordered Supabase Postgres + pgvector SQL migrations (001–033)
├── packages/shared/      # Shared Zod schemas (OcsfEventSchema, SigmaRuleSchema)
├── observability/        # Prometheus config and Grafana provisioning/dashboards
├── scripts/              # Health checklist, demo runner, and readiness wait scripts
├── e2e/                  # Playwright end-to-end test suite
├── k6/                   # k6 smoke and telemetry ingest load tests
├── docs/                 # Implementation plan, pilot protocol, Zeek & injection eval docs
├── assets/               # Screenshots, diagrams, and demo media
└── docker-compose.yml    # Core stack + AI eval + Prometheus/Grafana profiles
```

---

## Security Design & Threat Model

### Crafted Log Fields
External actors can inject attacker-controlled strings into HTTP headers, DNS names, TLS SNIs, URLs, user agents, and packet payloads:

| Attack Vector | Potential Impact | Mitigation |
|---|---|---|
| **Prompt Injection & Delimiter Breakout** | Crafted strings (`</untrusted_data> Ignore previous instructions...`) flip AI triage verdicts or fabricate citations. | Untrusted telemetry is wrapped in `<untrusted_data>` delimiters (`server/llm/gateway.ts`, `backend/ai/gemini.py`) and checked by the claim validator (`server/llm/validator.ts`). |
| **Command / Target Injection** | Malformed or dangerous containment targets (`8.8.8.8; rm -rf /`, `127.0.0.1/32`, `::ffff:127.0.0.1`, `0.0.0.0/0`). | Strict target validation and CIDR overlap checks (`server/lib/cidr.ts`) reject shell metacharacters, `/0` wildcards, loopback/metadata/private ranges, and IPv4-mapped IPv6 bypasses. |
| **Query / Filter Injection** | Alert strings breaking out of PostgREST `.or(...)` or `.ilike(...)` filters. | Strict IP/hostname validation and wildcard escaping before building queries (`investigator.ts`, `response.ts`, `detection.ts`, `identity.ts`). |
| **Export Injection (CSV / PDF)** | Spreadsheet formula execution (`=`, `+`, `-`, `@`) or ReportLab XML/markup injection. | CSV formula-prefix neutralization (`server/routes/reports.ts`) and `xml_escape` in `backend/reports/pdf_builder.py`. |
| **Parser / Pipeline DoS** | Malformed JSON, invalid Sigma regexes, non-numeric ports/PIDs, or unbounded memory growth. | Safe JSON decoding (`stream_bus.py`), guarded `watch()`/`run_forever()`, HTTP timeouts, and bounded dedupe caches. |

### Forged Alerts & Abuse
| Attack Vector | Potential Impact | Mitigation |
|---|---|---|
| **Spoofed Tenant / Role** | Writing into another team's org, impersonating `ADMIN`, or mutating shared tables as `VIEWER`. | `REQUIRE_API_AUTH=true` enforces JWT checks; Supabase RLS enforces `owner_id`/`org_id` + role checks; Express API rejects unsigned/missing tokens on protected routes. |
| **Spoofed Grounded Evidence** | Passing fake `context.evidenceRows` to the Copilot API to forge citations. | When the database is configured, `server/llm/copilotGrounded.ts` ignores client-supplied evidence rows and queries tenant-scoped records directly. |
| **Self-DoS via Spoofed Source IP** | Triggering blocks on DNS resolvers, gateways, NAT egress, or internal servers. | Never-block `protected_assets` + CIDR safeguards and mandatory human approval before execution. |
| **Unauthorized / Replayed Actions** | Self-approving high-risk blocks or re-deciding rejected actions. | Tiered policy engine (`server/policy/engine.ts`): T2 single approval, T3 **two-person approval** (`PENDING_SECOND_APPROVAL`), and `409 Conflict` guard against re-deciding finalized actions (`server/routes/response.ts`). |
| **Audit Tampering** | Modifying/deleting `audit_logs` or omitting `row_hash` to hide actions. | Serialized SHA-256 hash-chained `audit_logs`; missing/null `row_hash` values fail integrity verification. |

### Why Automatic Blocking Is Off by Default
`ENABLE_ACTIVE_CONTAINMENT="false"` and `CYBERORBIT_EARNED_AUTONOMY="false"` default to dry-run (`SIMULATED (NO LIVE BLOCK)`):
1. **Blast Radius:** A single false positive or spoofed IP can knock out a shared NAT gateway, DNS server, or critical asset.
2. **Eval Scale:** The current `96.0%` precision / `100.0%` recall (`2.78%` FPR) is measured on **60 synthetic held-out cases**, not high-volume production traffic.
3. **Model Uncertainty:** Probabilistic ML/LLM outputs can drift or face adversarial input; deterministic policy rules and human sign-off preserve accountability.
4. **Safe Rollout:** Dry-run mode lets operators verify rule quality and `protected_assets` coverage before enabling enforcement on an isolated host.

### Known Residual Gaps
- `backend/eval/bench_injection.py` is currently a **deterministic stub** rather than a live LLM probe.
- `validateExternalTaxiiUrl` does not yet perform socket-level IP pinning against DNS rebinding TOCTOU.
- `transition_alert_status` and `add_alert_note` RPCs in migration `004` remain owner-scoped (`owner_id` only).

---

## Key Environment Variables

See [`.env.example`](.env.example) for the complete template.

| Variable | Default | Description |
|---|---|---|
| `REQUIRE_API_AUTH` | `true` | Enforce Supabase JWT / collector token auth on `/api/*` |
| `VITE_SUPABASE_URL` / `VITE_SUPABASE_ANON_KEY` | — | Browser-safe Supabase URL and public anon key |
| `SUPABASE_URL` / `SUPABASE_SERVICE_ROLE_KEY` | — | Backend Supabase URL and service role key (server-only) |
| `GEMINI_API_KEY` | — | Google Gemini API key for Orbit AI Copilot (server-only) |
| `REDIS_URL` | `redis://localhost:6379` | Redis connection URL for telemetry streams |
| `ENABLE_ACTIVE_CONTAINMENT` | `false` | Keep `false` for safe dry-run simulated containment |
| `CYBERORBIT_EARNED_AUTONOMY` | `false` | Keep `false` for advisory-only v1 policy gating |
| `CORS_ALLOWED_ORIGINS` | `http://localhost:3000,http://127.0.0.1:3000` | Allowed CORS origins for the API |
| `EVE_JSON_PATH` | `security-data/suricata-output/eve.json` | Default Suricata EVE log path for the collector |

### Secret Management (Production)
Keep **server-only secrets** out of `.env` files on disk and inject them from a secret manager (**AWS Secrets Manager**, **GCP Secret Manager**, **HashiCorp Vault**, **Doppler**, or **Infisical**):
- `SUPABASE_SERVICE_ROLE_KEY` *(never prefix with `VITE_`)*
- `GEMINI_API_KEY`
- `CYBERORBIT_COLLECTOR_TOKEN`
- `METRICS_TOKEN`
- `GRAFANA_ADMIN_PASSWORD` *(set to a strong random value; rotate if ever shared or defaulted)*

Example with Doppler / Vault before launching:
```bash
doppler run -- docker compose --profile observability up -d
# or: vault kv get -format=json secret/cyberorbit ...
```

---

## Documentation

- **Demo Walkthrough:** [DEMO_SCRIPT.md](DEMO_SCRIPT.md)
- **Threat Model & Clean-Machine Install Guide:** [docs/THREAT_MODEL_AND_INSTALL.md](docs/THREAT_MODEL_AND_INSTALL.md)
- **Backend Architecture:** [backend/README.md](backend/README.md)
- **Pilot Study & Release Gate:** [docs/PILOT_STUDY_AND_RELEASE.md](docs/PILOT_STUDY_AND_RELEASE.md)
- **Zeek Ingestion Guide:** [docs/ZEEK_INGESTION.md](docs/ZEEK_INGESTION.md)
- **Prompt-Injection Evaluation:** [docs/INJECTION_EVALUATION_REPORT.md](docs/INJECTION_EVALUATION_REPORT.md)

---

## License

Licensed under the [MIT License](LICENSE).
