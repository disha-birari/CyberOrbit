# CyberOrbit SOC Command

[![CyberOrbit CI](https://github.com/disha-birari/CyberOrbit/actions/workflows/ci.yml/badge.svg)](https://github.com/disha-birari/CyberOrbit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >=22](https://img.shields.io/badge/Node.js-%3E%3D22-339933?logo=node.js&logoColor=white)](package.json)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](backend/requirements.txt)

**CyberOrbit SOC Command** is a full-stack, real-telemetry Security Operations Center (SOC) triage and response platform. It ingests live network and host telemetry (Suricata EVE, Wazuh, Zeek, Cilium Tetragon eBPF, and PCAP captures), streams normalized events through Redis Streams, correlates hybrid signature + ML detections with MITRE ATT&CK coverage, and enforces **advisory-only v1 containment** gated by deterministic policy rules and human-in-the-loop (HITL) approval.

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
| **Telemetry Connectors** | **Real** | `backend/collector/suricata_collector.py` (`eve.json`), `wazuh_collector.py` (`alerts.json` + `POST /api/wazuh/alerts`), `zeek_collector.py`, `ebpf_collector.py`, and PCAP upload (`POST /api/ingest/pcap`). |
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
  2. Apply the SQL migrations in `database/migrations/` (`001_...` through `028_...`) in order in your Supabase project.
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
  - Grafana: http://localhost:3001 (`admin` / `cyberorbit`)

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

```text
cyberorbit/
├── src/                  # React 19 + Vite + Tailwind frontend (views, components, hooks, tests)
├── server/               # Express API routes, LLM gateway, policy engine, security middleware
├── backend/              # Python telemetry collectors, OCSF normalizer, detectors, ML/XAI, SOAR
├── services/             # Modular service packages (api, detect, ingest, triage)
├── database/             # Ordered Supabase Postgres + pgvector SQL migrations (001–028)
├── observability/        # Prometheus config and Grafana provisioning/dashboards
├── scripts/              # Health checklist, demo runner, and readiness wait scripts
├── e2e/                  # Playwright end-to-end test suite
├── k6/                   # k6 smoke and telemetry ingest load tests
├── docs/                 # Implementation plan, pilot protocol, Zeek & injection evaluation docs
├── assets/               # Screenshots, diagrams, and demo media
├── server.ts             # Main Express + Vite server entry point
└── docker-compose.yml    # Core stack + AI eval + Prometheus/Grafana profiles
```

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

---

## Documentation

- **Demo Walkthrough:** [DEMO_SCRIPT.md](DEMO_SCRIPT.md)
- **Backend Architecture:** [backend/README.md](backend/README.md)
- **Pilot Study & Release Gate:** [docs/PILOT_STUDY_AND_RELEASE.md](docs/PILOT_STUDY_AND_RELEASE.md)
- **Zeek Ingestion Guide:** [docs/ZEEK_INGESTION.md](docs/ZEEK_INGESTION.md)
- **Prompt-Injection Evaluation:** [docs/INJECTION_EVALUATION_REPORT.md](docs/INJECTION_EVALUATION_REPORT.md)

---

## License

Licensed under the [MIT License](LICENSE).
