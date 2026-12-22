# 🛡️ CyberOrbit SOC Command

<div align="center">

[![React](https://img.shields.io/badge/React-19.0-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Vite](https://img.shields.io/badge/Vite-6.4-646CFF?logo=vite&logoColor=white)](https://vitejs.dev/)
[![TailwindCSS](https://img.shields.io/badge/TailwindCSS-v4-06B6D4?logo=tailwindcss&logoColor=white)](https://tailwindcss.com/)
[![Google Gemini](https://img.shields.io/badge/Google%20Gemini-2.5%20Flash-4285F4?logo=google&logoColor=white)](https://ai.google.dev/)
[![Supabase](https://img.shields.io/badge/Supabase-Postgres%20%2B%20pgvector-3ECF8E?logo=supabase&logoColor=white)](https://supabase.com/)
[![Redis](https://img.shields.io/badge/Redis-Streams-DC382D?logo=redis&logoColor=white)](https://redis.io/)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)
[![Playwright](https://img.shields.io/badge/Playwright-E2E-2EAD33?logo=playwright&logoColor=white)](https://playwright.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Multi-Tenant Autonomous Security Operations Center (SOC), Telemetry Pipeline & AI Incident Response Platform**

</div>

---

## 📌 Overview

**CyberOrbit SOC Command** is an end-to-end Security Operations Center platform built with **React 19**, **Express**, **Supabase (Postgres + Realtime + Row-Level Security + pgvector)**, **Redis Streams**, **Python detection/ML collectors**, and **Google Gemini (`gemini-2.5-flash` & `gemini-embedding-001`)**.

Every user and organization workspace is strictly isolated via Supabase Auth, per-user/org RLS (`owner_id = auth.uid()` / `user_org_ids()`), and per-user collector tokens (`X-Collector-Token`).

---

## 🏛️ System Architecture

```mermaid
flowchart LR
    subgraph Sensors["1. Telemetry Sources"]
        S1["Suricata EVE"]
        S2["Zeek Logs"]
        S3["Tetragon eBPF"]
        S4["PCAP Upload UI"]
    end

    subgraph Bus["2. Stream Bus & Detection"]
        R["Redis Streams (cyberorbit-redis)"]
        W["Python StreamWorker\n(Rules + IsolationForest ML + Correlator)"]
    end

    subgraph Data["3. Supabase Postgres + pgvector"]
        DB[("alerts, incidents, network_events,\nsoar_playbooks, response_actions,\naudit_logs, collector_tokens")]
        VEC[("security_knowledge_embeddings\n(pgvector RAG)")]
        RT["Supabase Realtime"]
    end

    subgraph Web["4. Express API + React 19 SOC UI"]
        API["Express Server (server.ts)\nRBAC, SOAR Playbooks, TTL Sweeper,\nPDF Export, /healthz, /readyz, /metrics"]
        AI["Gemini 2.5 Flash\nOrbit Copilot & Triage"]
        UI["React 19 Command Center\nTopology Graph, ATT&CK Matrix,\nML Ops, Sensors, Audit Trail"]
    end

    S1 & S2 & S3 --> R
    S4 --> API --> DB
    R --> W --> DB
    DB --> RT --> UI
    UI <--> API
    API <--> AI
    AI <--> VEC
```

---

## 🚀 Key Features

- **🤖 Orbit AI Copilot & pgvector RAG Triage (`/api/copilot`, `/api/analyze-alert`, `/api/analyze-packet`)**: Context-aware SOC copilot enriched with `match_security_knowledge` over resolved incidents and MITRE ATT&CK runbooks.
- **🛰️ Multi-Sensor Telemetry & Live Heartbeat (`SensorsView`, `backend/collector/`)**:
  - **Suricata**, **Zeek**, and **Cilium Tetragon eBPF** onboarding wizard with copyable Docker/CLI commands and `CYBERORBIT_COLLECTOR_TOKEN` issuance.
  - Auto-polling heartbeat monitor (`last_used_at`, `events/sec`, token revocation) + **Redis Streams** (`stream_bus.py` → `stream_worker.py`).
- **🗺️ Interactive Attack Topology & MITRE ATT&CK Matrix (`AttackReplayView`)**:
  - 3-tier asset graph (**External Attacker IPs → Edge Gateways → Internal Assets**) highlighting lateral movement hops and `BLOCKED`/`ISOLATED` containment status.
  - Interactive ATT&CK Tactics & Techniques heatmap across active rules, ML detections, and correlated incidents.
  - **4-Stage Kill-Chain Simulator (`Kill-Chain 4x`)**: Generates a spaced multi-stage campaign (`Port Scan → Credential Stuffing → SQLi Probe → Data Exfiltration`) for live demos.
- **🧠 ML Model Ops & Explainability (`MlOpsView`)**: Displays `IsolationForest` metadata, multi-model benchmark metrics (`backend/ml/reports/model_comparison.csv`), contributing flow features, **Retrain IsolationForest** (`/api/ml/retrain`), and **Mark False Positive** analyst feedback (`/api/ml/feedback`).
- **⚡ Configurable SOAR Playbooks & TTL Auto-Rollback (`IncidentsView`, `SoarPlaybooksPanel`, `HumanInTheLoopResponsePanel`)**:
  - If-This-Then-That playbooks (`IF severity == CRITICAL AND Threat Intel Match → Webhook Alert + Queue BLOCK_IP + Auto-Open Incident`).
  - Temporary `BLOCK_IP` TTLs (`15m`, `1h`, `24h`) with an automatic background sweeper executing/simulating `UNBLOCK_IP` on expiry.
- **🏢 Multi-Org Collaboration & Compliance (`UserProfileModal`, `TopHeader`, `AuditLogsView`)**: Organization workspace switcher, email invites, per-org RBAC (`ADMIN`, `SOC_LEAD`, `ANALYST`, `VIEWER`), TOTP 2FA, and filterable CSV/JSON audit ledger.
- **📄 Executive PDF Reporting (`/api/reports/export-pdf`, `/api/reports/schedule`)**: Live tenant PDF generation backed by `backend/reports/generator.py` (`reportlab`) with per-tenant scheduled digest persistence (`public.report_schedules`).

---

## 🏗️ Project Structure

```text
cyberorbit/
├── backend/                     # Python telemetry, detection, ML, and reporting services
│   ├── ai/                      # Gemini SOC Copilot Python client
│   ├── audit/                   # Audit logger
│   ├── collector/               # Suricata, Zeek, eBPF Tetragon, Redis StreamBus & StreamTelemetryWorker
│   ├── config/                  # Settings loader
│   ├── detection/               # Signature rules, risk scoring, IncidentCorrelator, DetectionEngine
│   ├── ml/                      # IsolationForest feature extraction, training, benchmarks & detector
│   ├── normalizer/              # Telemetry normalizer & OCSF mapper
│   ├── reports/                 # ReportLab PDF report generator
│   ├── response/                # Human-in-the-loop response manager & SOAR adapters
│   └── threat_intel/            # ThreatIntelMatcher, CISA KEV & TAXII 2.1 sync
├── database/migrations/         # SQL migrations 001..010 (schema, RLS, pgvector, orgs, schedules, playbooks)
├── e2e/                         # Playwright E2E test suite (soc-workflow.spec.ts)
├── src/
│   ├── components/              # Drawers, modals, AttackTopologyGraph, MitreAttackMatrix, SoarPlaybooksPanel, HITL panel
│   ├── context/AuthContext.tsx  # Supabase Auth, TOTP MFA, and server-backed RBAC
│   ├── hooks/                   # Scoped Supabase Realtime hooks
│   ├── lib/                     # apiClient, serverSecurity, socMetrics, trafficAnalytics, alertWorkflow, replay/dossier
│   └── views/                   # Overview, Incidents, LiveTraffic, ThreatIntel, AlertsConsole, RulesEngine, Sensors, MlOps, AttackReplay, AuditLogs, Reports
├── server.ts                    # Express API server, JWT/RBAC, SOAR Playbooks, TTL Sweeper, PDF & Prometheus endpoints
├── Dockerfile.web               # Node 22 + Python 3 + ReportLab web container
├── Dockerfile.collector         # Python collector/worker container
└── docker-compose.yml           # Redis, cyberorbit-web, cyberorbit-collector, cyberorbit-worker
```

---

## ⚡ Getting Started

### 1. Prerequisites
- **Node.js** `22+` and **Python** `3.12+` (or **Docker Desktop**)
- **Supabase** project with migrations `001` through `010` applied in order via the SQL Editor (`database/migrations/001_...` → `010_soar_playbooks.sql`)
- **Gemini API Key** from [Google AI Studio](https://aistudio.google.dev/) *(optional; local fallback mode works without a key)*

### 2. Local Development
```bash
npm install
pip install -r backend/requirements.txt
cp .env.example .env.local
npm run dev
```
Open `http://localhost:3000`.

### 3. Docker Compose (Full Multi-Service Stack)
```bash
docker compose up -d --build
```
Services started (`--profile core`):
- `cyberorbit-web` (`http://localhost:3000` — `/healthz`, `/readyz`, `/metrics`)
- `redis` (`redis:7-alpine`)
- `cyberorbit-collector` (`backend.collector.suricata_collector`)
- `cyberorbit-worker` (`backend.collector.stream_worker`)

### Compose Profiles & One-Command Scorecard
```bash
# Core SOC stack + Prometheus/Grafana observability
docker compose --profile core --profile observability up -d --build
node scripts/wait-for-health.mjs http://127.0.0.1:3000 60

# Run the one-command evaluation scorecard
python -m demo.run_scorecard
```
- **Prometheus:** `http://localhost:9090` (scrapes `/metrics`)
- **Grafana:** `http://localhost:3001` (`admin` / `cyberorbit`, pre-provisioned `CyberOrbit SOC Pipeline & LLM Observability` dashboard)
- **5-Minute Demo & Fallbacks:** See [demo/DEMO_SCRIPT.md](demo/DEMO_SCRIPT.md) and [demo/demo_cached_responses.json](demo/demo_cached_responses.json).

---

## 🎬 5-Minute Live Demo Walkthrough

1. **Authenticate & Onboard Sensor (0:45)**:
   - Open `http://localhost:3000`, click **Sign In** (or select a Quick Demo Role like `SOC_LEAD`).
   - Open **Sensors** in the sidebar to issue a `CYBERORBIT_COLLECTOR_TOKEN`, inspect the Suricata/Zeek/Tetragon commands, and view live heartbeat status (`events/sec`).
2. **Trigger 4-Stage Kill-Chain (1:00)**:
   - Click **Kill-Chain 4x** in the top search bar to stream a correlated 4-stage campaign (`Port Scan T1046` → `Credential Stuffing T1110` → `SQLi Probe T1190` → `Data Exfiltration T1041`) into live alerts, Orbit Copilot, and `incidents`.
   - Alternatively, upload a `.pcap` file in **Live Traffic** for on-demand Suricata/Zeek/ML parsing.
3. **Inspect Topology & ATT&CK Matrix (1:00)**:
   - Open **Attack Replay** to scrub the chronological timeline, click nodes in the **Interactive Attack Topology & Asset Graph** (`External IP → auth-gateway-01 → db-cluster-primary`), and inspect triggered techniques in the **MITRE ATT&CK Coverage Matrix**.
4. **AI Triage, ML Ops & SOAR Containment (1:15)**:
   - Open **ML Ops** to compare `IsolationForest` against benchmark models (`model_comparison.csv`), inspect feature contributions, or mark a false positive before retraining.
   - Open **Incidents**, create/trigger a **SOAR Playbook** (`IF CRITICAL + Threat Intel`), and approve the queued `BLOCK_IP` action in **Human-in-the-Loop Response Control** with a `15m` / `60m` / `24h` TTL (and test **Sweep Expired TTLs**).
5. **Audit & Executive PDF Export (1:00)**:
   - Open **Audit Trail** to filter immutable analyst actions and export CSV/JSON.
   - Open **Reports** and click **Export Executive PDF** (`/api/reports/export-pdf`) to download the live tenant PDF report.

---

## 🛠️ Available Scripts & Verification

| Command | Action |
| :--- | :--- |
| `npm run dev` | Starts Express (`server.ts`) with Vite middleware in development mode |
| `npm run build` | Builds frontend (`vite build`) and bundles server (`dist/server.cjs`) |
| `npm start` | Runs the compiled production server (`dist/server.cjs`) |
| `npm run clean` | Removes build output (`dist/`) cross-platform |
| `npm run lint` | Runs TypeScript type-checking (`tsc --noEmit`) |
| `npm test` | Runs Node unit & API integration tests (`src/**/__tests__/*.test.ts`) |
| `npm run test:realtime` | Runs realtime hook tests (`src/hooks/__tests__/realtimeHooks.test.ts`) |
| `npm run test:e2e` | Runs Playwright E2E tests (`e2e/soc-workflow.spec.ts`) |
| `npm run test:load:smoke` | Runs k6 smoke & SLO checks (`k6/smoke.js`) |
| `npm run test:load` | Runs k6 telemetry ingest & blast-radius load test (`k6/telemetry-ingest-load.js`) |
| `python -m unittest discover -s backend -p "test_*.py"` | Runs Python backend, collector, and ML unit tests |

---

## 🔌 Core API Endpoints

| Route | Method | Description |
| :--- | :--- | :--- |
| `/healthz`, `/readyz`, `/metrics` | `GET` | Liveness, Supabase readiness, and Prometheus metrics |
| `/api/copilot`, `/api/analyze-alert` | `POST` | Orbit AI Copilot & pgvector RAG alert triage |
| `/api/simulate-attack` | `POST` | Synthetic single attack or 4-stage kill-chain campaign |
| `/api/ingest/telemetry`, `/api/ingest/pcap` | `POST` | Per-user telemetry & PCAP upload ingestion |
| `/api/sensors/heartbeat`, `/api/sensors/tokens` | `GET`/`POST`/`DELETE` | Live sensor heartbeats & collector token lifecycle |
| `/api/ml/status`, `/api/ml/retrain`, `/api/ml/feedback` | `GET`/`POST` | ML metadata, CSV benchmarks, retraining & FP feedback |
| `/api/playbooks`, `/api/playbooks/evaluate` | `GET`/`POST`/`PATCH`/`DELETE` | Configurable If-This-Then-That SOAR playbooks |
| `/api/response-actions/*` | `GET`/`POST` | HITL containment approvals, dry-run, TTL sweep & rollback |
| `/api/orgs`, `/api/orgs/switch`, `/api/orgs/:id/invite` | `GET`/`POST`/`PATCH` | Multi-org workspace switching, invites & role management |
| `/api/audit-logs` | `GET`/`POST` | Tenant-scoped audit log retrieval & recording |
| `/api/reports/export-pdf`, `/api/reports/schedule` | `GET`/`POST` | Live tenant PDF report export & scheduled digests |
