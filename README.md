# 🛡️ CyberOrbit SOC Command

<div align="center">

[![React](https://img.shields.io/badge/React-19.0-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Vite](https://img.shields.io/badge/Vite-6.4-646CFF?logo=vite&logoColor=white)](https://vitejs.dev/)
[![TailwindCSS](https://img.shields.io/badge/TailwindCSS-v4-06B6D4?logo=tailwindcss&logoColor=white)](https://tailwindcss.com/)
[![Google Gemini](https://img.shields.io/badge/Google%20Gemini-2.5%20Flash-4285F4?logo=google&logoColor=white)](https://ai.google.dev/)
[![Supabase](https://img.shields.io/badge/Supabase-Postgres%20%2B%20pgvector-3ECF8E?logo=supabase&logoColor=white)](https://supabase.com/)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Multi-Tenant Autonomous Security Operations Center (SOC), Telemetry Pipeline & AI Incident Response Platform**

</div>

---

## 📌 Overview

**CyberOrbit SOC Command** is an end-to-end Security Operations Center platform built with **React 19**, **Express**, **Supabase (Postgres + Realtime + Row-Level Security + pgvector)**, **Redis Streams**, **Python detection/ML collectors**, and **Google Gemini (`gemini-2.5-flash` & `gemini-embedding-001`)**.

Every user workspace is strictly isolated via Supabase Auth, per-user RLS (`owner_id = auth.uid()`), and per-user collector tokens (`X-Collector-Token`).

---

## 🚀 Key Features

- **🤖 Orbit AI Copilot & Structured Alert Triage (`/api/copilot`, `/api/analyze-alert`, `/api/analyze-packet`)**: Context-aware SOC copilot enriched with **pgvector RAG** (`match_security_knowledge` over resolved incidents).
- **🛰️ Multi-Sensor Telemetry Ingestion (`backend/collector/`)**:
  - **Suricata** (`suricata_collector.py`), **Zeek** (`zeek_collector.py`), and **eBPF Tetragon** (`ebpf_collector.py`) normalizers (OCSF findings).
  - **Redis Streams** (`stream_bus.py`) consumed by `StreamTelemetryWorker` (`stream_worker.py`) for signature rules, **IsolationForest** explainable ML anomalies, threat-intel boosting, incident correlation, and automatic pgvector embedding on resolution.
- **🛡️ Human-in-the-Loop Response & SOAR (`/api/response-actions/*`)**: AI recommendations always require analyst approval (`ADMIN` / `SOC_LEAD`), with simulated/active containment commands, `audit_logs` persistence, and `SOAR_WEBHOOK_URL` dispatch.
- **🔄 Real-Telemetry Attack Replay & Entity Dossier**: Chronological MITRE ATT&CK kill-chain reconstruction (`AttackReplayView`) and cross-entity IP/host investigation (`EntityDossierDrawer`).
- **📄 Executive PDF Reporting (`/api/reports/export-pdf`)**: Live tenant PDF generation backed by `backend/reports/generator.py` (`reportlab`).
- **🔑 Per-User Collector Tokens & RBAC**: Manage sensor tokens (`UserProfileModal`), enforce role permissions (`ADMIN`, `SOC_LEAD`, `ANALYST`, `VIEWER`), and enroll TOTP 2FA.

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
│   ├── ml/                      # IsolationForest feature extraction, training, and explainable detector
│   ├── normalizer/              # Telemetry normalizer & OCSF mapper
│   ├── reports/                 # ReportLab PDF report generator
│   ├── response/                # Human-in-the-loop response manager & SOAR adapters
│   └── threat_intel/            # ThreatIntelMatcher, InternalDatabaseProvider & CISA KEV sync
├── database/migrations/         # SQL migrations 001..007 (schema, RLS, pgvector, multi-tenant isolation)
├── src/
│   ├── components/              # UI drawers, modals (Login, UserProfile/Tokens, Incident/Alert/Entity), charts
│   ├── context/AuthContext.tsx  # Supabase Auth, TOTP MFA, and server-backed RBAC
│   ├── hooks/                   # Scoped Supabase Realtime hooks (alerts, incidents, network_events, rules, intel)
│   ├── lib/                     # apiClient, serverSecurity, socMetrics, trafficAnalytics, alertWorkflow, replay/dossier
│   └── views/                   # Overview, Incidents, LiveTraffic, ThreatIntel, AlertsConsole, RulesEngine, AttackReplay, Reports
├── server.ts                    # Express API server, JWT/RBAC middleware, Gemini & PDF endpoints
├── Dockerfile.web               # Node 22 + Python 3 + ReportLab web container
├── Dockerfile.collector         # Python collector/worker container
└── docker-compose.yml           # Redis, cyberorbit-web, cyberorbit-collector, cyberorbit-worker
```

---

## ⚡ Getting Started

### 1. Prerequisites
- **Node.js** `22+` and **Python** `3.12+` (or **Docker Desktop**)
- **Supabase** project with migrations `001`–`007` applied in `database/migrations/`
- **Gemini API Key** from [Google AI Studio](https://aistudio.google.dev/) *(optional; local fallback mode works without a key)*

### 2. Local Development
```bash
npm install
pip install -r backend/requirements.txt
cp .env.example .env.local
npm run dev
```
Open `http://localhost:3000`.

### 3. Docker Compose (Full Stack with Redis & Stream Worker)
```bash
docker compose up --build
```

---

## 🛠️ Available Scripts

| Command | Action |
| :--- | :--- |
| `npm run dev` | Starts Express (`server.ts`) with Vite middleware in development mode |
| `npm run build` | Builds frontend (`vite build`) and bundles server (`dist/server.cjs`) |
| `npm start` | Runs the compiled production server (`dist/server.cjs`) |
| `npm run lint` | Runs `tsc --noEmit` |
| `npm test` | Runs Node test suite (`src/**/__tests__/*.test.ts`) |
| `python -m unittest discover -s backend -p "test_*.py"` | Runs Python backend & ML unit tests |

---

## 🔌 API Endpoints

| Route | Method | Description |
| :--- | :--- | :--- |
| `/api/copilot` | `POST` | Orbit AI Copilot (`gemini-2.5-flash`) |
| `/api/analyze-alert` | `POST` | Structured alert analysis enriched with pgvector RAG |
| `/api/analyze-packet` | `POST` | Deep payload inspection |
| `/api/simulate-attack` | `POST` | Synthetic multi-stage attack generator |
| `/api/ingest/telemetry` | `POST` | Per-user telemetry ingestion (`Bearer JWT` or `X-Collector-Token`) |
| `/api/incidents/embed` | `POST` | Embeds resolved incidents into `security_knowledge_embeddings` |
| `/api/response-actions/*` | `GET`/`POST` | Human-in-the-loop containment recommendations, decisions & SOAR dispatch |
| `/api/audit-logs` | `GET`/`POST` | Tenant-scoped audit log retrieval & recording |
| `/api/reports/export-pdf` | `POST` | Generates live tenant PDF reports via `backend/reports/generator.py` |

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).
