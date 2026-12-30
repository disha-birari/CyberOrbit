# CyberOrbit SOC Command

**Real-telemetry SOC triage platform** with Suricata EVE & Wazuh connectors, live SSE alert streaming, deterministic policy gating, and **advisory-only** v1 containment (recommends actions for human approval; automatic blocking is earned later via drift-gating).

---

## What Is Real vs. What Is Simulated

| Component | Status | Details |
|---|---|---|
| **Telemetry Connectors** | **Real** | `backend/collector/suricata_collector.py` (`eve.json`), `wazuh_collector.py` (`alerts.json` + `/api/wazuh/alerts`), `zeek_collector.py`, `ebpf_collector.py`, and PCAP upload (`/api/ingest/pcap`). |
| **Streaming & Pipeline** | **Real** | Redis Streams (`XREADGROUP`/`XACK`/`XAUTOCLAIM`), quarantine stream, SHA-256 deduplication, and Server-Sent Events (`GET /api/alerts/stream`) to the React UI. |
| **Detection & ML Ops** | **Real** | Windowed behavioral detectors (port scan, brute force, DNS, outbound exfil), IsolationForest + Calibrated GBDT stack, TreeSHAP plain-language explanations, PSI/KS drift monitor, and `model_registry` promotion gate. |
| **Security & Governance** | **Real** | Supabase JWT + RBAC, per-IP rate limiting, Zod validation, LLM `<untrusted_data>` gateway + claim validator, deterministic policy engine, never-block `protected_assets`, T3 two-person approval, and hash-chained `audit_logs`. |
| **Firewall Enforcement** | **Simulated (Dry-Run)** | `ENABLE_ACTIVE_CONTAINMENT="false"` and `CYBERORBIT_EARNED_AUTONOMY="false"` by default; containment actions run as `SIMULATED (NO LIVE BLOCK)` via `execute-simulated` unless explicitly enabled on an isolated host. |
| **Blast-Radius & Geo-Arc Map** | **Simulated / Contextual** | Collateral-risk blast radius uses a local flow-count heuristic (`Simulated Heuristic`), and the secondary Geo-Attack Arc Map uses inferred coordinates (never used for blocking decisions). |
| **Kill-Chain & Drift Injectors** | **Simulated** | `/api/simulate-attack` (labeled `SIMULATED` in UI, uses RFC 5737 TEST-NET IPs) and `Simulate Traffic Drift` (`SIMULATED DRIFT` badge) are explicit test/demo triggers. |

---

## 5-Minute Quickstart

### 1. Clone, Configure & Start
```bash
git clone https://github.com/disha-birari/CyberOrbit.git
cd CyberOrbit
cp .env.example .env
cp .env.example backend/.env   # needed for docker compose cyberorbit-worker & collector
```

Authentication is **required by default** (`REQUIRE_API_AUTH="true"`), so choose one mode before starting:

- **With Supabase (recommended for real use & team isolation):** fill in `VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY`, `SUPABASE_URL`, and `SUPABASE_SERVICE_ROLE_KEY` in `.env` (and `SUPABASE_URL` + `SUPABASE_SERVICE_ROLE_KEY` in `backend/.env`), and apply the SQL migrations in `database/migrations/` in order.
- **Isolated local demo/testing only (no Supabase):** set `REQUIRE_API_AUTH="false"` in `.env`. Without this (or passing `CYBERORBIT_AUTH_TOKEN`), `/api/*` endpoints return `401` and `node scripts/health-checklist.mjs` will warn on auth-protected checks. Do **not** disable auth on a shared or public network.

```bash
docker compose up -d
```
- **Dashboard:** http://localhost:3000
- **Optional Observability (Prometheus + Grafana):**
  ```bash
  docker compose --profile observability up -d
  ```
  - Prometheus: http://localhost:9090 · Grafana: http://localhost:3001 (`admin` / `cyberorbit`)

### 2. Run the Health Checklist
```bash
node scripts/health-checklist.mjs
```
Verifies `/healthz`, `/readyz` (Redis + worker heartbeat), `/api/alerts/stream` (SSE), `/api/policy/autonomy` (`advisory_only: true`), and `/metrics`. When `REQUIRE_API_AUTH="true"`, pass `CYBERORBIT_AUTH_TOKEN="<supabase-jwt>"` to also verify the authenticated SSE and policy checks (otherwise they report `WARN` instead of `FAIL`).

### 3. Connect Real Telemetry
Tail **Suricata EVE** or **Wazuh** logs straight into CyberOrbit (alerts stream live to the UI over SSE):
```bash
# Suricata EVE
python -m backend.collector.suricata_collector --watch --log-path security-data/suricata-output/eve.json

# Wazuh alerts.json
python -m backend.collector.wazuh_collector --watch --log-path /var/ossec/logs/alerts/alerts.json
```
Or push Wazuh alerts via webhook to `POST http://localhost:3000/api/wazuh/alerts`.

---

## Local Dev & Verification

| Command | Purpose |
|---|---|
| `npm run dev` | Run Express + Vite dev server (`http://localhost:3000`) |
| `npm run health` | Run the 6-point pilot health checklist |
| `npm run lint` | TypeScript type-check (`tsc --noEmit`) |
| `npm test` | Run Node API, policy, SSE & security tests (`147/147`) |
| `npm run demo` | One-command demo: load sample telemetry, replay a 4-stage attack & print accuracy report |
| `npm run test:e2e` | Run Playwright end-to-end tests |
| `python -m unittest discover -s backend -p "test_*.py"` | Run Python collector, detector, ML & chaos tests |
| `python -m demo.run_scorecard` | Run the one-command evaluation scorecard |

Screenshots and report media belong in [assets/](assets/).
