# CyberOrbit SOC Command

**Real-telemetry SOC triage platform** with Suricata EVE & Wazuh connectors, live SSE alert streaming, deterministic policy gating, and **advisory-only** v1 containment (recommends actions for human approval; automatic blocking is earned later via drift-gating).

---

## 5-Minute Quickstart

### 1. Start the Stack
```bash
git clone https://github.com/disha-birari/CyberOrbit.git
cd CyberOrbit
cp .env.example .env   # optional: works out of the box in local advisory mode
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
Verifies `/healthz`, `/readyz` (Redis + worker heartbeat), `/api/alerts/stream` (SSE), `/api/policy/autonomy` (`advisory_only: true`), and `/metrics`.

### 3. Connect Real Telemetry
Tail **Suricata EVE** or **Wazuh** logs straight into CyberOrbit (alerts stream live to the UI over SSE):
```bash
# Suricata EVE
python -m backend.collector.suricata_collector --watch --log-path security-data/suricata-output/eve.json

# Wazuh alerts.json
python -m backend.collector.wazuh_collector --watch --log-path /var/ossec/logs/alerts/alerts.json
```
Or push Wazuh alerts directly via webhook to `POST http://localhost:3000/api/wazuh/alerts`.

---

## Key Safety & Architecture Defaults
- **Advisory-Only First:** `CYBERORBIT_EARNED_AUTONOMY="false"` and `ENABLE_ACTIVE_CONTAINMENT="false"` by default. Actions are queued as `PENDING` for human approval (`T2` = 1 approver, `T3` = 2 approvers) and never auto-block.
- **Never-Block List:** Gateways, DNS, sensors, and custom protected CIDRs (`protected_assets`) are deterministically refused.
- **Live SSE Streaming:** `GET /api/alerts/stream` pushes normalized Wazuh, Suricata EVE, and PCAP alerts to the UI without polling or simulated traffic charts.

---

## Local Dev & Verification

| Command | Purpose |
|---|---|
| `npm run dev` | Run Express + Vite dev server (`http://localhost:3000`) |
| `npm run health` | Run the 6-point pilot health checklist |
| `npm run lint` | TypeScript type-check (`tsc --noEmit`) |
| `npm test` | Run Node API, policy, SSE & security tests |
| `npm run test:e2e` | Run Playwright end-to-end tests |
| `python -m unittest discover -s backend -p "test_*.py"` | Run Python collector, detector, ML & chaos tests |
| `python -m demo.run_scorecard` | Run the one-command evaluation scorecard |
