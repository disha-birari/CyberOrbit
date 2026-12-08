# CyberOrbit SOC Command — 5-Minute Final Year Project / Viva Demo Script

## Core Engineering Differentiators (Key Talking Points)
1. **Zero-Mock Real Telemetry Pipeline**: Real Suricata EVE JSON, Zeek TSV/JSON, Cilium Tetragon eBPF, and browser-uploaded `.pcap` packet captures flow through Redis Streams (`StreamTelemetryWorker`) into Supabase Postgres & Realtime—never fabricated dashboard numbers.
2. **Hybrid Detection Engine**: Combines 7 deterministic signature rules (`backend/detection/rules.py`) with an unsupervised `IsolationForest` ML anomaly detector (`backend/ml/detector.py`), benchmarked in `backend/ml/reports/model_comparison.csv` with analyst false-positive feedback retraining.
3. **AI + pgvector RAG Grounding**: Orbit AI Copilot (`gemini-2.5-flash`) retrieves similar past resolved incidents and MITRE ATT&CK runbooks via `match_security_knowledge` (`gemini-embedding-001`, 768-dim pgvector) before proposing triage steps.
4. **Human-in-the-Loop (HITL) Containment Safety**: AI & SOAR Playbooks can only **queue** `PENDING` actions; `ADMIN` / `SOC_LEAD` approval is required, with dry-run previews, `NftablesFirewallAdapter` active/simulated guardrails, TTL auto-rollback, and immutable `audit_logs`.

---

## Minute-by-Minute Walkthrough

### 0:00 – 0:45 | Multi-Tenant Auth & Sensor Onboarding
1. Open `http://localhost:3000`, click **Sign In** (or Quick Demo `SOC_LEAD` / Supabase Auth + TOTP 2FA).
2. Open **User Profile** to show **Organization Workspace** switching and **Collector Token** management.
3. Navigate to **Sensors** → generate a `CYBERORBIT_COLLECTOR_TOKEN`, show the copyable **Suricata / Zeek / Tetragon eBPF** commands, and highlight the live `events/sec` heartbeat table.

### 0:45 – 1:45 | Real Telemetry & 4-Stage Kill-Chain Simulation
1. Open **Live Traffic** → optionally upload a `.pcap` capture (`/api/ingest/pcap`) to show packet-to-flow normalization.
2. Click **Kill-Chain 4x** in the top header to trigger a 4-stage correlated campaign spaced over ~4.5 seconds:
   - Stage 1: Port Scan (`T1046`) on `edge-api-01`
   - Stage 2: Credential Stuffing (`T1110`) on `auth-gateway-01`
   - Stage 3: SQLi Probe (`T1190`) on `edge-api-01`
   - Stage 4: Data Exfiltration (`T1041`) from `db-cluster-primary`

### 1:45 – 2:45 | Visual Attack Topology & MITRE ATT&CK Matrix
1. Navigate to **Attack Replay**:
   - Scrub the chronological replay slider across `network_events`, `alerts`, and `incidents`.
   - Click nodes in the **Interactive Attack Topology & Asset Graph** (`External Attacker IP → auth-gateway-01 → db-cluster-primary`) to inspect lateral movement paths and open the **Entity Dossier**.
   - Click cells in the **MITRE ATT&CK Coverage Matrix** (`T1046`, `T1110`, `T1190`, `T1041`) to inspect Rule + ML coverage.

### 2:45 – 3:45 | ML Ops Explainability & AI RAG Triage
1. Navigate to **ML Ops** → show `IsolationForest` metadata, `model_comparison.csv` benchmark table (Precision, Recall, F1, ROC-AUC), feature contributions on ML anomalies, and **Mark False Positive** + **Retrain IsolationForest**.
2. Open **Overview / Alerts Console** → run **Analyze with Orbit AI** to show `pgvector` RAG citations from past resolved incidents.

### 3:45 – 5:00 | SOAR Playbooks, HITL Containment, Audit & PDF Report
1. Navigate to **Incidents** → load the **Critical Threat-Intel Template** in **Configurable SOAR Playbooks** and click **Trigger Now** (queues `BLOCK_IP` with a `60m` TTL).
2. In **Human-in-the-Loop Response Control**, click **Dry-Run** to preview the `iptables`/`nftables` command, then **Approve** (and show **Sweep Expired TTLs** auto-rollback).
3. Navigate to **Audit Trail** (export CSV/JSON) and **Reports** → click **Export Executive PDF** (`/api/reports/export-pdf`).
