# CyberOrbit Threat Model & Clean-Machine Install Guide

## 1. Short Threat Model

### Assets Protected
- **Tenant telemetry & alerts** (`alerts`, `incidents`, `network_events`, `incident_evidence`, `assets`)
- **Audit integrity** (append-only, SHA-256 hash-chained `audit_logs` + external anchors in `audit_chain_anchors`)
- **Containment control plane** (`response_actions`, `protected_assets`, T2/T3 approval workflow)
- **Server-only secrets** (`SUPABASE_SERVICE_ROLE_KEY`, `GEMINI_API_KEY`, `CYBERORBIT_COLLECTOR_TOKEN`, `METRICS_TOKEN`, `GRAFANA_ADMIN_PASSWORD`)

### Trust Boundaries & Key Mitigations

| Threat | Boundary | Mitigation in CyberOrbit |
|---|---|---|
| **Prompt injection in crafted logs** (`HTTP`, `DNS`, `payload`) | Sensor → LLM Copilot | Untrusted telemetry wrapped in `<untrusted_data>` delimiters (`server/llm/gateway.ts`, `backend/ai/gemini.py`) + claim validator (`server/llm/validator.ts`). |
| **Command / CIDR target bypass** (`8.8.8.8; rm -rf /`, `::ffff:127.0.0.1`, `0.0.0.0/0`) | API → Containment | Strict IP/CIDR validation & protected-asset overlap checks in `server/lib/cidr.ts`. |
| **Query / filter / export injection** | Log fields → PostgREST / CSV / PDF | `escapeLike()` for `%`, `_`, `\` in PostgREST `.ilike()` (`investigations.ts`); CSV formula neutralization (`reports.ts`); `xml_escape` (`pdf_builder.py`). |
| **Cross-tenant read/write or role escalation** | User/JWT → Supabase / Express API | `REQUIRE_API_AUTH=true` JWT checks; Supabase RLS on all tenant tables (`001`–`035`, including `RESTRICTIVE` `audit_logs` SELECT policy in `034`); `VIEWER` cannot mutate org tables (`028`). |
| **Unauthorized or replayed containment** | Analyst → `response_actions` | Advisory-only default; T2 single approval; T3 **two-person approval** (`PENDING_SECOND_APPROVAL`); `409 Conflict` on re-decision; failed unblocks stay active for retry. |
| **Audit log tampering or chain forks** | Server → `audit_logs` | Append-only trigger (`017`), unique chain-link index + `23505` retry (`033`), paginated full-chain verification (`auditLog.ts`), and external chain-head anchors (`035` + `scripts/backup-and-anchor.mjs`). |

### Why Automatic Blocking Is Off by Default
`ENABLE_ACTIVE_CONTAINMENT="false"` and `CYBERORBIT_EARNED_AUTONOMY="false"` default to dry-run (`SIMULATED (NO LIVE BLOCK)`):
- A false positive or spoofed source IP can block DNS, gateways, or shared NAT egress.
- Current split evaluation (`96.0%` precision / `100.0%` recall / `2.78%` FPR) is measured on **60 synthetic held-out cases**, not high-volume production traffic.
- Probabilistic ML/LLM outputs require deterministic guardrails and human sign-off for accountability.

### Known Residual Gaps
- `backend/eval/bench_injection.py` is currently a deterministic stub (not a live LLM probe).
- `pip-audit` currently reports 1 unfixed transitive CVE: `pillow 13.0.0` (`CVE-2026-137940`).
- Live Gemini triage evaluation (`run_live_triage_experiment.py`) requires active Gemini API quota.
- Full public CIC-IDS2017 / UNSW-NB15 CSV datasets must be downloaded locally to run `backend/eval/eval_public_csv.py`.

---

## 2. Clean-Machine Install Guide

> **What was verified on a clean environment:** GitHub Actions CI (`ubuntu-latest`) runs a fresh checkout through:
> - `frontend-checks` (`npm ci`, `npm audit --audit-level=high`, `npm run lint`, `npm test`, `npm run build`)
> - `backend-checks` (`pip install -r backend/requirements.txt`, `ruff`, `python -m unittest`)
> - `migration-checks` (empty `pgvector/pgvector:pg16` + `database/ci_supabase_stub.sql` + every file in `database/migrations/*.sql` + `database/test_028_roles.sql`)
> - `docker-checks` (`docker compose config --quiet` + both Docker builds)
> - `e2e-checks` (Playwright Chromium E2E + `a11y-and-mobile.spec.ts`)

### Prerequisites
- Git, Docker & Docker Compose (or local Node.js `>= 22`, Python `3.12`, Redis `7+`)
- A fresh Supabase project (for auth + Postgres + `pgvector`)

### Step 1: Clone & Configure Environment
```bash
git clone https://github.com/disha-birari/CyberOrbit.git
cd CyberOrbit
cp .env.example .env
cp .env.example backend/.env
```
Populate in `.env` (and server-only keys in `backend/.env`):
- `VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY` (browser-safe)
- `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `GEMINI_API_KEY`, `METRICS_TOKEN` (server-only — prefer a secret manager in production)
- `GRAFANA_ADMIN_USER`, `GRAFANA_ADMIN_PASSWORD` (strong random password)
- Keep `REQUIRE_API_AUTH="true"`, `ENABLE_ACTIVE_CONTAINMENT="false"`, `CYBERORBIT_EARNED_AUTONOMY="false"`

### Step 2: Apply Supabase Migrations (Empty DB)
In the **Supabase SQL Editor**, run every file in `database/migrations/` in numeric order from `001` through `035` (`001_security_monitoring.sql` → `035_retention_and_audit_anchors.sql`).

### Step 3: Start the Stack
```bash
# Docker Compose (recommended)
docker compose up -d

# Optional Prometheus + Grafana observability profile
docker compose --profile observability up -d
```
Or locally without Docker for web/API:
```bash
npm ci
npm run build
npm start
```

### Step 4: Promote First Admin User
Sign up once in the dashboard (`http://localhost:3000`), then promote your account in Supabase SQL Editor:
```sql
ALTER TABLE public.user_profiles DISABLE TRIGGER trg_prevent_self_role_escalation;
UPDATE public.user_profiles SET role = 'ADMIN' WHERE email = 'you@example.com';
ALTER TABLE public.user_profiles ENABLE TRIGGER trg_prevent_self_role_escalation;
```

### Step 5: Verify Health & Tenant Isolation
```bash
# 1. Health checklist (with a valid Supabase JWT when REQUIRE_API_AUTH=true)
CYBERORBIT_AUTH_TOKEN="<jwt>" node scripts/health-checklist.mjs

# 2. Live two-team RLS isolation test (creates and cleans up temp users/orgs)
node scripts/verify-live-tenant-isolation.mjs

# 3. Backup & anchor audit chain heads to separate storage
AUDIT_ANCHOR_DIR="../cyberorbit-audit-anchors" node scripts/backup-and-anchor.mjs --prune-dry-run
```
