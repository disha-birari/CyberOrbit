# CyberOrbit 5-Minute Live Demo Script & Fallbacks

## Pre-Flight Checklist
1. Start core + observability stack:
   ```bash
   docker compose --profile core --profile observability up -d
   node scripts/wait-for-health.mjs http://127.0.0.1:3000 60
   ```
2. If offline or API quota is exhausted, fallback responses are pre-cached in `demo/demo_cached_responses.json`.

## 5-Minute Walkthrough

- **Min 0–1 (Measured Evaluation Scorecard):**
  Run `python -m demo.run_scorecard` to print time-split PR-AUC (`CalibratedStack` vs `IsolationForest`), precision at `1%` and `0.1%` prevalence, `p95` latency, and alerts-per-incident.
- **Min 1–2 (Behavioral Detection & Grouping):**
  Show `PriorityTriageStream` (Analyst queue-first home) and `IncidentsView` where `nmap` port-scan + `hydra` brute-force alerts collapse into **1 ranked incident** with a transparent priority breakdown.
- **Min 2–3 (Verdict Card & Prompt-Injection Defense):**
  Open `AlertDetailDrawer` to show the **Plain-Language Verdict Card** (verified claim ticks + collapsed 3-agent debate) and reference `backend/eval/results/injection_benchmark.json` (`66.7%` flip rate OFF -> `0.0%` ON).
- **Min 3–4 (Policy Engine, Never-Block & Drift-Gated Autonomy):**
  Show `/api/response-actions/recommend` refusing a protected gateway IP (`403`), and trigger **Simulate Concept Drift** in `MlOpsView` to watch autonomy downgrade from `auto` to `observe-only`.
- **Min 4–5 (Chaos Recovery & Observability):**
  Show `Grafana` (`http://localhost:3001`, `admin/cyberorbit`) and `backend/eval/results/chaos_benchmark.json` (`0` lost events, `0` duplicates across Redis/worker/DB/LLM failures).
