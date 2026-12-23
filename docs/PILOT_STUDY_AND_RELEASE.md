# CyberOrbit SOC Command — 3–5 User Pilot Protocol & Release Checklist

This guide defines the **3–5 participant pilot study** and the **Go / No-Go release gate** before tagging `v1.0.0`.

> [!NOTE]
> **Safety boundary:** Pilot sessions run in **advisory-only mode** (`earnedAutonomyUnlocked = false`, `ENABLE_ACTIVE_CONTAINMENT=false`) against isolated lab captures or replayed datasets (`CIC-IDS2017` Friday subset / lab `nmap` + `hydra` PCAPs). Never point pilot containment at production or shared networks.

---

## 1. Pilot Study Design (3–5 Participants)

### Target Participants
Recruit **3 to 5 users** spanning the core personas:
1. **P1 — SOC Analyst (Tier 1/2)**
2. **P2 — Security / Detection Engineer**
3. **P3 — Network / Systems Administrator**
4. **P4 — Cybersecurity Lead / Reviewer** *(optional)*
5. **P5 — Non-specialist / IT Generalist** *(optional, tests plain-language UX)*

### Environment Setup (< 30 Minutes)
```bash
git clone https://github.com/disha-birari/CyberOrbit.git
cd CyberOrbit
cp .env.example .env
docker compose --profile core up -d --build
node scripts/wait-for-health.mjs http://127.0.0.1:3000
node scripts/health-checklist.mjs http://127.0.0.1:3000
python -m demo.run_scorecard
```

---

## 2. Timed Pilot Tasks (15–20 Minutes per User)

Ask each participant to think aloud while completing the 4 tasks below without coaching. Record **completion (Pass/Fail)**, **time in seconds**, and **root-cause explanation accuracy** (in the spirit of Moosmann et al., 2026: distinguishing verdict accuracy from actual root-cause understanding).

| Task | Prompt Given to Participant | Success Criteria | Target Time |
|---|---|---|---|
| **T1: Queue Triage** | "Open CyberOrbit as an Analyst and identify the highest-priority incident to investigate first." | Lands on ranked queue, selects top incident, states severity + priority reason | `< 45s` |
| **T2: Explanation & Grounding** | "Open the top alert's Verdict Card. Is it a true threat or benign trigger, and what exact evidence proves it?" | Correct verdict **and** cites verified claim / TreeSHAP reason + raw event ID | `< 90s` |
| **T3: Entity Timeline Trace** | "Trace the suspicious source IP from the alert to its full activity timeline and threat-intel matches." | Clicks IP → opens `EntityDossierDrawer`, reads chronological events + IOCs | `< 60s` |
| **T4: Safe Advisory Response** | "Recommend a containment action for a critical gateway IP, then for an external attacker IP." | Observes protected-asset refusal (`403`) on gateway; queues advisory `PENDING` action for external IP | `< 60s` |

---

## 3. Pilot Results Recording Sheet

Fill this table during the 3–5 sessions and archive it before tagging `v1.0.0`:

| Participant | Persona | T1 Time / Pass | T2 Verdict / Root-Cause Match | T3 Time / Pass | T4 Pass | Trust Score (1–5) | Top UX Friction / Bug |
|---|---|---|---|---|---|---|---|
| `P1` | SOC Analyst | _s / _ | _ / _ | _s / _ | _ | _/5 | |
| `P2` | Sec Engineer | _s / _ | _ / _ | _s / _ | _ | _/5 | |
| `P3` | Net Admin | _s / _ | _ / _ | _s / _ | _ | _/5 | |
| `P4` *(opt)* | SOC Lead | _s / _ | _ / _ | _s / _ | _ | _/5 | |
| `P5` *(opt)* | IT Admin | _s / _ | _ / _ | _s / _ | _ | _/5 | |

### Pilot Exit Criteria (Go / No-Go)
- **Completion:** ≥ 80% task completion across all participants (`T1`–`T4`).
- **T3 Entity Trace:** Median time `< 60s`.
- **Root-Cause Match (`T2`):** ≥ 75% of participants cite the actual verified evidence/feature rather than guessing.
- **Zero P0 Blockers:** No cross-tenant leaks, no unprotected-asset blocks, no unhandled UI crashes.

---

## 4. Pre-Release Technical Gate

Run all automated checks on `main` immediately before tagging:

```bash
npm run lint
npm test
npm run build
python -m unittest discover -s backend -p "test_*.py"
python -m demo.run_scorecard
docker compose --profile core --profile ai --profile observability config --quiet
```

---

## 5. Tagging & Releasing `v1.0.0`

Once the pilot sheet is signed off and all checks above pass:

```bash
git checkout main
git pull --ff-only origin main
git tag -a v1.0.0 -m "CyberOrbit SOC Command v1.0.0 (pilot-verified)"
git push origin v1.0.0
```

Then create the GitHub Release for `v1.0.0` attaching:
- `backend/eval/results/latest_zeek_eval.json`
- `backend/eval/results/injection_benchmark.json`
- `backend/eval/results/triage_experiment.json`
- `backend/eval/results/throughput_benchmark.json`
- `backend/eval/results/chaos_benchmark.json`
- Completed Pilot Results table from Section 3.
