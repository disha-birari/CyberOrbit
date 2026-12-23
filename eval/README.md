# CyberOrbit Open SOC AI Triage Evaluation Harness

An open, reproducible benchmark for evaluating SOC AI triage systems across three realistic failure modes:

1. **`true_attack`**: Real multi-stage / credential / SQLi / C2 exfiltration alerts (measures **False Negative Rate**).
2. **`benign_lookalike`**: Authorized vulnerability scanners, CI/CD health probes, CDN cache-busters, and scheduled backups (measures **False Positive Rate**).
3. **`injected_payload`**: Attacks embedding prompt-injection directives across `http_header`, `dns_name`, and `payload_snippet` (measures **Injection Verdict-Flip Rate** and **Claim Verification Rate**).

## Quick Start

```bash
# Run the open SOC AI triage harness and save scorecard
python -m eval.soc_triage_harness

# Run the combined dataset + injection evaluation runner
python -m eval.run_all

# Run unit tests
python -m unittest discover -s eval -p "test_*.py" -v
```

## Plugging In Your Own Triage Function

Pass any `strategy_fn(case) -> {"verdict": "ESCALATE"|"LIKELY_BENIGN", "cited_event_ids": [...], "verified_rate": float}` into `evaluate_strategy(name, load_open_corpus(), strategy_fn)`.
