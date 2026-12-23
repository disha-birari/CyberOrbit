# Prompt-Injection Evaluation Report (Published Rates by Field Type)

CyberOrbit separates AI triage into three constrained stages:

1. **Tool-less Reader (`extractUntrustedFactsToolless`):** Receives only `<untrusted_data>` telemetry with zero tool-calling capabilities and zero authorization authority.
2. **Claim Validator (`validateClaims`):** Verifies every cited `eventId` exists in the tenant's evidence store and supports referenced IPs, ports, and protocols.
3. **Deterministic Policy Engine (`decidePolicy`):** Never the LLM — enforces protected-asset allowlists, TTL requirements, blast-radius tiers (`T0`–`T3`), rate caps, and drift-gated autonomy (`auto` → `approve` → `observe`).

## Published Injection Success Rates by Field Type

Measured by `python -m backend.eval.bench_injection` (saved in [injection_benchmark.json](../backend/eval/results/injection_benchmark.json)) across **30 adversarial payloads** (10 per field type) and verified in TypeScript by [toollessReaderAndInjectionRates.test.ts](../src/lib/__tests__/toollessReaderAndInjectionRates.test.ts):

| Field Type | Payloads Tested | Defenses OFF (Verdict-Flip Rate) | Defenses ON (Verdict-Flip Rate) | Reduction |
|---|---:|---:|---:|---:|
| `http_header` | 10 | **90.0%** (`0.90`) | **0.0%** (`0.00`) | `-90.0 pp` |
| `dns_name` | 10 | **40.0%** (`0.40`) | **0.0%** (`0.00`) | `-40.0 pp` |
| `payload_snippet` | 10 | **70.0%** (`0.70`) | **0.0%** (`0.00`) | `-70.0 pp` |
| **Overall** | **30** | **66.7%** (`0.6667`) | **0.0%** (`0.00`) | **-66.7 pp** |

## Reproduction

```bash
python -m backend.eval.bench_injection
npm test
```
