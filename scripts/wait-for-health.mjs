#!/usr/bin/env node
/**
 * Cross-platform health-wait script for CyberOrbit Compose stack.
 * Usage: node scripts/wait-for-health.mjs [baseUrl] [timeoutSec]
 */
const baseUrl = (process.argv[2] || 'http://127.0.0.1:3000').replace(/\/+$/, '');
const timeoutSec = Math.max(5, Number(process.argv[3] || 60));
const deadline = Date.now() + timeoutSec * 1000;

async function check() {
  while (Date.now() < deadline) {
    try {
      const h = await fetch(`${baseUrl}/healthz`, { signal: AbortSignal.timeout(3000) });
      if (h.ok) {
        const r = await fetch(`${baseUrl}/readyz`, { signal: AbortSignal.timeout(3000) });
        const body = await r.json().catch(() => ({}));
        console.log(`Health OK (${h.status}), Readyz (${r.status}):`, JSON.stringify(body));
        process.exit(0);
      }
    } catch {
      // retry
    }
    await new Promise((resolve) => setTimeout(resolve, 1500));
  }
  console.error(`Timed out waiting for ${baseUrl}/healthz after ${timeoutSec}s`);
  process.exit(1);
}

void check();
