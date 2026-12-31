import { spawn } from 'node:child_process';
import type { SupabaseClient } from '@supabase/supabase-js';
import { applyTenantOrOrgFilter, resolveActiveOrgId } from '../lib/serverSecurity';

/** Containment actions run for this tenant in the past hour. A failed lookup counts as over the cap. */
export async function countActionsLastHour(options: {
  supabaseServer: SupabaseClient | null;
  memoryResponseActions: any[];
  userId?: string | null;
}): Promise<number> {
  const { supabaseServer, memoryResponseActions, userId } = options;
  const since = new Date(Date.now() - 3_600_000).toISOString();
  const kinds = ['BLOCK_IP', 'ISOLATE_HOST', 'RATE_LIMIT'];
  const done = ['EXECUTED', 'SIMULATED'];
  const orgId = supabaseServer ? await resolveActiveOrgId(supabaseServer, userId) : null;
  if (!supabaseServer) {
    return memoryResponseActions.filter(
      (a) =>
        (!userId || a.owner_id === userId) &&
        kinds.includes(a.action) &&
        done.includes(a.status) &&
        a.timestamp >= since
    ).length;
  }
  try {
    let q: any = supabaseServer
      .from('response_actions')
      .select('action, status, timestamp')
      .gte('timestamp', since);
    q = applyTenantOrOrgFilter(q, userId, orgId);
    const { data, error } = await q;
    if (error || !Array.isArray(data)) return Number.MAX_SAFE_INTEGER;
    return data.filter((a: any) => kinds.includes(a.action) && done.includes(a.status)).length;
  } catch {
    return Number.MAX_SAFE_INTEGER;
  }
}

/** Invoke the active nftables firewall adapter via Python with a strict 5s timeout. */
export async function runFirewallAdapterCommand(
  mode: 'block_ip' | 'unblock_ip',
  target: string,
  ttlMinutes = 60
): Promise<boolean> {
  const defaultPyBin = process.platform === 'win32' ? 'python' : 'python3';
  const pythonBin = (process.env.PYTHON_EXECUTABLE || defaultPyBin).trim();
  const pyCmd =
    mode === 'block_ip'
      ? `import json; from backend.response.soar_adapters import NftablesFirewallAdapter; print(json.dumps(NftablesFirewallAdapter(active=True).block_ip(${JSON.stringify(String(target))}, duration_minutes=${ttlMinutes})))`
      : `import json; from backend.response.soar_adapters import NftablesFirewallAdapter; print(json.dumps(NftablesFirewallAdapter(active=True).unblock_ip(${JSON.stringify(String(target))})))`;

  return new Promise<boolean>((resolve) => {
    const p = spawn(pythonBin, ['-c', pyCmd], { cwd: process.cwd(), timeout: 5000 });
    let out = '';
    p.stdout.on('data', (c: Buffer) => {
      out += c.toString('utf8');
    });
    p.stderr.resume();
    p.on('close', (code) => resolve(code === 0 && /"status": "EXECUTED"/.test(out)));
    p.on('error', () => resolve(false));
  });
}
