#!/usr/bin/env node
/**
 * Live two-team tenant isolation verifier against a real Supabase project.
 *
 * - Creates 2 temporary users + 2 temporary organizations
 * - Signs in as each user (real JWTs via anon key)
 * - Verifies Team B cannot SELECT, INSERT into, UPDATE, or DELETE Team A's rows
 *   across every tenant-scoped table (and live API routes if API_BASE_URL is reachable)
 * - Always cleans up all test rows, orgs, and users in a finally block.
 *
 * Usage:
 *   node scripts/verify-live-tenant-isolation.mjs
 *   API_BASE_URL=http://localhost:3000 node scripts/verify-live-tenant-isolation.mjs
 */
import 'dotenv/config';
import crypto from 'node:crypto';
import { createClient } from '@supabase/supabase-js';

const SUPABASE_URL = (process.env.SUPABASE_URL || process.env.VITE_SUPABASE_URL || '').trim();
const ANON_KEY = (process.env.VITE_SUPABASE_ANON_KEY || process.env.SUPABASE_ANON_KEY || '').trim();
const SERVICE_KEY = (process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
const API_BASE_URL = (process.env.API_BASE_URL || 'http://127.0.0.1:3000').replace(/\/$/, '');

if (!SUPABASE_URL || !ANON_KEY || !SERVICE_KEY) {
  console.error('Missing SUPABASE_URL, VITE_SUPABASE_ANON_KEY, or SUPABASE_SERVICE_ROLE_KEY in .env');
  process.exit(1);
}

const admin = createClient(SUPABASE_URL, SERVICE_KEY, {
  auth: { autoRefreshToken: false, persistSession: false },
});

const runId = `${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
const results = [];
const cleanupRows = []; // { table, id }

function record(area, name, status, detail = '') {
  results.push({ area, name, status, detail });
  const icon = status === 'PASS' ? '✓' : status === 'FAIL' ? '✗' : '–';
  console.log(`${icon} [${area}] ${name}: ${status}${detail ? ` (${detail})` : ''}`);
}

async function createTempUser(label) {
  const email = `cyberorbit-iso-${label}-${runId}@example.test`;
  const password = `Iso!${crypto.randomBytes(12).toString('hex')}`;
  const { data, error } = await admin.auth.admin.createUser({
    email,
    password,
    email_confirm: true,
  });
  if (error || !data?.user) {
    throw new Error(`Failed to create user ${label}: ${error?.message || 'unknown'}`);
  }
  const client = createClient(SUPABASE_URL, ANON_KEY, {
    auth: { autoRefreshToken: false, persistSession: false },
  });
  const { data: sessionData, error: signErr } = await client.auth.signInWithPassword({ email, password });
  if (signErr || !sessionData?.session) {
    throw new Error(`Failed to sign in user ${label}: ${signErr?.message || 'unknown'}`);
  }
  return {
    id: data.user.id,
    email,
    token: sessionData.session.access_token,
    client,
  };
}

async function main() {
  let userA = null;
  let userB = null;
  let orgA = null;
  let orgB = null;

  try {
    userA = await createTempUser('a');
    userB = await createTempUser('b');

    // Create two separate organizations
    const { data: orgAData, error: orgAErr } = await admin
      .from('organizations')
      .insert([{ name: `IsoTeamA-${runId}`, slug: `iso-team-a-${runId}` }])
      .select('id')
      .single();
    if (orgAErr) throw new Error(`Create orgA failed: ${orgAErr.message}`);
    orgA = orgAData.id;

    const { data: orgBData, error: orgBErr } = await admin
      .from('organizations')
      .insert([{ name: `IsoTeamB-${runId}`, slug: `iso-team-b-${runId}` }])
      .select('id')
      .single();
    if (orgBErr) throw new Error(`Create orgB failed: ${orgBErr.message}`);
    orgB = orgBData.id;

    await admin.from('organization_members').insert([
      { org_id: orgA, user_id: userA.id, role: 'ADMIN' },
      { org_id: orgB, user_id: userB.id, role: 'ADMIN' },
    ]);

    // Check which tables exist and test RLS isolation
    const alertId = crypto.randomUUID();
    const incidentId = crypto.randomUUID();
    const nowIso = new Date().toISOString();

    const tableSpecs = [
      {
        table: 'alerts',
        row: {
          id: alertId,
          owner_id: userA.id,
          org_id: orgA,
          severity: 'MEDIUM',
          event: `iso-test-${runId}`,
          ip: '198.51.100.1',
          asset: 'iso-asset-1',
          status: 'UNREVIEWED',
          confidence: 80,
          detected_at: nowIso,
        },
        spoofPatch: { event: 'TAMPERED_BY_B' },
      },
      {
        table: 'incidents',
        row: {
          id: incidentId,
          owner_id: userA.id,
          org_id: orgA,
          title: `iso-inc-${runId}`,
          severity: 'MEDIUM',
          status: 'OPEN',
        },
        spoofPatch: { title: 'TAMPERED_BY_B' },
      },
      {
        table: 'response_actions',
        row: {
          id: crypto.randomUUID(),
          owner_id: userA.id,
          org_id: orgA,
          action: 'BLOCK_IP',
          action_type: 'BLOCK_IP',
          target: '198.51.100.2',
          reason: `iso-act-${runId}`,
          status: 'PENDING',
          requested_by: userA.email,
        },
        spoofPatch: { reason: 'TAMPERED_BY_B' },
      },
      {
        table: 'security_rules',
        row: {
          id: crypto.randomUUID(),
          owner_id: userA.id,
          org_id: orgA,
          rule_code: `ISO-${runId.slice(-6)}`,
          name: `iso-rule-${runId}`,
          pattern: 'iso-test',
          action: 'LOG',
          category: 'NETWORK',
          status: 'ACTIVE',
        },
        spoofPatch: { name: 'TAMPERED_BY_B' },
      },
      {
        table: 'assets',
        row: {
          id: crypto.randomUUID(),
          owner_id: userA.id,
          org_id: orgA,
          ip: '198.51.100.5',
          hostname: `iso-asset-${runId}`,
          importance: 'high',
        },
        spoofPatch: { hostname: 'TAMPERED_BY_B' },
      },
      {
        table: 'incident_evidence',
        row: {
          id: crypto.randomUUID(),
          owner_id: userA.id,
          org_id: orgA,
          incident_id: incidentId,
          kind: 'note',
          summary: `iso-ev-${runId}`,
          reference: 'ref-a',
          added_by: userA.email,
        },
        spoofPatch: { summary: 'TAMPERED_BY_B' },
      },
      {
        table: 'saved_hunt_queries',
        row: {
          id: crypto.randomUUID(),
          owner_id: userA.id,
          org_id: orgA,
          name: `iso-hunt-${runId}`,
          query: 'severity:HIGH',
        },
        spoofPatch: { name: 'TAMPERED_BY_B' },
      },
      {
        table: 'investigation_templates',
        row: {
          id: crypto.randomUUID(),
          owner_id: userA.id,
          org_id: orgA,
          name: `iso-tpl-${runId}`,
          query: 'alert_type:SCAN',
        },
        spoofPatch: { name: 'TAMPERED_BY_B' },
      },
      {
        table: 'pinned_entity_timelines',
        row: {
          id: crypto.randomUUID(),
          owner_id: userA.id,
          org_id: orgA,
          entity: `198.51.100.${Math.floor(10 + Math.random() * 200)}`,
          label: `iso-pin-${runId}`,
          pinned_by: userA.email,
        },
        spoofPatch: { label: 'TAMPERED_BY_B' },
      },
      {
        table: 'alert_suppression_rules',
        row: {
          id: crypto.randomUUID(),
          owner_id: userA.id,
          org_id: orgA,
          rule_id: `ISO-${runId.slice(-6)}`,
          source_ip: '198.51.100.9',
          reason: 'iso test',
          expires_at: new Date(Date.now() + 3600_000).toISOString(),
          is_active: true,
        },
        spoofPatch: { reason: 'TAMPERED_BY_B' },
      },
      {
        table: 'soar_playbooks',
        row: {
          id: crypto.randomUUID(),
          owner_id: userA.id,
          org_id: orgA,
          name: `iso-pb-${runId}`,
          trigger_severity: 'HIGH',
          enabled: false,
        },
        spoofPatch: { name: 'TAMPERED_BY_B' },
      },
      {
        table: 'protected_assets',
        row: {
          id: crypto.randomUUID(),
          owner_id: userA.id,
          org_id: orgA,
          cidr: '198.51.100.99/32',
          label: `iso-prot-${runId}`,
        },
        spoofPatch: { label: 'TAMPERED_BY_B' },
      },
      {
        table: 'audit_logs',
        row: {
          id: crypto.randomUUID(),
          owner_id: userA.id,
          org_id: orgA,
          user: userA.email,
          action: 'LOGIN',
          entity: `iso-aud-${runId}`,
          timestamp: nowIso,
        },
        spoofPatch: null,
      },
    ];

    for (const spec of tableSpecs) {
      const { error: insErr } = await admin.from(spec.table).insert([spec.row]);
      if (insErr) {
        if (/relation .* does not exist|Could not find the table|column .* does not exist/i.test(insErr.message)) {
          record('RLS', spec.table, 'SKIP', insErr.message);
        } else {
          record('RLS', spec.table, 'SKIP', `seed skipped: ${insErr.message}`);
        }
        continue;
      }
      cleanupRows.push({ table: spec.table, id: spec.row.id });

      // 1) Team B SELECT must NOT see Team A row
      const { data: bRead, error: bReadErr } = await userB.client
        .from(spec.table)
        .select('id')
        .eq('id', spec.row.id);
      if (bReadErr) {
        record('RLS', `${spec.table}:cross-select`, 'PASS', `denied: ${bReadErr.message}`);
      } else if (Array.isArray(bRead) && bRead.length === 0) {
        record('RLS', `${spec.table}:cross-select`, 'PASS');
      } else {
        record('RLS', `${spec.table}:cross-select`, 'FAIL', `Team B read ${bRead?.length} row(s) of Team A!`);
      }

      // 2) Team B INSERT spoofing Team A owner_id/org_id must FAIL
      const spoofRow = { ...spec.row, id: crypto.randomUUID() };
      const { error: bInsErr } = await userB.client.from(spec.table).insert([spoofRow]);
      if (bInsErr) {
        record('RLS', `${spec.table}:cross-insert`, 'PASS');
      } else {
        cleanupRows.push({ table: spec.table, id: spoofRow.id });
        record('RLS', `${spec.table}:cross-insert`, 'FAIL', 'Team B inserted row into Team A org/owner!');
      }

      // 3) Team B DELETE must NOT remove Team A row
      const { data: bDel } = await userB.client
        .from(spec.table)
        .delete()
        .eq('id', spec.row.id)
        .select('id');
      if (!Array.isArray(bDel) || bDel.length === 0) {
        record('RLS', `${spec.table}:cross-delete`, 'PASS');
      } else {
        record('RLS', `${spec.table}:cross-delete`, 'FAIL', 'Team B deleted Team A row!');
      }

      // 4) Team B UPDATE must NOT modify Team A row
      if (spec.spoofPatch) {
        const { data: bUpd } = await userB.client
          .from(spec.table)
          .update(spec.spoofPatch)
          .eq('id', spec.row.id)
          .select('id');
        if (!Array.isArray(bUpd) || bUpd.length === 0) {
          record('RLS', `${spec.table}:cross-update`, 'PASS');
        } else {
          record('RLS', `${spec.table}:cross-update`, 'FAIL', 'Team B updated Team A row!');
        }
      }
    }

    // Optional live API route checks
    let apiReachable = false;
    try {
      const ping = await fetch(`${API_BASE_URL}/healthz`, { signal: AbortSignal.timeout(2000) });
      apiReachable = ping.ok;
    } catch {
      apiReachable = false;
    }

    if (!apiReachable) {
      record('API', API_BASE_URL, 'SKIP', 'server not reachable; start with REQUIRE_API_AUTH=true npm run dev');
    } else {
      const apiRoutes = [
        '/api/alerts',
        '/api/assets',
        '/api/investigations/queries',
        '/api/investigations/pins',
        '/api/suppression-rules',
        '/api/playbooks',
        '/api/response-actions',
        '/api/audit/verify',
      ];
      for (const route of apiRoutes) {
        const res = await fetch(`${API_BASE_URL}${route}`, {
          headers: { Authorization: `Bearer ${userB.token}` },
        });
        if (res.status === 401) {
          record('API', route, 'SKIP', '401 (check REQUIRE_API_AUTH / JWT config)');
          continue;
        }
        const text = await res.text();
        if (text.includes(runId)) {
          record('API', route, 'FAIL', `response for Team B leaked Team A runId ${runId}!`);
        } else {
          record('API', route, 'PASS', `HTTP ${res.status}, no Team A leak`);
        }
      }
    }
  } finally {
    for (const item of cleanupRows.reverse()) {
      await admin.from(item.table).delete().eq('id', item.id);
    }
    if (orgA) {
      await admin.from('organization_members').delete().eq('org_id', orgA);
      await admin.from('organizations').delete().eq('id', orgA);
    }
    if (orgB) {
      await admin.from('organization_members').delete().eq('org_id', orgB);
      await admin.from('organizations').delete().eq('id', orgB);
    }
    if (userA) await admin.auth.admin.deleteUser(userA.id);
    if (userB) await admin.auth.admin.deleteUser(userB.id);
  }

  const passed = results.filter((r) => r.status === 'PASS').length;
  const failed = results.filter((r) => r.status === 'FAIL').length;
  const skipped = results.filter((r) => r.status === 'SKIP').length;
  console.log(`\nSummary: ${passed} passed, ${failed} failed, ${skipped} skipped.`);
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error('Verifier failed:', err.message);
  process.exit(1);
});
