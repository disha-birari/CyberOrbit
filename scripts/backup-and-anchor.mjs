#!/usr/bin/env node
/**
 * Backup telemetry & audit logs (gzipped NDJSON), anchor each audit hash-chain head
 * to separate storage (AUDIT_ANCHOR_DIR), and optionally run retention pruning.
 *
 * Usage:
 *   node scripts/backup-and-anchor.mjs
 *   AUDIT_ANCHOR_DIR=D:\secure-anchors node scripts/backup-and-anchor.mjs --prune-dry-run
 *   node scripts/backup-and-anchor.mjs --prune-execute
 */
import 'dotenv/config';
import fs from 'node:fs/promises';
import path from 'node:path';
import zlib from 'node:zlib';
import { createClient } from '@supabase/supabase-js';

const SUPABASE_URL = (process.env.SUPABASE_URL || process.env.VITE_SUPABASE_URL || '').trim();
const SERVICE_KEY = (process.env.SUPABASE_SERVICE_ROLE_KEY || '').trim();
const BACKUP_DIR = path.resolve(process.env.BACKUP_DIR || 'backups');
const ANCHOR_DIR = path.resolve(process.env.AUDIT_ANCHOR_DIR || path.join('..', 'cyberorbit-audit-anchors'));

const pruneDryRun = process.argv.includes('--prune-dry-run');
const pruneExecute = process.argv.includes('--prune-execute');

if (!SUPABASE_URL || !SERVICE_KEY) {
  console.error('Missing SUPABASE_URL or SUPABASE_SERVICE_ROLE_KEY in .env');
  process.exit(1);
}

const admin = createClient(SUPABASE_URL, SERVICE_KEY, {
  auth: { autoRefreshToken: false, persistSession: false },
});

async function fetchAll(table, orderCol = 'timestamp', pageSize = 1000) {
  const rows = [];
  for (let from = 0; ; from += pageSize) {
    const { data, error } = await admin
      .from(table)
      .select('*')
      .order(orderCol, { ascending: true })
      .range(from, from + pageSize - 1);
    if (error) throw new Error(`Failed reading ${table}: ${error.message}`);
    if (!Array.isArray(data) || data.length === 0) break;
    rows.push(...data);
    if (data.length < pageSize) break;
  }
  return rows;
}

async function writeGzipNdjson(filePath, rows) {
  const ndjson = rows.map((r) => JSON.stringify(r)).join('\n') + (rows.length ? '\n' : '');
  const gz = zlib.gzipSync(Buffer.from(ndjson, 'utf8'));
  await fs.writeFile(filePath, gz);
  return gz.length;
}

async function main() {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  await fs.mkdir(BACKUP_DIR, { recursive: true });
  await fs.mkdir(ANCHOR_DIR, { recursive: true });

  const events = await fetchAll('network_events', 'timestamp');
  const eventsFile = path.join(BACKUP_DIR, `network_events-${stamp}.ndjson.gz`);
  const eventsBytes = await writeGzipNdjson(eventsFile, events);
  console.log(`Backed up ${events.length} network_events -> ${eventsFile} (${eventsBytes} bytes)`);

  const auditRows = await fetchAll('audit_logs', 'timestamp');
  const auditFile = path.join(BACKUP_DIR, `audit_logs-${stamp}.ndjson.gz`);
  const auditBytes = await writeGzipNdjson(auditFile, auditRows);
  console.log(`Backed up ${auditRows.length} audit_logs -> ${auditFile} (${auditBytes} bytes)`);

  // Group audit chain heads per org/owner scope and write external anchor receipt
  const heads = new Map();
  for (const row of auditRows) {
    if (!row.row_hash) continue;
    const scopeKey = row.org_id ? `org:${row.org_id}` : row.owner_id ? `owner:${row.owner_id}` : 'global';
    const prev = heads.get(scopeKey);
    if (!prev || String(row.timestamp || '') >= String(prev.head_timestamp || '')) {
      heads.set(scopeKey, {
        scope_key: scopeKey,
        org_id: row.org_id || null,
        owner_id: row.owner_id || null,
        head_row_hash: row.row_hash,
        head_timestamp: row.timestamp || null,
        row_count: (prev?.row_count || 0) + 1,
      });
    } else {
      prev.row_count += 1;
    }
  }

  const anchorList = Array.from(heads.values());
  const anchorFile = path.join(ANCHOR_DIR, `audit-anchor-${stamp}.json`);
  const receipt = {
    anchored_at: new Date().toISOString(),
    audit_row_count: auditRows.length,
    scopes: anchorList,
  };
  await fs.writeFile(anchorFile, JSON.stringify(receipt, null, 2) + '\n', 'utf8');
  console.log(`Anchored ${anchorList.length} audit chain head(s) -> ${anchorFile}`);

  if (anchorList.length > 0) {
    const { error } = await admin.from('audit_chain_anchors').insert(
      anchorList.map((a) => ({
        scope_key: a.scope_key,
        org_id: a.org_id,
        owner_id: a.owner_id,
        head_row_hash: a.head_row_hash,
        head_timestamp: a.head_timestamp,
        row_count: a.row_count,
        external_uri: anchorFile,
      }))
    );
    if (error) {
      console.warn(`Note: could not record anchor in DB (run migration 035?): ${error.message}`);
    }
  }

  if (pruneDryRun || pruneExecute) {
    const { data, error } = await admin.rpc('prune_expired_telemetry', {
      p_dry_run: !pruneExecute,
    });
    if (error) {
      console.warn(`Retention prune skipped: ${error.message}`);
    } else {
      console.log('Retention prune result:', JSON.stringify(data));
    }
  }
}

main().catch((err) => {
  console.error('Backup/anchor failed:', err.message);
  process.exit(1);
});
