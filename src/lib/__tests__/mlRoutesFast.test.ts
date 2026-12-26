import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createMlRouter } from '../../../server/routes/ml';
import {
  evaluateConceptDriftFast,
  listRegistryModels,
  promoteRegistryModel,
  rollbackRegistryModel,
} from '../../../server/lib/mlLocal';

test('mlLocal registry and drift evaluate natively without spawning Python', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cyberorbit-ml-'));
  const regPath = path.join(tmpDir, 'registry.json');
  const basePath = path.join(tmpDir, 'baseline_stats.json');

  const models = await listRegistryModels(regPath);
  assert.equal(models.length, 1);
  assert.equal(models[0].status, 'active');

  // Seed a candidate and test promote + rollback
  const existing = JSON.parse(await fs.readFile(regPath, 'utf8'));
  existing.push({
    id: 'cand-1',
    version: '1.0.1',
    model_type: 'calibrated_stack',
    status: 'shadow',
    metrics_json: { pr_auc: 0.82, recall: 0.9, sanity_fp_rate: 0.01 },
    threshold: 0.5,
    artifact_path: 'cand.pkl',
    gate_reason: 'pending',
    promoted_by: '',
    promoted_at: '',
    created_at: new Date().toISOString(),
  });
  await fs.writeFile(regPath, JSON.stringify(existing, null, 2));

  const promoted = await promoteRegistryModel('cand-1', 'tester', regPath);
  assert.equal(promoted.ok, true);
  assert.equal(promoted.active.id, 'cand-1');

  const rolled = await rollbackRegistryModel('tester', regPath);
  assert.equal(rolled.ok, true);
  assert.equal(rolled.active.version, '1.0.0');

  // Test drift detection against baseline_stats.json
  await fs.writeFile(
    basePath,
    JSON.stringify({
      model_version: '1.0.0',
      sample_count: 20,
      features: {
        packets_per_second: Array.from({ length: 20 }, () => 10),
        bytes_per_second: Array.from({ length: 20 }, () => 1500),
        connection_duration: Array.from({ length: 20 }, () => 1.0),
        destination_port: Array.from({ length: 20 }, () => 443),
        unique_destination_count: Array.from({ length: 20 }, () => 1),
        failed_connection_count: Array.from({ length: 20 }, () => 0),
        dns_request_count: Array.from({ length: 20 }, () => 0),
      },
    })
  );

  const drift = await evaluateConceptDriftFast(
    Array.from({ length: 20 }, () => ({
      bytes_in: 200_000,
      bytes_out: 100_000,
      packets_in: 1200,
      packets_out: 900,
      duration: 0.4,
      destination_port: 4444,
    })),
    basePath
  );
  assert.equal(drift.status, 'DRIFTED');
  assert.ok(drift.drifted_features.includes('destination_port'));
});

test('GET /api/ml/registry and concurrent GET /api/ml/drift respond fast without timeouts', async () => {
  const app = express();
  app.use(express.json());
  app.use('/api', createMlRouter({ supabaseServer: null, requireApiAuth: false }));

  const server = app.listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  const { port } = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${port}/api`;

  try {
    const t0 = Date.now();
    const regRes = await fetch(`${baseUrl}/ml/registry`);
    assert.equal(regRes.status, 200);
    const regBody = await regRes.json();
    assert.ok(Array.isArray(regBody.models));
    assert.ok(Date.now() - t0 < 2000);

    const t1 = Date.now();
    const driftResponses = await Promise.all(
      Array.from({ length: 10 }, () => fetch(`${baseUrl}/ml/drift`))
    );
    for (const r of driftResponses) {
      assert.equal(r.status, 200);
      const body = await r.json();
      assert.ok(['HEALTHY', 'MODERATE', 'DRIFTED'].includes(body.status));
    }
    assert.ok(Date.now() - t1 < 2000);
  } finally {
    server.closeAllConnections();
    server.close();
  }
});
