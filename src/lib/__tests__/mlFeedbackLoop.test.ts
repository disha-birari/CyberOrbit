import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { recordCalibrationFeedback } from '../../../server/lib/mlLocal';
import { createMlRouter } from '../../../server/routes/ml';

test('recordCalibrationFeedback tracks FP rate and recalibrates active model threshold', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'cyberorbit-cal-'));
  const regPath = path.join(tmpDir, 'registry.json');

  const fp1 = await recordCalibrationFeedback(
    { verdict: 'FALSE_POSITIVE', tuningReason: 'Scheduled nightly backup', actor: 'sarah' },
    regPath
  );
  assert.equal(fp1.feedback_false_positive, 1);
  assert.equal(fp1.observed_fp_rate, 1);
  assert.ok(fp1.new_threshold > fp1.previous_threshold);

  const tp1 = await recordCalibrationFeedback(
    { verdict: 'CONFIRMED_ANOMALY', tuningReason: 'Verified C2 flow', actor: 'sarah' },
    regPath
  );
  assert.equal(tp1.feedback_confirmed, 1);
  assert.equal(tp1.observed_fp_rate, 0.5);
});

test('POST /api/ml/feedback records tuning reason, calibrates model, and creates suppression rule', async () => {
  const insertedSuppression: any[] = [];
  const insertedAudit: any[] = [];
  const alertUpdates: any[] = [];

  const mockSupabase: any = {
    from: (table: string) => {
      if (table === 'alerts') {
        return {
          select: () => ({
            eq: () => ({
              maybeSingle: async () => ({
                data: {
                  id: 'alert-ml-1',
                  rule_id: 'ML-1.0.0',
                  ip: '10.0.1.50',
                  asset: 'backup-srv-01',
                  status: 'UNREVIEWED',
                  raw_event: {},
                },
                error: null,
              }),
            }),
          }),
          update: (payload: any) => {
            alertUpdates.push(payload);
            return {
              eq: () => ({
                select: () => ({
                  maybeSingle: async () => ({
                    data: { id: 'alert-ml-1', ...payload },
                    error: null,
                  }),
                }),
              }),
            };
          },
        };
      }
      if (table === 'alert_suppression_rules') {
        return {
          insert: (rows: any[]) => {
            insertedSuppression.push(...rows);
            return {
              select: () => ({
                maybeSingle: async () => ({ data: rows[0], error: null }),
              }),
            };
          },
        };
      }
      if (table === 'audit_logs') {
        return {
          insert: async (rows: any[]) => {
            insertedAudit.push(...rows);
            return { data: rows, error: null };
          },
        };
      }
      return {
        select: () => ({ eq: () => ({ maybeSingle: async () => ({ data: null, error: null }) }) }),
      };
    },
  };

  const app = express();
  app.use(express.json());
  app.use('/api', createMlRouter({ supabaseServer: mockSupabase, requireApiAuth: false }));

  const server = app.listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  const { port } = server.address() as { port: number };

  try {
    const res = await fetch(`http://127.0.0.1:${port}/api/ml/feedback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        alert_id: 'alert-ml-1',
        verdict: 'FALSE_POSITIVE',
        tuning_reason: 'Expected nightly backup transfer',
        create_suppression_rule: true,
        suppression_ttl_hours: 168,
      }),
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.ok, true);
    assert.equal(body.tuning_reason, 'Expected nightly backup transfer');
    assert.ok(body.calibration?.active_version);
    assert.equal(insertedSuppression.length, 1);
    assert.equal(insertedSuppression[0].reason, 'Expected nightly backup transfer');
    assert.equal(alertUpdates[0].status, 'DISMISSED');
    assert.equal(alertUpdates[0].raw_event.ml_feedback.tuning_reason, 'Expected nightly backup transfer');
    assert.equal(insertedAudit.length, 1);
    assert.ok(insertedAudit[0].row_hash);
  } finally {
    server.closeAllConnections();
    server.close();
  }
});
