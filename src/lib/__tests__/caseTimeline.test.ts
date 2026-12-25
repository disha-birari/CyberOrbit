import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import { buildIncidentCaseTimeline } from '../../../server/lib/caseTimeline';
import { createDetectionRouter } from '../../../server/routes/detection';

test('buildIncidentCaseTimeline orders alerts, decisions, and actions chronologically', () => {
  const timeline = buildIncidentCaseTimeline({
    incident: {
      id: 'inc-1',
      status: 'CONTAINED',
      assigned_to: 'Sarah Chen',
      acknowledged_at: '2026-12-25T10:02:00Z',
      resolved_at: '2026-12-25T10:08:00Z',
      related_alerts: [
        {
          id: 'alt-1',
          rule_id: 'BEHAV-SCAN-001',
          rule_name: 'Port Scan',
          severity: 'HIGH',
          evidence: 'Scanned 12 ports',
          timestamp: '2026-12-25T10:00:00Z',
        },
      ],
    },
    auditLogs: [
      {
        id: 'log-1',
        action: 'INCIDENT_CREATED',
        entity: 'inc-1',
        user: 'system',
        timestamp: '2026-12-25T10:01:00Z',
      },
    ],
    responseActions: [
      {
        id: 'act-1',
        action_type: 'BLOCK_IP',
        target: '198.51.100.42',
        status: 'EXECUTED',
        policy_tier: 'T2',
        approved_by: 'Sarah Chen',
        timestamp: '2026-12-25T10:05:00Z',
      },
    ],
  });

  assert.deepEqual(
    timeline.map((e) => e.kind),
    ['ALERT', 'DECISION', 'DECISION', 'ACTION', 'DECISION']
  );
  assert.equal(timeline[0].id, 'alt-1');
  assert.equal(timeline[1].title, 'INCIDENT CREATED');
  assert.equal(timeline[2].title, 'INCIDENT ACKNOWLEDGED');
  assert.equal(timeline[3].id, 'act-1');
  assert.equal(timeline[4].title, 'INCIDENT RESOLVED');
});

test('GET /api/incidents/:id/timeline scopes to tenant and returns 404 for unknown incident', async () => {
  const mockSupabase = {
    from(table: string) {
      const filters: Array<(r: any) => boolean> = [];
      const rowsByTable: Record<string, any[]> = {
        user_profiles: [],
        organization_members: [],
        incidents: [
          {
            id: 'inc-owned',
            owner_id: 'tenant-a',
            source_ip: '198.51.100.42',
            target_asset: 'edge-01',
            status: 'OPEN',
            related_alerts: [
              { id: 'a1', rule_id: 'RL-1', rule_name: 'SQLi', severity: 'HIGH', timestamp: '2026-12-25T09:00:00Z' },
            ],
          },
        ],
        alerts: [],
        audit_logs: [
          { id: 'l1', owner_id: 'tenant-a', entity: 'inc-owned', action: 'INCIDENT_CREATED', timestamp: '2026-12-25T09:01:00Z' },
        ],
        response_actions: [
          { id: 'r1', owner_id: 'tenant-a', target: '198.51.100.42', action_type: 'BLOCK_IP', status: 'PENDING', timestamp: '2026-12-25T09:02:00Z' },
        ],
      };
      const b: any = {
        select: () => b,
        eq: (c: string, v: any) => {
          filters.push((r) => r?.[c] === v);
          return b;
        },
        in: (c: string, vals: any[]) => {
          filters.push((r) => vals.includes(r?.[c]));
          return b;
        },
        or: () => b,
        order: () => b,
        limit: () => b,
        maybeSingle: () => Promise.resolve({ data: (rowsByTable[table] || []).filter((r) => filters.every((f) => f(r)))[0] ?? null, error: null }),
        then: (res: any) => Promise.resolve({ data: (rowsByTable[table] || []).filter((r) => filters.every((f) => f(r))), error: null }).then(res),
      };
      return b;
    },
  };

  const app = express();
  app.use((req: any, _res, next) => {
    req.actor = { userId: 'tenant-a', email: 'a@sec.io', role: 'ANALYST' };
    next();
  });
  app.use(
    '/api',
    createDetectionRouter({
      supabaseServer: mockSupabase as any,
      requireApiAuth: false,
      memoryResponseActions: [],
      llmGateway: {} as any,
    })
  );

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const okRes: any = await (await fetch(`${baseUrl}/api/incidents/inc-owned/timeline`)).json();
    assert.equal(okRes.incident_id, 'inc-owned');
    assert.deepEqual(
      okRes.timeline.map((t: any) => t.kind),
      ['ALERT', 'DECISION', 'ACTION']
    );

    const missingRes = await fetch(`${baseUrl}/api/incidents/inc-other/timeline`);
    assert.equal(missingRes.status, 404);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
