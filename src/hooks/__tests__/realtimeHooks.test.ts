import test from 'node:test';
import assert from 'node:assert/strict';
import React from 'react';
import {
  RealtimeTableController,
  RealtimePayload,
  RealtimeChannelLike,
  SupabaseClientLike,
} from '../../lib/realtimeStream';
import {
  normalizeAlertRecord,
  useRealtimeAlerts,
} from '../useRealtimeAlerts';
import {
  normalizeIncidentRecord,
  normalizeNotificationRecord,
  useRealtimeIncidents,
} from '../useRealtimeIncidents';
import { useRealtimeNetworkEvents } from '../useRealtimeNetworkEvents';
import { normalizeSecurityRule, useRealtimeRules } from '../useRealtimeRules';

interface RecordedQuery {
  table: string;
  selectOpts?: unknown;
  filters: Array<{ op: string; args: unknown[] }>;
  order?: { col: string; ascending: boolean };
  range?: [number, number];
  limit?: number;
}

interface MockChannelHandle {
  name: string;
  subscriptions: Array<{
    event: string;
    table: string;
    callback: (payload: RealtimePayload<any>) => void;
  }>;
  statusCallbacks: Array<(status: string, err?: Error) => void>;
  emitStatus: (status: string, err?: Error) => void;
  emitChange: (eventType: 'INSERT' | 'UPDATE' | 'DELETE', table: string, row: Record<string, any>) => void;
}

function createMockSupabase(options?: {
  onSelect?: (query: RecordedQuery) => Promise<{ data: any[] | null; error: any; count?: number | null }>;
  onUpdate?: (table: string, values: any, eqArgs: [string, any]) => Promise<{ data: any[] | null; error: any }>;
}) {
  const queries: RecordedQuery[] = [];
  const channels: MockChannelHandle[] = [];
  const removedChannels: string[] = [];
  const authListeners: Array<(event: string, session: unknown) => void> = [];

  const client: SupabaseClientLike = {
    from(table: string) {
      return {
        select(_columns = '*', selectOpts?: unknown) {
          const rec: RecordedQuery = { table, selectOpts, filters: [] };
          const builder: any = {
            eq(col: string, val: unknown) {
              rec.filters.push({ op: 'eq', args: [col, val] });
              return builder;
            },
            or(expr: string) {
              rec.filters.push({ op: 'or', args: [expr] });
              return builder;
            },
            gte(col: string, val: unknown) {
              rec.filters.push({ op: 'gte', args: [col, val] });
              return builder;
            },
            order(col: string, opts?: { ascending?: boolean }) {
              rec.order = { col, ascending: Boolean(opts?.ascending) };
              return builder;
            },
            range(from: number, to: number) {
              rec.range = [from, to];
              return builder;
            },
            limit(n: number) {
              rec.limit = n;
              return builder;
            },
            then(resolve: any, reject: any) {
              queries.push(rec);
              const exec = options?.onSelect
                ? options.onSelect(rec)
                : Promise.resolve({ data: [], error: null, count: 0 });
              return exec.then(resolve, reject);
            },
          };
          return builder;
        },
        update(values: any) {
          let eqArgs: [string, any] = ['id', null];
          const builder: any = {
            eq(col: string, val: unknown) {
              eqArgs = [col, val];
              return builder;
            },
            select() {
              return builder;
            },
            then(resolve: any, reject: any) {
              const exec = options?.onUpdate
                ? options.onUpdate(table, values, eqArgs)
                : Promise.resolve({ data: [{ id: eqArgs[1], ...values }], error: null });
              return exec.then(resolve, reject);
            },
          };
          return builder;
        },
      };
    },
    channel(name: string) {
      const handle: MockChannelHandle = {
        name,
        subscriptions: [],
        statusCallbacks: [],
        emitStatus(status: string, err?: Error) {
          for (const cb of [...handle.statusCallbacks]) {
            cb(status, err);
          }
        },
        emitChange(eventType, table, row) {
          for (const sub of handle.subscriptions) {
            if ((sub.event === eventType || sub.event === '*') && sub.table === table) {
              sub.callback({
                eventType,
                new: eventType === 'DELETE' ? {} : row,
                old: eventType === 'DELETE' ? row : {},
              });
            }
          }
        },
      };

      const ch: RealtimeChannelLike = {
        on(_type, filter, callback) {
          handle.subscriptions.push({
            event: filter.event,
            table: filter.table,
            callback,
          });
          return ch;
        },
        subscribe(callback) {
          if (callback) handle.statusCallbacks.push(callback);
          return ch;
        },
      };

      channels.push(handle);
      return ch;
    },
    removeChannel(channel: RealtimeChannelLike) {
      const idx = channels.findIndex((c) => c.statusCallbacks.length >= 0);
      // Match by order or track count
      removedChannels.push(String(channel ? `removed-${removedChannels.length + 1}` : 'unknown'));
      void idx;
      return Promise.resolve('ok');
    },
    auth: {
      onAuthStateChange(cb) {
        authListeners.push(cb);
        return {
          data: {
            subscription: {
              unsubscribe() {
                const i = authListeners.indexOf(cb);
                if (i >= 0) authListeners.splice(i, 1);
              },
            },
          },
        };
      },
    },
  };

  return { client, queries, channels, removedChannels, authListeners };
}

async function flushMicrotasks(ticks = 5) {
  for (let i = 0; i < ticks; i++) {
    await Promise.resolve();
  }
}

function setupFakeDom() {
  const fakeDoc: any = {
    nodeType: 9,
    documentElement: null,
    activeElement: null,
    createElement: (tag: string) => ({
      tagName: tag.toUpperCase(),
      nodeType: 1,
      ownerDocument: null as any,
      style: {},
      children: [] as any[],
      appendChild(child: any) {
        this.children.push(child);
        return child;
      },
      removeChild(child: any) {
        this.children = this.children.filter((c: any) => c !== child);
      },
      setAttribute() {},
      removeAttribute() {},
      addEventListener() {},
      removeEventListener() {},
    }),
    createTextNode: (text: string) => ({ nodeType: 3, nodeValue: text }),
    createComment: (text: string) => ({ nodeType: 8, nodeValue: text }),
    addEventListener() {},
    removeEventListener() {},
  };
  fakeDoc.documentElement = fakeDoc.createElement('html');

  const fakeWin: any = {
    document: fakeDoc,
    event: undefined,
    HTMLIFrameElement: function HTMLIFrameElement() {},
    addEventListener() {},
    removeEventListener() {},
  };
  fakeDoc.defaultView = fakeWin;

  (globalThis as any).document = fakeDoc;
  (globalThis as any).window = fakeWin;
  (globalThis as any).HTMLIFrameElement = function HTMLIFrameElement() {};
  (globalThis as any).IS_REACT_ACT_ENVIRONMENT = true;

  const container = fakeDoc.createElement('div');
  container.ownerDocument = fakeDoc;

  const cleanup = () => {
    delete (globalThis as any).document;
    delete (globalThis as any).window;
    delete (globalThis as any).HTMLIFrameElement;
  };

  return { container, cleanup };
}

test('1. Bounded newest-first fetch + race condition buffering + duplicate prevention', async () => {
  let resolveFetch!: (val: { data: any[]; error: null; count: number }) => void;
  const mock = createMockSupabase({
    onSelect: () =>
      new Promise((resolve) => {
        resolveFetch = resolve;
      }),
  });

  const controller = new RealtimeTableController({
    client: mock.client,
    table: 'alerts',
    orderBy: 'detected_at',
    resyncColumn: 'detected_at',
    ascending: false,
    page: 1,
    pageSize: 2,
    events: ['INSERT', 'UPDATE'],
    normalize: normalizeAlertRecord,
    getId: (a) => a.id,
    getTimestamp: (a) => a.timestamp,
  });

  controller.start();
  await flushMicrotasks(2);
  assert.equal(controller.getSnapshot().loading, true);
  assert.equal(controller.getSnapshot().connectionState, 'loading');

  // Verify bounded newest-first query and scoped INSERT/UPDATE subscriptions
  assert.equal(mock.queries.length, 1);
  assert.deepEqual(mock.queries[0].order, { col: 'detected_at', ascending: false });
  assert.deepEqual(mock.queries[0].range, [0, 1]);
  assert.deepEqual(
    mock.channels[0].subscriptions.map((s) => s.event),
    ['INSERT', 'UPDATE']
  );

  // Simulate realtime INSERT arriving BEFORE initial query resolves (race condition)
  mock.channels[0].emitStatus('SUBSCRIBED');
  mock.channels[0].emitChange('INSERT', 'alerts', {
    id: 'alt-3',
    severity: 'CRITICAL',
    event: 'Live Surge',
    ip: '203.0.113.10',
    asset: 'edge-api-01',
    detected_at: '2026-10-30T01:03:00Z',
    status: 'UNREVIEWED',
  });

  // Initial fetch resolves with alt-2 and alt-1 AND also overlaps alt-3
  resolveFetch({
    data: [
      {
        id: 'alt-3',
        severity: 'CRITICAL',
        event: 'Live Surge',
        ip: '203.0.113.10',
        asset: 'edge-api-01',
        detected_at: '2026-10-30T01:03:00Z',
        status: 'UNREVIEWED',
      },
      {
        id: 'alt-2',
        severity: 'HIGH',
        event: 'SYN Threshold',
        ip: '198.51.100.2',
        asset: 'gateway-01',
        detected_at: '2026-10-30T01:02:00Z',
        status: 'UNREVIEWED',
      },
    ],
    error: null,
    count: 3,
  });

  await flushMicrotasks();

  // Duplicate alt-3 must appear only once and respect pageSize = 2
  let snap = controller.getSnapshot();
  assert.equal(snap.connectionState, 'connected');
  assert.equal(snap.items.length, 2);
  assert.deepEqual(
    snap.items.map((i) => i.id),
    ['alt-3', 'alt-2']
  );

  // Duplicate INSERT after load must not create duplicates or trigger a table refetch
  mock.channels[0].emitChange('INSERT', 'alerts', {
    id: 'alt-3',
    severity: 'CRITICAL',
    event: 'Live Surge',
    ip: '203.0.113.10',
    asset: 'edge-api-01',
    detected_at: '2026-10-30T01:03:00Z',
    status: 'UNREVIEWED',
  });
  snap = controller.getSnapshot();
  assert.equal(snap.items.length, 2);
  assert.equal(mock.queries.length, 1);

  // Single-row UPDATE updates in place without refetching entire table
  mock.channels[0].emitChange('UPDATE', 'alerts', {
    id: 'alt-2',
    severity: 'HIGH',
    event: 'SYN Threshold',
    ip: '198.51.100.2',
    asset: 'gateway-01',
    detected_at: '2026-10-30T01:02:00Z',
    status: 'MITIGATED',
  });
  snap = controller.getSnapshot();
  assert.equal(snap.items.find((i) => i.id === 'alt-2')?.status, 'MITIGATED');
  assert.equal(mock.queries.length, 1);

  controller.dispose();
});

test('2. Filter and pagination consistency when live INSERT/UPDATE arrive', async () => {
  const mock = createMockSupabase({
    onSelect: async (q) => {
      const isPage2 = q.range?.[0] === 2;
      return {
        data: isPage2
          ? [
              {
                id: 'alt-1',
                severity: 'CRITICAL',
                event: 'Old Critical',
                ip: '10.0.0.1',
                asset: 'db-01',
                detected_at: '2026-10-30T01:00:00Z',
                status: 'UNREVIEWED',
              },
            ]
          : [
              {
                id: 'alt-4',
                severity: 'CRITICAL',
                event: 'Critical 4',
                ip: '10.0.0.4',
                asset: 'db-01',
                detected_at: '2026-10-30T01:04:00Z',
                status: 'UNREVIEWED',
              },
              {
                id: 'alt-3',
                severity: 'CRITICAL',
                event: 'Critical 3',
                ip: '10.0.0.3',
                asset: 'db-01',
                detected_at: '2026-10-30T01:03:00Z',
                status: 'UNREVIEWED',
              },
            ],
        error: null,
        count: 3,
      };
    },
  });

  const controller = new RealtimeTableController({
    client: mock.client,
    table: 'alerts',
    orderBy: 'detected_at',
    resyncColumn: 'detected_at',
    ascending: false,
    page: 1,
    pageSize: 2,
    filters: { severity: 'CRITICAL' as const },
    normalize: normalizeAlertRecord,
    getId: (a) => a.id,
    getTimestamp: (a) => a.timestamp,
    matchesFilter: (item, f) => !f?.severity || item.severity === f.severity,
  });

  controller.start();
  await flushMicrotasks();

  // Non-matching LOW insert must NOT enter a CRITICAL filtered view
  mock.channels[0].emitChange('INSERT', 'alerts', {
    id: 'alt-low',
    severity: 'LOW',
    event: 'Minor Info',
    ip: '10.0.0.9',
    asset: 'web-01',
    detected_at: '2026-10-30T01:05:00Z',
    status: 'UNREVIEWED',
  });
  assert.deepEqual(
    controller.getSnapshot().items.map((i) => i.id),
    ['alt-4', 'alt-3']
  );

  // UPDATE changing alt-4 severity to LOW must remove it from CRITICAL filtered view
  mock.channels[0].emitChange('UPDATE', 'alerts', {
    id: 'alt-4',
    severity: 'LOW',
    event: 'Downgraded',
    ip: '10.0.0.4',
    asset: 'db-01',
    detected_at: '2026-10-30T01:04:00Z',
    status: 'DISMISSED',
  });
  assert.deepEqual(
    controller.getSnapshot().items.map((i) => i.id),
    ['alt-3']
  );

  // Switch to page 2 -> new matching INSERT increments pendingNewCount without corrupting page 2
  controller.updateOptions({ page: 2, pageSize: 2, filters: { severity: 'CRITICAL' } });
  await flushMicrotasks();
  assert.deepEqual(
    controller.getSnapshot().items.map((i) => i.id),
    ['alt-1']
  );

  mock.channels[0].emitChange('INSERT', 'alerts', {
    id: 'alt-6',
    severity: 'CRITICAL',
    event: 'New Critical 6',
    ip: '10.0.0.6',
    asset: 'db-01',
    detected_at: '2026-10-30T01:06:00Z',
    status: 'UNREVIEWED',
  });
  assert.deepEqual(
    controller.getSnapshot().items.map((i) => i.id),
    ['alt-1']
  );
  assert.equal(controller.getSnapshot().pendingNewCount, 1);

  controller.dispose();
});

test('3. Failed queries & offline mode never fall back to dummy data', async () => {
  // Null client -> explicit offline state, 0 items
  const offlineController = new RealtimeTableController({
    client: null,
    table: 'alerts',
    orderBy: 'detected_at',
    normalize: normalizeAlertRecord,
    getId: (a) => a.id,
  });
  offlineController.start();
  assert.equal(offlineController.getSnapshot().connectionState, 'offline');
  assert.equal(offlineController.getSnapshot().offline, true);
  assert.equal(offlineController.getSnapshot().items.length, 0);
  offlineController.dispose();

  // RLS / DB query failure -> explicit error state, 0 items
  const rlsMock = createMockSupabase({
    onSelect: async () => ({
      data: null,
      error: { code: '42501', message: 'permission denied for table alerts' },
    }),
  });
  const errController = new RealtimeTableController({
    client: rlsMock.client,
    table: 'alerts',
    orderBy: 'detected_at',
    normalize: normalizeAlertRecord,
    getId: (a) => a.id,
  });
  errController.start();
  await flushMicrotasks();

  const snap = errController.getSnapshot();
  assert.equal(snap.connectionState, 'error');
  assert.equal(snap.items.length, 0);
  assert.match(snap.error || '', /Access denied by RLS policy/);
  errController.dispose();
});

test('4. Disconnect, stale state, reconnection & bounded resynchronization', async () => {
  let selectCall = 0;
  const mock = createMockSupabase({
    onSelect: async (q) => {
      selectCall += 1;
      if (selectCall === 1) {
        return {
          data: [
            {
              id: 'inc-1',
              title: 'Initial Incident',
              severity: 'HIGH',
              status: 'OPEN',
              created_at: '2026-10-30T01:00:00Z',
              updated_at: '2026-10-30T01:00:00Z',
            },
          ],
          error: null,
          count: 1,
        };
      }
      // Second query must be bounded resync using gte(updated_at, ...) + limit
      const hasGte = q.filters.some((f) => f.op === 'gte' && f.args[0] === 'updated_at');
      assert.equal(hasGte, true);
      assert.equal(q.limit, 10);
      return {
        data: [
          {
            id: 'inc-2',
            title: 'Missed During Disconnect',
            severity: 'CRITICAL',
            status: 'OPEN',
            created_at: '2026-10-30T01:01:00Z',
            updated_at: '2026-10-30T01:01:00Z',
          },
          {
            id: 'inc-1',
            title: 'Initial Incident (Updated)',
            severity: 'HIGH',
            status: 'ACKNOWLEDGED',
            created_at: '2026-10-30T01:00:00Z',
            updated_at: '2026-10-30T01:02:00Z',
          },
        ],
        error: null,
      };
    },
  });

  const controller = new RealtimeTableController({
    client: mock.client,
    table: 'incidents',
    orderBy: 'created_at',
    resyncColumn: 'updated_at',
    ascending: false,
    page: 1,
    pageSize: 10,
    events: ['INSERT', 'UPDATE'],
    reconnectBaseDelayMs: 50000,
    normalize: normalizeIncidentRecord,
    getId: (i) => i.id,
    getTimestamp: (i) => i.updated_at || i.created_at,
  });

  controller.start();
  await flushMicrotasks();
  mock.channels[0].emitStatus('SUBSCRIBED');
  assert.equal(controller.getSnapshot().connectionState, 'connected');
  assert.equal(controller.getSnapshot().stale, false);

  // Simulate Realtime disconnect -> reconnecting + stale
  mock.channels[0].emitStatus('CHANNEL_ERROR', new Error('WebSocket closed'));
  let snap = controller.getSnapshot();
  assert.equal(snap.connectionState, 'reconnecting');
  assert.equal(snap.reconnecting, true);
  assert.equal(snap.stale, true);
  assert.equal(snap.items.length, 1);

  // Simulate reconnect -> bounded resync recovers missed inc-2 and updated inc-1
  mock.channels[0].emitStatus('SUBSCRIBED');
  await flushMicrotasks();

  snap = controller.getSnapshot();
  assert.equal(snap.connectionState, 'connected');
  assert.equal(snap.stale, false);
  assert.equal(snap.error, null);
  assert.equal(snap.items.length, 2);
  assert.equal(snap.items.find((i) => i.id === 'inc-1')?.status, 'ACKNOWLEDGED');
  assert.equal(snap.items.find((i) => i.id === 'inc-2')?.title, 'Missed During Disconnect');

  controller.dispose();
});

test('5. Component unmount cleans up channel and ignores late query resolution', async () => {
  let resolveSlowQuery!: (val: { data: any[]; error: null; count: number }) => void;
  const mock = createMockSupabase({
    onSelect: () =>
      new Promise((resolve) => {
        resolveSlowQuery = resolve;
      }),
  });

  const { container: rootContainer, cleanup } = setupFakeDom();
  try {
    const { createRoot } = await import('react-dom/client');

    let capturedHookState: ReturnType<typeof useRealtimeIncidents> | null = null;

    function TestComponent() {
      capturedHookState = useRealtimeIncidents({
        client: mock.client,
        includeNotifications: true,
        pageSize: 10,
      });
      return React.createElement('div', null, String(capturedHookState.incidents.length));
    }

    const root = createRoot(rootContainer);
    await React.act(async () => {
      root.render(React.createElement(TestComponent));
    });

    // Should create exactly 2 scoped channels: incidents & notifications (INSERT + UPDATE)
    assert.equal(mock.channels.length, 2);
    assert.deepEqual(
      mock.channels.map((c) => c.subscriptions.map((s) => `${s.table}:${s.event}`)),
      [
        ['incidents:INSERT', 'incidents:UPDATE'],
        ['notifications:INSERT', 'notifications:UPDATE'],
      ]
    );

    // Unmount before slow query resolves
    await React.act(async () => {
      root.unmount();
    });

    assert.equal(mock.removedChannels.length, 2);

    // Resolve slow query after unmount -> must not throw or mutate state
    resolveSlowQuery({
      data: [{ id: 'inc-late', title: 'Late', severity: 'LOW', status: 'OPEN' }],
      error: null,
      count: 1,
    });
    await flushMicrotasks();

    assert.equal((capturedHookState as ReturnType<typeof useRealtimeIncidents> | null)?.incidents.length, 0);
  } finally {
    cleanup();
  }
});

test('6. Scoped hooks (LiveTrafficView network_events-only) and RLS write rollback', async () => {
  const mock = createMockSupabase({
    onSelect: async (q) => {
      if (q.table === 'security_rules') {
        return {
          data: [
            {
              id: 'rule-1',
              name: 'SQLi Guard',
              pattern: 'union select',
              action: 'BLOCK',
              status: 'ACTIVE',
              matches_count: 3,
              priority: 1,
            },
          ],
          error: null,
          count: 1,
        };
      }
      return { data: [], error: null, count: 0 };
    },
    onUpdate: async () => ({
      data: null,
      error: { code: '42501', message: 'new row violates row-level security policy' },
    }),
  });

  const { container, cleanup } = setupFakeDom();
  try {
    const { createRoot } = await import('react-dom/client');

    let trafficHook!: ReturnType<typeof useRealtimeNetworkEvents>;
    let rulesHook!: ReturnType<typeof useRealtimeRules>;

    function ScopedTest() {
      trafficHook = useRealtimeNetworkEvents({
        includeEvents: true,
        includeMetrics: false,
        client: mock.client,
      });
      rulesHook = useRealtimeRules({ client: mock.client });
      return React.createElement('div', null, String(rulesHook.rules.length));
    }

    const root = createRoot(container);
    await React.act(async () => {
      root.render(React.createElement(ScopedTest));
    });
    await flushMicrotasks();

    // Verify traffic_metrics was NOT queried or subscribed when includeMetrics=false
    const queriedTables = mock.queries.map((q) => q.table);
    assert.equal(queriedTables.includes('traffic_metrics'), false);
    assert.equal(queriedTables.includes('network_events'), true);
    assert.equal(queriedTables.includes('security_rules'), true);

    // Verify RLS failure on toggleRuleStatus rolls back ACTIVE status and sets error
    assert.equal(rulesHook.rules[0].status, 'ACTIVE');
    let toggleResult!: { ok: boolean; error?: string };
    await React.act(async () => {
      toggleResult = await rulesHook.toggleRuleStatus('rule-1');
    });
    assert.equal(toggleResult.ok, false);
    assert.match(toggleResult.error || '', /Access denied by RLS policy/);
    assert.equal(rulesHook.rules[0].status, 'ACTIVE');
    assert.match(rulesHook.error || '', /Access denied by RLS policy/);
    void trafficHook;

    await React.act(async () => {
      root.unmount();
    });
  } finally {
    cleanup();
  }
});
