import assert from 'node:assert/strict';
import test from 'node:test';
import {
  consumeSseTicketShared,
  createMemorySharedStore,
  createRedisSharedStore,
  createSharedRateLimiter,
  issueSseTicketShared,
} from '../../../server/lib/redisStore';

function mockRes() {
  const headers: Record<string, string> = {};
  let statusCode = 200;
  let body: any = null;
  return {
    headers,
    get statusCode() { return statusCode; },
    get body() { return body; },
    setHeader: (k: string, v: string) => { headers[k] = v; },
    status: (code: number) => {
      statusCode = code;
      return {
        json: (payload: any) => {
          body = payload;
          return payload;
        },
      };
    },
  };
}

test('1. shared rate limiter enforces combined limit across two server instances', async () => {
  const shared = createMemorySharedStore();
  const instanceA = createSharedRateLimiter({ store: shared, windowMs: 60_000, maxRequests: 2 });
  const instanceB = createSharedRateLimiter({ store: shared, windowMs: 60_000, maxRequests: 2 });

  const req: any = { ip: '203.0.113.10', socket: { remoteAddress: '203.0.113.10' } };

  let nextCalls = 0;
  await instanceA(req, mockRes() as any, () => { nextCalls += 1; });
  await instanceB(req, mockRes() as any, () => { nextCalls += 1; });
  assert.equal(nextCalls, 2);

  const blockedRes = mockRes();
  await instanceA(req, blockedRes as any, () => { nextCalls += 1; });
  assert.equal(nextCalls, 2);
  assert.equal(blockedRes.statusCode, 429);
  assert.equal(blockedRes.headers['X-RateLimit-Remaining'], '0');
});

test('2. SSE ticket issued by instance A is consumed exactly once by instance B', async () => {
  const shared = createMemorySharedStore();
  const actor = { userId: 'u-1', email: 'alice@team.sec', role: 'ANALYST' as const };
  const ticket = await issueSseTicketShared(shared, actor, 30_000);
  assert.ok(ticket.startsWith('sse_'));

  const first = await consumeSseTicketShared(shared, ticket);
  assert.deepEqual(first, actor);

  // Replay attempt fails
  const second = await consumeSseTicketShared(shared, ticket);
  assert.equal(second, null);
});

test('3. shared cache expires entries after TTL and deleteKey removes them', async () => {
  let fakeNow = 1_000;
  const shared = createMemorySharedStore(() => fakeNow);

  await shared.setJson('ti:198.51.100.5', { score: 90 }, 5_000);
  assert.deepEqual(await shared.getJson('ti:198.51.100.5'), { score: 90 });

  fakeNow = 7_000;
  assert.equal(await shared.getJson('ti:198.51.100.5'), null);

  await shared.setJson('ti:198.51.100.6', { score: 50 }, 5_000);
  await shared.deleteKey('ti:198.51.100.6');
  assert.equal(await shared.getJson('ti:198.51.100.6'), null);
});

test('4. createRedisSharedStore falls back gracefully when REDIS_URL is empty', async () => {
  const store = createRedisSharedStore('');
  assert.equal(store.backend, 'memory');
  const res = await store.incrementRateLimit('127.0.0.1', 10_000);
  assert.equal(res.count, 1);
});
