import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import { LlmGateway } from '../../../server/llm/gateway';
import { runEvidenceGroundedCopilot } from '../../../server/llm/copilotGrounded';

process.env.CYBERORBIT_NO_AUTOSTART = 'true';
process.env.SUPABASE_URL = '';
process.env.SUPABASE_SERVICE_ROLE_KEY = '';
process.env.VITE_SUPABASE_URL = '';
process.env.VITE_SUPABASE_ANON_KEY = '';

test('1. runEvidenceGroundedCopilot refuses free-form chat when tenant evidence store is empty', async () => {
  const gw = new LlmGateway({ aiClient: null });
  const res = await runEvidenceGroundedCopilot({
    message: 'Tell me a joke or guess if my network is safe',
    tenantId: 'tenant-empty',
    supabaseClient: null,
    gateway: gw,
    context: {},
  });

  assert.equal(res.grounded, true);
  assert.equal(res.insufficient_evidence, true);
  assert.deepEqual(res.cited_event_ids, []);
  assert.match(res.reply, /Insufficient tenant evidence/i);
});

test('2. runEvidenceGroundedCopilot cites verified tenant eventIds and rejects fabricated/cross-tenant IDs', async () => {
  const mockAi = {
    models: {
      async generateContent() {
        return {
          text: JSON.stringify({
            answer: 'SSH brute force detected against auth-gw-01.',
            claims: [
              {
                text: 'SSH brute force from 203.0.113.10',
                eventIds: ['al-tenant-1'],
                referencedIp: '203.0.113.10',
              },
              {
                text: 'Cross-tenant or fabricated event',
                eventIds: ['ev-other-tenant-999'],
              },
            ],
          }),
        };
      },
    },
  };

  const gw = new LlmGateway({ aiClient: mockAi });
  const res = await runEvidenceGroundedCopilot({
    message: 'What is the priority incident?',
    tenantId: 'tenant-a',
    supabaseClient: null,
    gateway: gw,
    context: {
      evidenceRows: [
        {
          id: 'al-tenant-1',
          owner_id: 'tenant-a',
          source_ip: '203.0.113.10',
          destination_port: 22,
          protocol: 'TCP',
          severity: 'CRITICAL',
          event: 'SSH Brute Force',
        },
        {
          id: 'ev-other-tenant-999',
          owner_id: 'tenant-b',
          source_ip: '198.51.100.88',
          protocol: 'TCP',
        },
      ],
    },
  });

  assert.equal(res.grounded, true);
  assert.equal(res.insufficient_evidence, false);
  assert.deepEqual(res.cited_event_ids, ['al-tenant-1']);
  assert.equal(res.verified_claims.length, 1);
  assert.equal(res.unverified_claims.length, 1);
  assert.match(res.reply, /al-tenant-1/);
});

test('3. POST /api/copilot returns insufficient_evidence when empty and cites eventIds when evidence exists', async () => {
  const { createApiApp } = await import('../../../server');
  const prevAuth = process.env.REQUIRE_API_AUTH;
  const prevKey = process.env.GEMINI_API_KEY;
  process.env.REQUIRE_API_AUTH = 'false';
  process.env.GEMINI_API_KEY = '';

  const app = createApiApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const emptyRes = await fetch(`${baseUrl}/api/copilot`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: 'Summarize threats' }),
    });
    assert.equal(emptyRes.status, 200);
    const emptyBody = await emptyRes.json();
    assert.equal(emptyBody.grounded, true);
    assert.equal(emptyBody.insufficient_evidence, true);
    assert.deepEqual(emptyBody.cited_event_ids, []);

    const citedRes = await fetch(`${baseUrl}/api/copilot`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        message: 'Summarize priority threat',
        context: {
          topAlerts: [
            {
              id: 'al-cite-77',
              ip: '203.0.113.77',
              severity: 'CRITICAL',
              event: 'SQL Injection',
            },
          ],
        },
      }),
    });
    assert.equal(citedRes.status, 200);
    const citedBody = await citedRes.json();
    assert.equal(citedBody.grounded, true);
    assert.equal(citedBody.insufficient_evidence, false);
    assert.deepEqual(citedBody.cited_event_ids, ['al-cite-77']);
    assert.match(citedBody.reply, /al-cite-77/);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    if (prevAuth === undefined) delete process.env.REQUIRE_API_AUTH;
    else process.env.REQUIRE_API_AUTH = prevAuth;
    if (prevKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = prevKey;
  }
});

test('4. LlmGateway isolates cache by tenantId/sendRawIdentifiers and ignores spoofed context evidence when DB is configured', async () => {
  const { z } = await import('zod');
  const { gatherTenantCopilotEvidence } = await import('../../../server/llm/copilotGrounded');

  let calls = 0;
  const mockAi = {
    models: {
      async generateContent() {
        calls += 1;
        return { text: JSON.stringify({ call: calls }) };
      },
    },
  };
  const gw = new LlmGateway({ aiClient: mockAi });
  const schema = z.object({ call: z.number() });

  const a1 = await gw.generateStructured({
    task: 'triage',
    instruction: 'Same prompt',
    schema,
    fallback: () => ({ call: 0 }),
    tenantId: 'tenant-a',
    sendRawIdentifiers: false,
  });
  const b1 = await gw.generateStructured({
    task: 'triage',
    instruction: 'Same prompt',
    schema,
    fallback: () => ({ call: 0 }),
    tenantId: 'tenant-b',
    sendRawIdentifiers: false,
  });
  const aRaw = await gw.generateStructured({
    task: 'triage',
    instruction: 'Same prompt',
    schema,
    fallback: () => ({ call: 0 }),
    tenantId: 'tenant-a',
    sendRawIdentifiers: true,
  });

  assert.equal(a1.cached, false);
  assert.equal(b1.cached, false, 'tenant-b must not receive tenant-a cached LLM output');
  assert.equal(aRaw.cached, false, 'raw and redacted requests must not share cache entries');
  assert.equal(calls, 3);

  const fakeSb: any = {
    from: () => {
      const q: any = {
        select: () => q,
        order: () => q,
        limit: () => q,
        eq: () => q,
        or: () => q,
        then: (resolve: any) => resolve({ data: [], error: null }),
      };
      return q;
    },
  };
  const evidence = await gatherTenantCopilotEvidence({
    tenantId: 'tenant-a',
    supabaseClient: fakeSb,
    context: {
      evidenceRows: [{ id: 'spoofed-id-1', ip: '198.51.100.99', event: 'Fake alert' }],
    },
  });
  assert.deepEqual(evidence, []);
});
