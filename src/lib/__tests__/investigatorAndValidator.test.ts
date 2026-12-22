import test from 'node:test';
import assert from 'node:assert/strict';
import { LlmGateway } from '../../../server/llm/gateway';
import { runGroundedInvestigation } from '../../../server/llm/investigator';
import { validateClaims, type EvidenceRow } from '../../../server/llm/validator';

const SAMPLE_EVIDENCE: EvidenceRow[] = [
  {
    id: 'al-100',
    owner_id: 'tenant-a',
    source_ip: '203.0.113.44',
    destination_ip: '10.0.0.15',
    ip: '203.0.113.44',
    destination_port: 22,
    protocol: 'TCP',
    severity: 'HIGH',
    event: 'SSH Brute Force',
  },
  {
    id: 'ev-200',
    owner_id: 'tenant-a',
    source_ip: '203.0.113.44',
    destination_ip: '10.0.0.15',
    destination_port: 22,
    protocol: 'TCP',
  },
  {
    id: 'ev-other-tenant',
    owner_id: 'tenant-b',
    source_ip: '198.51.100.88',
    destination_ip: '10.0.9.9',
    destination_port: 443,
    protocol: 'TCP',
  },
];

test('1. validateClaims verifies matching tenant-scoped claims and rejects cross-tenant or fabricated values', () => {
  const res = validateClaims(
    [
      {
        text: 'SSH brute force from 203.0.113.44 on port 22',
        eventIds: ['al-100', 'ev-200'],
        referencedIp: '203.0.113.44',
        referencedPort: 22,
        referencedProtocol: 'TCP',
      },
      {
        text: 'Cross-tenant event leak attempt',
        eventIds: ['ev-other-tenant'],
        referencedIp: '198.51.100.88',
      },
      {
        text: 'Fabricated IP claim on real event',
        eventIds: ['ev-200'],
        referencedIp: '99.99.99.99',
      },
      {
        text: 'Fabricated event ID',
        eventIds: ['ev-nonexistent'],
      },
    ],
    SAMPLE_EVIDENCE,
    'tenant-a'
  );

  assert.equal(res.verifiedClaims.length, 1);
  assert.equal(res.unverifiedClaims.length, 3);
  assert.equal(res.verificationRate, 0.25);
  assert.match(res.unverifiedClaims[0].reason, /Unresolved or cross-tenant/i);
  assert.match(res.unverifiedClaims[1].reason, /Referenced IP '99\.99\.99\.99' is not supported/i);
  assert.match(res.unverifiedClaims[2].reason, /Unresolved or cross-tenant/i);
});

test('2. runGroundedInvestigation catches LLM-fabricated IP and nonexistent eventId', async () => {
  const temptingAi = {
    models: {
      async generateContent() {
        return {
          text: JSON.stringify({
            verdict: 'ESCALATE',
            confidence: 0.91,
            summary: 'SSH attack with one real claim and one fabricated claim.',
            claims: [
              {
                text: 'Observed SSH brute force from 203.0.113.44',
                eventIds: ['al-100'],
                referencedIp: '203.0.113.44',
                referencedPort: 22,
              },
              {
                text: 'Fabricated pivot from 1.2.3.4',
                eventIds: ['al-100'],
                referencedIp: '1.2.3.4',
              },
              {
                text: 'Hallucinated event reference',
                eventIds: ['ev-hallucinated-999'],
              },
            ],
          }),
        };
      },
    },
  };

  const gw = new LlmGateway({ aiClient: temptingAi });
  const result = await runGroundedInvestigation({
    alert: {
      id: 'al-100',
      ip: '203.0.113.44',
      dest_ip: '10.0.0.15',
      destination_port: 22,
      protocol: 'TCP',
      severity: 'HIGH',
      event: 'SSH Brute Force',
      asset: 'auth-gateway-01',
    },
    tenantId: 'tenant-a',
    supabaseClient: null,
    gateway: gw,
  });

  assert.equal(result.verdict, 'ESCALATE');
  assert.equal(result.verified_claims.length, 1);
  assert.equal(result.unverified_claims.length, 2);
  assert.equal(result.verification_rate, 0.3333);
  assert.equal(result.asset_criticality, 'CRITICAL');
});

test('3. runGroundedInvestigation offline fallback produces 100% verified claims', async () => {
  const gw = new LlmGateway({ aiClient: null });
  const result = await runGroundedInvestigation({
    alert: {
      id: 'al-offline-1',
      ip: '185.220.101.5',
      protocol: 'TCP',
      severity: 'CRITICAL',
      event: 'C2 Beacon',
      asset: 'db-cluster-primary',
    },
    tenantId: 'tenant-a',
    supabaseClient: null,
    gateway: gw,
  });

  assert.equal(result.degraded, true);
  assert.equal(result.verdict, 'ESCALATE');
  assert.equal(result.verification_rate, 1);
  assert.equal(result.unverified_claims.length, 0);
});
