import test from 'node:test';
import assert from 'node:assert/strict';
import { aggregateEntityDossier } from '../entityDossier';

test('aggregateEntityDossier builds reverse-chronological unified timeline', () => {
  const dossier = aggregateEntityDossier({
    target: '198.51.100.42',
    events: [
      {
        id: 'ev-1',
        timestamp: '2026-12-22T10:00:00Z',
        source_ip: '198.51.100.42',
        destination_ip: '10.0.0.5',
        source_port: 54321,
        destination_port: 22,
        protocol: 'TCP',
        duration: 1.2,
        bytes_in: 120,
        bytes_out: 40,
        packets_in: 2,
        packets_out: 1,
        application: 'ssh',
        event_type: 'ssh_attempt',
        source: 'zeek',
        raw_event: {},
        created_at: '2026-12-22T10:00:00Z',
      },
    ],
    alerts: [
      {
        id: 'al-1',
        severity: 'HIGH',
        event: 'SSH Brute Force',
        ip: '198.51.100.42',
        destIp: '10.0.0.5',
        asset: 'bastion-01',
        timestamp: '2026-12-22T10:01:00Z',
        detectedAt: '2026-12-22T10:01:00Z',
        status: 'UNREVIEWED',
        confidence: 91,
        payloadSnippet: 'Failed password for root',
        geoOrigin: 'Unknown',
      },
    ],
    threatIndicators: [],
    responseActions: [
      {
        id: 'act-1',
        action: 'BLOCK_IP',
        target: '198.51.100.42',
        status: 'PENDING',
        timestamp: '2026-12-22T10:02:00Z',
        reason: 'SSH brute force containment',
      },
    ],
  });

  assert.equal(dossier.timeline.length, 3);
  assert.equal(dossier.timeline[0].kind, 'ACTION');
  assert.equal(dossier.timeline[1].kind, 'ALERT');
  assert.equal(dossier.timeline[2].kind, 'EVENT');
  assert.equal(dossier.flowCount, 1);
  assert.equal(dossier.bytesIn, 120);
});
