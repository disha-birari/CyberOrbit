import test from 'node:test';
import assert from 'node:assert/strict';
import { raiseForAsset } from '../../../server/lib/assetPriority';

test('raiseForAsset matches CIDR subnets and prefers highest-importance asset', () => {
  const assets = [
    { ip: '10.20.0.0/16', hostname: 'corp-lan', importance: 'low' },
    { ip: '10.20.30.0/24', hostname: 'prod-db-subnet', importance: 'critical' },
  ];

  const boosted = raiseForAsset(
    { severity: 'MEDIUM', dest_ip: '10.20.30.44' },
    assets,
  );
  assert.equal(boosted.severity, 'HIGH');
  assert.equal(boosted.asset, 'prod-db-subnet');
  assert.equal(boosted.asset_importance, 'critical');

  const unboosted = raiseForAsset(
    { severity: 'LOW', source_ip: '10.20.99.5' },
    assets,
  );
  assert.equal(unboosted.severity, 'LOW');
  assert.equal(unboosted.asset, 'corp-lan');
  assert.equal(unboosted.asset_importance, 'low');
});
