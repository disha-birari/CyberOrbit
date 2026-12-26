import test from 'node:test';
import assert from 'node:assert/strict';
import { getMitreTechniqueMeta, getMitreTechniqueUrl, resolveAlertMitreMappings } from '../mitreAttack';

test('MITRE ATT&CK catalog maps official IDs, names, tactics, and URLs', () => {
  const t1046 = getMitreTechniqueMeta('T1046');
  assert.equal(t1046?.technique_name, 'Network Service Discovery');
  assert.equal(t1046?.tactic, 'Discovery');
  assert.equal(getMitreTechniqueUrl('T1071.004'), 'https://attack.mitre.org/techniques/T1071/004/');

  const multi = resolveAlertMitreMappings({ rule_id: 'BEHAV-EXFIL-ALT-001' });
  assert.deepEqual(
    multi.map((m) => m.technique_id),
    ['T1048', 'T1071.004']
  );

  // Never maps from alert name/title alone
  const none = resolveAlertMitreMappings({ attackVector: 'Suspicious Port Scan Activity' });
  assert.equal(none.length, 0);
});
