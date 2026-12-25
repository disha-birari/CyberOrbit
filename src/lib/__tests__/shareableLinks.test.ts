import test from 'node:test';
import assert from 'node:assert/strict';
import { buildShareableUrl, parseShareableLocation } from '../shareableLinks';

test('buildShareableUrl and parseShareableLocation support direct alert and incident deep links', () => {
  const alertUrl = buildShareableUrl('https://soc.example.com', '/', {
    tab: 'alerts',
    alertId: '11111111-1111-4111-8111-111111111111',
  });
  assert.equal(alertUrl, 'https://soc.example.com/?tab=alerts&alertId=11111111-1111-4111-8111-111111111111');

  const parsedAlert = parseShareableLocation('?alertId=11111111-1111-4111-8111-111111111111');
  assert.equal(parsedAlert.tab, 'alerts');
  assert.equal(parsedAlert.alertId, '11111111-1111-4111-8111-111111111111');
  assert.equal(parsedAlert.incidentId, null);

  const incidentUrl = buildShareableUrl('https://soc.example.com', '/app', {
    tab: 'incidents',
    incidentId: '22222222-2222-4222-8222-222222222222',
  });
  assert.equal(incidentUrl, 'https://soc.example.com/app?tab=incidents&incidentId=22222222-2222-4222-8222-222222222222');

  const parsedIncident = parseShareableLocation('?incidentId=22222222-2222-4222-8222-222222222222');
  assert.equal(parsedIncident.tab, 'incidents');
  assert.equal(parsedIncident.incidentId, '22222222-2222-4222-8222-222222222222');
  assert.equal(parsedIncident.alertId, null);
});
