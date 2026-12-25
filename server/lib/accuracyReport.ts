export interface LabelledEventItem {
  id: string;
  label?: number | boolean;
  source_ip?: string;
  event_type?: string;
  [key: string]: any;
}

export interface AccuracyReport {
  total_events: number;
  attacks_caught: number;
  attacks_missed: number;
  false_alarms: number;
  benign_cleared: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  missed_attacks: Array<{ id: string; source_ip?: string; event_type?: string }>;
  false_alarm_events: Array<{ id: string; source_ip?: string; event_type?: string }>;
}

export function buildAccuracyReport(
  labelledEvents: LabelledEventItem[],
  matchedIds: Set<string>
): AccuracyReport {
  let tp = 0;
  let fp = 0;
  let fn = 0;
  let tn = 0;
  const missedAttacks: Array<{ id: string; source_ip?: string; event_type?: string }> = [];
  const falseAlarmEvents: Array<{ id: string; source_ip?: string; event_type?: string }> = [];

  for (const ev of labelledEvents) {
    const predicted = matchedIds.has(ev.id) ? 1 : 0;
    const actual = Number(ev.label) === 1 || ev.label === true ? 1 : 0;
    if (predicted === 1 && actual === 1) {
      tp += 1;
    } else if (predicted === 1 && actual === 0) {
      fp += 1;
      falseAlarmEvents.push({
        id: String(ev.id),
        source_ip: ev.source_ip ? String(ev.source_ip) : undefined,
        event_type: ev.event_type ? String(ev.event_type) : undefined,
      });
    } else if (predicted === 0 && actual === 1) {
      fn += 1;
      missedAttacks.push({
        id: String(ev.id),
        source_ip: ev.source_ip ? String(ev.source_ip) : undefined,
        event_type: ev.event_type ? String(ev.event_type) : undefined,
      });
    } else {
      tn += 1;
    }
  }

  const total = labelledEvents.length;
  const accuracy = total > 0 ? Number(((tp + tn) / total).toFixed(4)) : 1;
  const precision = tp + fp > 0 ? Number((tp / (tp + fp)).toFixed(4)) : 1;
  const recall = tp + fn > 0 ? Number((tp / (tp + fn)).toFixed(4)) : 1;
  const f1 = precision + recall > 0 ? Number(((2 * precision * recall) / (precision + recall)).toFixed(4)) : 0;

  return {
    total_events: total,
    attacks_caught: tp,
    attacks_missed: fn,
    false_alarms: fp,
    benign_cleared: tn,
    accuracy,
    precision,
    recall,
    f1,
    missed_attacks: missedAttacks,
    false_alarm_events: falseAlarmEvents,
  };
}
