import { EventEmitter } from 'node:events';

/** In-memory fan-out for live (SSE) alerts. Team filtering happens per subscriber. */
export function createAlertStream() {
  const alertStreamEmitter = new EventEmitter();
  alertStreamEmitter.setMaxListeners(100);
  const recentStreamAlerts: any[] = [];
  const seenStreamAlertIds = new Set<string>();

  function publishStreamAlerts(rows: any[]) {
    for (const row of rows) {
      if (!row || typeof row !== 'object') continue;
      const key = String(row.id || '');
      if (key && seenStreamAlertIds.has(key)) {
        continue;
      }
      if (key) {
        seenStreamAlertIds.add(key);
        if (seenStreamAlertIds.size > 500) {
          const oldest = seenStreamAlertIds.values().next().value;
          if (oldest) seenStreamAlertIds.delete(oldest);
        }
      }
      recentStreamAlerts.unshift(row);
      if (recentStreamAlerts.length > 50) recentStreamAlerts.pop();
      alertStreamEmitter.emit('alert', row);
    }
  }

  return { alertStreamEmitter, recentStreamAlerts, publishStreamAlerts };
}
