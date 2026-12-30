import type { NavigationTab } from '../types';

export interface ShareableLocationParams {
  tab: NavigationTab | null;
  alertId: string | null;
  incidentId: string | null;
}

const VALID_TABS: NavigationTab[] = [
  'overview',
  'incidents',
  'traffic',
  'threats',
  'alerts',
  'rules',
  'replay',
  'reports',
  'audit',
  'sensors',
  'assets',
  'mlops',
];

export function parseShareableLocation(search: string): ShareableLocationParams {
  const params = new URLSearchParams(search || '');
  const rawAlertId = params.get('alertId')?.trim() || null;
  const rawIncidentId = params.get('incidentId')?.trim() || null;
  const rawTab = params.get('tab')?.trim() as NavigationTab | undefined;

  let tab: NavigationTab | null = rawTab && VALID_TABS.includes(rawTab) ? rawTab : null;
  if (!tab && rawAlertId) tab = 'alerts';
  if (!tab && rawIncidentId) tab = 'incidents';

  return {
    tab,
    alertId: rawAlertId,
    incidentId: rawIncidentId,
  };
}

export function buildShareableUrl(
  origin: string,
  pathname: string,
  opts: { tab?: NavigationTab; alertId?: string | null; incidentId?: string | null }
): string {
  const params = new URLSearchParams();
  if (opts.tab) params.set('tab', opts.tab);
  if (opts.alertId) params.set('alertId', opts.alertId);
  if (opts.incidentId) params.set('incidentId', opts.incidentId);
  const qs = params.toString();
  const base = `${origin.replace(/\/$/, '')}${pathname || '/'}`;
  return qs ? `${base}?${qs}` : base;
}

export function syncUrlQuery(opts: {
  tab?: NavigationTab;
  alertId?: string | null;
  incidentId?: string | null;
}): void {
  if (typeof window === 'undefined' || !window.history?.replaceState) return;
  const nextUrl = buildShareableUrl(window.location.origin, window.location.pathname, opts);
  window.history.replaceState(null, '', nextUrl);
}
