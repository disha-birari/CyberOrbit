-- Migration 014: Event Deduplication (event_hash) & Protected Assets ("Never-Block" List)
-- Supports Milestone 1.2 (Event Dedupe) and Milestone 1.4 (Protected Assets)

ALTER TABLE public.network_events
  ADD COLUMN IF NOT EXISTS event_hash TEXT;

ALTER TABLE public.alerts
  ADD COLUMN IF NOT EXISTS event_hash TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_network_events_owner_event_hash
  ON public.network_events (owner_id, event_hash)
  WHERE event_hash IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_owner_event_hash
  ON public.alerts (owner_id, event_hash)
  WHERE event_hash IS NOT NULL;

CREATE TABLE IF NOT EXISTS public.protected_assets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID REFERENCES public.organizations(id) ON DELETE CASCADE,
  owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  cidr TEXT NOT NULL,
  label TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT 'Critical infrastructure protected from automated containment',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_protected_assets_owner_org
  ON public.protected_assets (owner_id, org_id);

ALTER TABLE public.protected_assets ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "protected_assets_tenant_select" ON public.protected_assets;
CREATE POLICY "protected_assets_tenant_select"
  ON public.protected_assets FOR SELECT
  USING (
    owner_id = auth.uid()
    OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()))
  );

DROP POLICY IF EXISTS "protected_assets_tenant_write" ON public.protected_assets;
CREATE POLICY "protected_assets_tenant_write"
  ON public.protected_assets FOR ALL
  USING (
    owner_id = auth.uid()
    OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()))
  )
  WITH CHECK (
    owner_id = auth.uid()
    OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()))
  );
