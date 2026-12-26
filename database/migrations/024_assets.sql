-- 024_assets.sql
-- Team-scoped asset inventory with importance levels for alert priority boosting.

CREATE TABLE IF NOT EXISTS public.assets (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NULL,
  owner_id UUID NULL,
  ip TEXT NOT NULL,
  hostname TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL DEFAULT '',
  importance TEXT NOT NULL DEFAULT 'normal'
    CHECK (importance IN ('critical', 'high', 'normal', 'low')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_assets_org_ip ON public.assets (org_id, ip);
CREATE INDEX IF NOT EXISTS idx_assets_owner_ip ON public.assets (owner_id, ip);

ALTER TABLE public.assets ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS assets_read ON public.assets;
CREATE POLICY assets_read ON public.assets
  FOR SELECT
  USING (
    owner_id = auth.uid()
    OR (
      org_id IS NOT NULL
      AND org_id IN (
        SELECT om.org_id
        FROM public.organization_members om
        WHERE om.user_id = auth.uid()
      )
    )
  );

DROP POLICY IF EXISTS assets_write ON public.assets;
CREATE POLICY assets_write ON public.assets
  FOR ALL
  USING (
    owner_id = auth.uid()
    OR (
      org_id IS NOT NULL
      AND org_id IN (
        SELECT om.org_id
        FROM public.organization_members om
        WHERE om.user_id = auth.uid()
      )
    )
  )
  WITH CHECK (
    owner_id = auth.uid()
    OR (
      org_id IS NOT NULL
      AND org_id IN (
        SELECT om.org_id
        FROM public.organization_members om
        WHERE om.user_id = auth.uid()
      )
    )
  );

NOTIFY pgrst, 'reload schema';
