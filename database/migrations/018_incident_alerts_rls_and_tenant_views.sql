-- Migration 018: Complete RLS on incident_alerts & tenants compatibility view
-- Ensures 100% RLS coverage across all tenant-scoped tables and exposes public.tenants

ALTER TABLE public.incident_alerts ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "incident_alerts_tenant_select" ON public.incident_alerts;
CREATE POLICY "incident_alerts_tenant_select"
  ON public.incident_alerts FOR SELECT
  USING (
    auth.role() = 'service_role'
    OR EXISTS (
      SELECT 1 FROM public.incidents i
      WHERE i.id::text = incident_alerts.incident_id
        AND (
          i.owner_id = auth.uid()
          OR (i.org_id IS NOT NULL AND i.org_id IN (SELECT public.user_org_ids()))
        )
    )
  );

DROP POLICY IF EXISTS "incident_alerts_tenant_write" ON public.incident_alerts;
CREATE POLICY "incident_alerts_tenant_write"
  ON public.incident_alerts FOR ALL
  USING (
    auth.role() = 'service_role'
    OR EXISTS (
      SELECT 1 FROM public.incidents i
      WHERE i.id::text = incident_alerts.incident_id
        AND (
          i.owner_id = auth.uid()
          OR (i.org_id IS NOT NULL AND i.org_id IN (SELECT public.user_org_ids()))
        )
    )
  )
  WITH CHECK (
    auth.role() = 'service_role'
    OR EXISTS (
      SELECT 1 FROM public.incidents i
      WHERE i.id::text = incident_alerts.incident_id
        AND (
          i.owner_id = auth.uid()
          OR (i.org_id IS NOT NULL AND i.org_id IN (SELECT public.user_org_ids()))
        )
    )
  );

-- Compatibility view mapping public.tenants -> public.organizations
CREATE OR REPLACE VIEW public.tenants AS
SELECT id, name, slug, created_by, created_at
FROM public.organizations;
