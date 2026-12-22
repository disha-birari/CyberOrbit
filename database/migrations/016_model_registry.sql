-- Milestone 3.3: Model Registry, Shadow Scoring & Promotion Gate
-- Run via Supabase SQL editor or psql

CREATE TABLE IF NOT EXISTS public.model_registry (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID REFERENCES public.organizations(id) ON DELETE CASCADE,
  owner_id UUID,
  version TEXT NOT NULL,
  model_type TEXT NOT NULL DEFAULT 'calibrated_stack',
  status TEXT NOT NULL DEFAULT 'shadow'
    CHECK (status IN ('shadow', 'active', 'archived', 'rejected')),
  metrics_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  threshold DOUBLE PRECISION NOT NULL DEFAULT 0.5,
  artifact_path TEXT,
  gate_reason TEXT,
  promoted_by TEXT,
  promoted_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_model_registry_status_created
  ON public.model_registry(status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_model_registry_org_status
  ON public.model_registry(org_id, status);

ALTER TABLE public.model_registry ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "model_registry_tenant_read" ON public.model_registry;
CREATE POLICY "model_registry_tenant_read" ON public.model_registry
  FOR SELECT USING (
    auth.role() = 'service_role'
    OR (org_id IS NOT NULL AND org_id IN (
      SELECT org_id FROM public.organization_members WHERE user_id = auth.uid()
    ))
    OR (owner_id IS NOT NULL AND owner_id = auth.uid())
  );

DROP POLICY IF EXISTS "model_registry_tenant_write" ON public.model_registry;
CREATE POLICY "model_registry_tenant_write" ON public.model_registry
  FOR ALL USING (
    auth.role() = 'service_role'
    OR (owner_id IS NOT NULL AND owner_id = auth.uid())
  )
  WITH CHECK (
    auth.role() = 'service_role'
    OR (owner_id IS NOT NULL AND owner_id = auth.uid())
  );
