-- Migration 015: Entities, Incident-Alert Join Table & Transparent Priority Scoring
-- Supports Milestone 2.3 (Entity Grouping & Priority Score) and Milestone 5.3 (Entity Timeline)

CREATE TABLE IF NOT EXISTS public.entities (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID REFERENCES public.organizations(id) ON DELETE CASCADE,
  owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  entity_key TEXT NOT NULL,
  entity_type TEXT NOT NULL DEFAULT 'IP',
  criticality DOUBLE PRECISION NOT NULL DEFAULT 1.0,
  risk_score DOUBLE PRECISION NOT NULL DEFAULT 0,
  first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (owner_id, entity_key)
);

CREATE TABLE IF NOT EXISTS public.incident_alerts (
  incident_id TEXT NOT NULL,
  alert_id TEXT NOT NULL,
  kill_chain_stage INTEGER NOT NULL DEFAULT 0,
  added_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (incident_id, alert_id)
);

ALTER TABLE public.incidents
  ADD COLUMN IF NOT EXISTS priority_score DOUBLE PRECISION DEFAULT 0,
  ADD COLUMN IF NOT EXISTS priority_breakdown JSONB DEFAULT '{}'::jsonb;

CREATE INDEX IF NOT EXISTS idx_entities_owner_key ON public.entities (owner_id, entity_key);
CREATE INDEX IF NOT EXISTS idx_incidents_priority ON public.incidents (priority_score DESC, last_seen_at DESC);

ALTER TABLE public.entities ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "entities_tenant_select" ON public.entities;
CREATE POLICY "entities_tenant_select"
  ON public.entities FOR SELECT
  USING (
    owner_id = auth.uid()
    OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()))
  );

DROP POLICY IF EXISTS "entities_tenant_write" ON public.entities;
CREATE POLICY "entities_tenant_write"
  ON public.entities FOR ALL
  USING (
    owner_id = auth.uid()
    OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()))
  )
  WITH CHECK (
    owner_id = auth.uid()
    OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()))
  );
