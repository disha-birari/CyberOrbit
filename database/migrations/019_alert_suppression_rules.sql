-- Migration 019: Alert Suppression Rules (Mute known harmless alerts with reason & expiry)

CREATE TABLE IF NOT EXISTS public.alert_suppression_rules (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID REFERENCES public.organizations(id) ON DELETE CASCADE,
  owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  rule_id TEXT,
  source_ip TEXT,
  asset TEXT,
  reason TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  created_by TEXT NOT NULL DEFAULT 'analyst',
  is_active BOOLEAN NOT NULL DEFAULT true,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_suppression_rules_tenant_expiry
  ON public.alert_suppression_rules (owner_id, org_id, is_active, expires_at);

ALTER TABLE public.alert_suppression_rules ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "suppression_rules_tenant_select" ON public.alert_suppression_rules;
CREATE POLICY "suppression_rules_tenant_select"
  ON public.alert_suppression_rules FOR SELECT
  USING (
    auth.role() = 'service_role'
    OR owner_id = auth.uid()
    OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()))
  );

DROP POLICY IF EXISTS "suppression_rules_tenant_write" ON public.alert_suppression_rules;
CREATE POLICY "suppression_rules_tenant_write"
  ON public.alert_suppression_rules FOR ALL
  USING (
    auth.role() = 'service_role'
    OR owner_id = auth.uid()
    OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()))
  )
  WITH CHECK (
    auth.role() = 'service_role'
    OR owner_id = auth.uid()
    OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()))
  );
