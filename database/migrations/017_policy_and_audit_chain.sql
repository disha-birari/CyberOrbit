-- Migration 017: Deterministic Policy Engine, Two-Person Approval, Autonomy Policies & Hash-Chained Audit Logs
-- Supports Milestone 4.4

ALTER TABLE public.audit_logs
  ADD COLUMN IF NOT EXISTS prev_hash TEXT,
  ADD COLUMN IF NOT EXISTS row_hash TEXT;

CREATE OR REPLACE FUNCTION public.prevent_audit_log_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only: UPDATE and DELETE are prohibited';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON public.audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
  BEFORE UPDATE OR DELETE ON public.audit_logs
  FOR EACH ROW
  EXECUTE FUNCTION public.prevent_audit_log_mutation();

ALTER TABLE public.response_actions
  ADD COLUMN IF NOT EXISTS policy_tier TEXT,
  ADD COLUMN IF NOT EXISTS policy_decision JSONB,
  ADD COLUMN IF NOT EXISTS second_approved_by TEXT;

CREATE TABLE IF NOT EXISTS public.autonomy_policies (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID REFERENCES public.organizations(id) ON DELETE CASCADE,
  owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  autonomy_mode TEXT NOT NULL DEFAULT 'approve',
  max_actions_per_hour INTEGER NOT NULL DEFAULT 20,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.autonomy_policies ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "autonomy_policies_tenant_select" ON public.autonomy_policies;
CREATE POLICY "autonomy_policies_tenant_select"
  ON public.autonomy_policies FOR SELECT
  USING (
    owner_id = auth.uid()
    OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()))
  );

DROP POLICY IF EXISTS "autonomy_policies_tenant_write" ON public.autonomy_policies;
CREATE POLICY "autonomy_policies_tenant_write"
  ON public.autonomy_policies FOR ALL
  USING (
    owner_id = auth.uid()
    OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()))
  )
  WITH CHECK (
    owner_id = auth.uid()
    OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()))
  );
