-- Migration 034: Enforce strict cross-tenant isolation on audit_logs SELECT.
-- Uses a RESTRICTIVE policy so even any legacy permissive dashboard policy
-- cannot allow one team/user to read another team's audit_logs rows.

ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Public select access for audit_logs" ON public.audit_logs;
DROP POLICY IF EXISTS "audit_logs_select_isolation" ON public.audit_logs;

CREATE POLICY "audit_logs_select_isolation" ON public.audit_logs
  AS RESTRICTIVE
  FOR SELECT
  TO authenticated
  USING (
    auth.role() = 'service_role'
    OR (
      org_id IS NOT NULL
      AND org_id IN (SELECT public.user_org_ids())
    )
    OR (
      org_id IS NULL
      AND owner_id = auth.uid()
    )
  );
