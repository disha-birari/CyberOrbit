-- Migration 028: role checks on direct database writes, pending team invites,
-- and no anonymous reads of AI analyses.

-- Lower of the account role and the role in the row's team (active team if the row has none)
CREATE OR REPLACE FUNCTION public.effective_role_rank(target_org UUID DEFAULT NULL)
RETURNS INT AS $$
  WITH r(name, n) AS (VALUES ('VIEWER', 0), ('ANALYST', 1), ('SOC_LEAD', 2), ('ADMIN', 3)),
  org AS (
    SELECT COALESCE(target_org, (SELECT p.org_id FROM public.user_profiles p
      WHERE p.id = auth.uid() OR p.user_id = auth.uid() LIMIT 1)) AS id
  ),
  acct AS (SELECT COALESCE((SELECT n FROM r WHERE name = public.get_user_role()), 0) AS n)
  SELECT LEAST(acct.n, COALESCE((
    SELECT r.n FROM public.organization_members m JOIN r ON r.name = m.role, org
    WHERE m.org_id = org.id AND m.user_id = auth.uid()), acct.n))
  FROM acct;
$$ LANGUAGE sql SECURITY DEFINER STABLE SET search_path = public;

-- RESTRICTIVE policies are ANDed with the existing ones, so they only take access away
DO $$
DECLARE
  rec RECORD;
  chk TEXT;
BEGIN
  FOR rec IN SELECT * FROM (VALUES
    ('response_actions', 2, 2), ('security_rules', 2, 2), ('soar_playbooks', 2, 2),
    ('protected_assets', 2, 2), ('autonomy_policies', 2, 2), ('report_schedules', 2, 2),
    ('model_registry', 2, 2), ('alerts', 1, 2), ('incidents', 1, 1),
    ('incident_alerts', 1, 1), ('incident_evidence', 1, 1), ('network_events', 1, 1),
    ('traffic_metrics', 1, 1), ('threat_indicators', 1, 1), ('alert_suppression_rules', 1, 1),
    ('entities', 1, 1), ('assets', 1, 1), ('collector_tokens', 1, 1),
    ('ml_drift_snapshots', 1, 1), ('security_knowledge_embeddings', 1, 1),
    ('alert_notes', 1, 1), ('alert_status_history', 1, 1)
  ) AS t(tbl, write_rank, delete_rank)
  LOOP
    CONTINUE WHEN to_regclass('public.' || rec.tbl) IS NULL;
    IF EXISTS (SELECT 1 FROM information_schema.columns
               WHERE table_schema = 'public' AND table_name = rec.tbl AND column_name = 'org_id') THEN
      chk := 'public.effective_role_rank(org_id)';
    ELSE
      chk := 'public.effective_role_rank()';
    END IF;
    EXECUTE format('DROP POLICY IF EXISTS role_insert ON public.%I', rec.tbl);
    EXECUTE format('CREATE POLICY role_insert ON public.%I AS RESTRICTIVE FOR INSERT WITH CHECK (%s >= %s)', rec.tbl, chk, rec.write_rank);
    EXECUTE format('DROP POLICY IF EXISTS role_update ON public.%I', rec.tbl);
    EXECUTE format('CREATE POLICY role_update ON public.%I AS RESTRICTIVE FOR UPDATE USING (%s >= %s)', rec.tbl, chk, rec.write_rank);
    EXECUTE format('DROP POLICY IF EXISTS role_delete ON public.%I', rec.tbl);
    EXECUTE format('CREATE POLICY role_delete ON public.%I AS RESTRICTIVE FOR DELETE USING (%s >= %s)', rec.tbl, chk, rec.delete_rank);
  END LOOP;
END $$;

-- Only the server may write entries about approvals and role changes
DROP POLICY IF EXISTS server_only_actions ON public.audit_logs;
CREATE POLICY server_only_actions ON public.audit_logs AS RESTRICTIVE FOR INSERT
  WITH CHECK (action NOT IN ('RESPONSE_REQUESTED', 'RESPONSE_APPROVED', 'RESPONSE_REJECTED', 'USER_ROLE_CHANGED'));

-- Joining a team needs the invited person's consent, so members are added by the server only
CREATE TABLE IF NOT EXISTS public.organization_invites (
  org_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (org_id, user_id)
);
ALTER TABLE public.organization_invites ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.organization_invites FROM anon, authenticated;
REVOKE INSERT, UPDATE ON public.organization_members FROM anon, authenticated;

DROP POLICY IF EXISTS "Public select access for ai_analyses" ON public.ai_analyses;
