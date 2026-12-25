-- Migration 020: close cross-team write gaps in row-level security

-- 008 let any user add themselves to any team (user_id = auth.uid()), and its
-- self-referencing subquery can recurse. Use a SECURITY DEFINER check instead.
CREATE OR REPLACE FUNCTION public.is_org_admin(target_org UUID)
RETURNS BOOLEAN AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.organization_members
    WHERE org_id = target_org AND user_id = auth.uid() AND role = 'ADMIN'
  );
$$ LANGUAGE sql SECURITY DEFINER STABLE SET search_path = public;

DROP POLICY IF EXISTS "Admins manage org memberships" ON public.organization_members;
CREATE POLICY "Admins manage org memberships" ON public.organization_members
    FOR ALL USING (public.is_org_admin(org_id))
    WITH CHECK (public.is_org_admin(org_id));

-- Owner policies never checked org_id, so a row could be written into another team.
-- RESTRICTIVE policies are ANDed with all existing ones.
DO $$
DECLARE t TEXT;
BEGIN
  FOR t IN
    SELECT c.table_name FROM information_schema.columns c
    JOIN information_schema.tables tb USING (table_schema, table_name)
    WHERE c.table_schema = 'public' AND c.column_name = 'org_id'
      AND tb.table_type = 'BASE TABLE' AND c.table_name <> 'organization_members'
  LOOP
    EXECUTE format('DROP POLICY IF EXISTS "own_team_insert" ON public.%I', t);
    EXECUTE format('CREATE POLICY "own_team_insert" ON public.%I AS RESTRICTIVE FOR INSERT
      WITH CHECK (org_id IS NULL OR org_id IN (SELECT public.user_org_ids()))', t);
    EXECUTE format('DROP POLICY IF EXISTS "own_team_update" ON public.%I', t);
    EXECUTE format('CREATE POLICY "own_team_update" ON public.%I AS RESTRICTIVE FOR UPDATE
      USING (org_id IS NULL OR org_id IN (SELECT public.user_org_ids()))
      WITH CHECK (org_id IS NULL OR org_id IN (SELECT public.user_org_ids()))', t);
  END LOOP;
END $$;
