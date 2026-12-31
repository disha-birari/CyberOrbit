-- CyberOrbit SOC Database Migration
-- Migration: 030_fix_rls_isolation_and_recursion.sql
-- Description:
--   1. Eliminates infinite recursion in organization_members RLS by introducing SECURITY DEFINER is_org_admin().
--   2. Updates assets and incident_evidence policies to use user_org_ids() instead of querying organization_members directly.
--   3. Removes legacy permissive USING (true) / anon development policies on alerts and response_actions
--      that previously allowed cross-tenant SELECT leaks.

CREATE OR REPLACE FUNCTION public.user_org_ids()
RETURNS SETOF UUID AS $$
  SELECT org_id FROM public.organization_members WHERE user_id = auth.uid();
$$ LANGUAGE sql SECURITY DEFINER STABLE SET search_path = public;

CREATE OR REPLACE FUNCTION public.is_org_admin(target_org UUID)
RETURNS BOOLEAN AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.organization_members
    WHERE org_id = target_org AND user_id = auth.uid() AND role = 'ADMIN'
  );
$$ LANGUAGE sql SECURITY DEFINER STABLE SET search_path = public;

DROP POLICY IF EXISTS "Admins manage org memberships" ON public.organization_members;
CREATE POLICY "Admins manage org memberships" ON public.organization_members
    FOR ALL
    USING (user_id = auth.uid() OR public.is_org_admin(org_id))
    WITH CHECK (user_id = auth.uid() OR public.is_org_admin(org_id));

DROP POLICY IF EXISTS "assets_read" ON public.assets;
CREATE POLICY "assets_read" ON public.assets
    FOR SELECT
    TO authenticated
    USING (owner_id = auth.uid() OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids())));

DROP POLICY IF EXISTS "assets_write" ON public.assets;
CREATE POLICY "assets_write" ON public.assets
    FOR ALL
    TO authenticated
    USING (owner_id = auth.uid() OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids())))
    WITH CHECK (owner_id = auth.uid() OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids())));

DROP POLICY IF EXISTS "evidence_read" ON public.incident_evidence;
CREATE POLICY "evidence_read" ON public.incident_evidence
    FOR SELECT
    TO authenticated
    USING (owner_id = auth.uid() OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids())));

DROP POLICY IF EXISTS "evidence_insert" ON public.incident_evidence;
CREATE POLICY "evidence_insert" ON public.incident_evidence
    FOR INSERT
    TO authenticated
    WITH CHECK (owner_id = auth.uid() OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids())));

DROP POLICY IF EXISTS "Allow public access for alerts" ON public.alerts;
DROP POLICY IF EXISTS "Public insert access for alerts" ON public.alerts;
DROP POLICY IF EXISTS "Public update access for alerts" ON public.alerts;
DROP POLICY IF EXISTS "RBAC Alerts Modify" ON public.alerts;
DROP POLICY IF EXISTS "development insert alerts" ON public.alerts;
DROP POLICY IF EXISTS "development read alerts" ON public.alerts;
DROP POLICY IF EXISTS "development update alerts" ON public.alerts;

DROP POLICY IF EXISTS "Org members access alerts" ON public.alerts;
CREATE POLICY "Org members access alerts" ON public.alerts
    FOR ALL
    TO authenticated
    USING (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()))
    WITH CHECK (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()));

DROP POLICY IF EXISTS "Public select access for response_actions" ON public.response_actions;
DROP POLICY IF EXISTS "Org members access response_actions" ON public.response_actions;
CREATE POLICY "Org members access response_actions" ON public.response_actions
    FOR ALL
    TO authenticated
    USING (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()))
    WITH CHECK (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()));
