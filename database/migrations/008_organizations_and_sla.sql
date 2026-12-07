-- CyberOrbit SOC Database Migration
-- Migration: 008_organizations_and_sla.sql
-- Description:
--   1. Adds Team/Organization multi-tenancy (public.organizations, public.organization_members, user_org_ids()).
--   2. Adds nullable org_id to core SOC tables so teams can collaborate alongside single-user owner_id isolation.
--   3. Adds SLA tracking columns (sla_due_at, acknowledged_at, resolved_at) to public.incidents
--      and containment TTL columns (ttl_minutes, expires_at) to public.response_actions.

CREATE TABLE IF NOT EXISTS public.organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    created_by UUID REFERENCES auth.users(id) ON DELETE SET NULL DEFAULT auth.uid(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.organization_members (
    org_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    role TEXT NOT NULL DEFAULT 'ANALYST' CHECK (role IN ('ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, user_id)
);

ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organization_members ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION public.user_org_ids()
RETURNS SETOF UUID AS $$
  SELECT org_id FROM public.organization_members WHERE user_id = auth.uid();
$$ LANGUAGE sql SECURITY DEFINER STABLE;

DROP POLICY IF EXISTS "Members read organizations" ON public.organizations;
CREATE POLICY "Members read organizations" ON public.organizations
    FOR SELECT USING (id IN (SELECT public.user_org_ids()) OR created_by = auth.uid());

DROP POLICY IF EXISTS "Authenticated create organizations" ON public.organizations;
CREATE POLICY "Authenticated create organizations" ON public.organizations
    FOR INSERT WITH CHECK (auth.uid() IS NOT NULL);

DROP POLICY IF EXISTS "Members read org memberships" ON public.organization_members;
CREATE POLICY "Members read org memberships" ON public.organization_members
    FOR SELECT USING (org_id IN (SELECT public.user_org_ids()) OR user_id = auth.uid());

DROP POLICY IF EXISTS "Admins manage org memberships" ON public.organization_members;
CREATE POLICY "Admins manage org memberships" ON public.organization_members
    FOR ALL USING (
        user_id = auth.uid()
        OR EXISTS (
            SELECT 1 FROM public.organization_members om
            WHERE om.org_id = organization_members.org_id
              AND om.user_id = auth.uid()
              AND om.role = 'ADMIN'
        )
    );

-- Add org_id to core tenant tables
ALTER TABLE public.user_profiles ADD COLUMN IF NOT EXISTS org_id UUID REFERENCES public.organizations(id) ON DELETE SET NULL;
ALTER TABLE public.alerts ADD COLUMN IF NOT EXISTS org_id UUID REFERENCES public.organizations(id) ON DELETE SET NULL;
ALTER TABLE public.incidents ADD COLUMN IF NOT EXISTS org_id UUID REFERENCES public.organizations(id) ON DELETE SET NULL;
ALTER TABLE public.network_events ADD COLUMN IF NOT EXISTS org_id UUID REFERENCES public.organizations(id) ON DELETE SET NULL;
ALTER TABLE public.security_rules ADD COLUMN IF NOT EXISTS org_id UUID REFERENCES public.organizations(id) ON DELETE SET NULL;
ALTER TABLE public.threat_indicators ADD COLUMN IF NOT EXISTS org_id UUID REFERENCES public.organizations(id) ON DELETE SET NULL;
ALTER TABLE public.response_actions ADD COLUMN IF NOT EXISTS org_id UUID REFERENCES public.organizations(id) ON DELETE SET NULL;
ALTER TABLE public.audit_logs ADD COLUMN IF NOT EXISTS org_id UUID REFERENCES public.organizations(id) ON DELETE SET NULL;

-- Add SLA tracking columns to incidents
ALTER TABLE public.incidents
    ADD COLUMN IF NOT EXISTS sla_due_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS acknowledged_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMPTZ;

-- Add TTL / rollback columns to response_actions
ALTER TABLE public.response_actions
    ADD COLUMN IF NOT EXISTS ttl_minutes INTEGER,
    ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;

-- Org-collaborative SELECT/UPDATE policies (additive alongside owner_id = auth.uid())
DROP POLICY IF EXISTS "Org members access alerts" ON public.alerts;
CREATE POLICY "Org members access alerts" ON public.alerts
    FOR ALL USING (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()));

DROP POLICY IF EXISTS "Org members access incidents" ON public.incidents;
CREATE POLICY "Org members access incidents" ON public.incidents
    FOR ALL USING (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()));

DROP POLICY IF EXISTS "Org members access network_events" ON public.network_events;
CREATE POLICY "Org members access network_events" ON public.network_events
    FOR SELECT USING (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()));

DROP POLICY IF EXISTS "Org members access response_actions" ON public.response_actions;
CREATE POLICY "Org members access response_actions" ON public.response_actions
    FOR ALL USING (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()));
