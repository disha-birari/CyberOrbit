-- CyberOrbit SOC Database Migration
-- Migration: 013_persist_investigations_sigma_and_ml_registry.sql
-- Description:
--   1. Creates public.saved_hunt_queries, public.investigation_templates, and public.pinned_entity_timelines
--      with strict per-tenant / org-scoped RLS and VIEWER read-only enforcement.
--   2. Creates public.sigma_rule_registry for per-tenant / org-scoped Sigma rule health & firing metadata.

-- ==========================================
-- 1. SAVED HUNT QUERIES
-- ==========================================
CREATE TABLE IF NOT EXISTS public.saved_hunt_queries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid(),
    org_id UUID REFERENCES public.organizations(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    query TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'ALL',
    category TEXT NOT NULL DEFAULT 'ALL',
    description TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT 'analyst',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_saved_hunt_queries_owner ON public.saved_hunt_queries(owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_saved_hunt_queries_org ON public.saved_hunt_queries(org_id, created_at DESC);
ALTER TABLE public.saved_hunt_queries ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Tenant Saved Queries Select" ON public.saved_hunt_queries;
CREATE POLICY "Tenant Saved Queries Select" ON public.saved_hunt_queries
    FOR SELECT TO authenticated
    USING (owner_id = auth.uid() OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids())));

DROP POLICY IF EXISTS "Tenant Saved Queries Manage" ON public.saved_hunt_queries;
CREATE POLICY "Tenant Saved Queries Manage" ON public.saved_hunt_queries
    FOR ALL TO authenticated
    USING (
        (owner_id = auth.uid() OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids())))
        AND public.effective_role_rank(org_id) >= 1
    )
    WITH CHECK (
        (owner_id = auth.uid() OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids())))
        AND public.effective_role_rank(org_id) >= 1
    );

-- ==========================================
-- 2. INVESTIGATION TEMPLATES
-- ==========================================
CREATE TABLE IF NOT EXISTS public.investigation_templates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid(),
    org_id UUID REFERENCES public.organizations(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    tactic TEXT NOT NULL DEFAULT 'Custom Hunt',
    query TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'ALL',
    checklist JSONB NOT NULL DEFAULT '[]'::jsonb,
    builtin BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_investigation_templates_owner ON public.investigation_templates(owner_id, created_at DESC);
ALTER TABLE public.investigation_templates ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Tenant Templates Select" ON public.investigation_templates;
CREATE POLICY "Tenant Templates Select" ON public.investigation_templates
    FOR SELECT TO authenticated
    USING (owner_id = auth.uid() OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids())));

DROP POLICY IF EXISTS "Tenant Templates Manage" ON public.investigation_templates;
CREATE POLICY "Tenant Templates Manage" ON public.investigation_templates
    FOR ALL TO authenticated
    USING (
        (owner_id = auth.uid() OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids())))
        AND public.effective_role_rank(org_id) >= 1
    )
    WITH CHECK (
        (owner_id = auth.uid() OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids())))
        AND public.effective_role_rank(org_id) >= 1
    );

-- ==========================================
-- 3. PINNED ENTITY TIMELINES
-- ==========================================
CREATE TABLE IF NOT EXISTS public.pinned_entity_timelines (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid(),
    org_id UUID REFERENCES public.organizations(id) ON DELETE SET NULL,
    entity TEXT NOT NULL,
    label TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    pinned_by TEXT NOT NULL DEFAULT 'analyst',
    pinned_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_pinned_entity_timelines_owner ON public.pinned_entity_timelines(owner_id, pinned_at DESC);
ALTER TABLE public.pinned_entity_timelines ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Tenant Pinned Timelines Select" ON public.pinned_entity_timelines;
CREATE POLICY "Tenant Pinned Timelines Select" ON public.pinned_entity_timelines
    FOR SELECT TO authenticated
    USING (owner_id = auth.uid() OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids())));

DROP POLICY IF EXISTS "Tenant Pinned Timelines Manage" ON public.pinned_entity_timelines;
CREATE POLICY "Tenant Pinned Timelines Manage" ON public.pinned_entity_timelines
    FOR ALL TO authenticated
    USING (
        (owner_id = auth.uid() OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids())))
        AND public.effective_role_rank(org_id) >= 1
    )
    WITH CHECK (
        (owner_id = auth.uid() OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids())))
        AND public.effective_role_rank(org_id) >= 1
    );

-- ==========================================
-- 4. PER-TENANT SIGMA RULE REGISTRY
-- ==========================================
CREATE TABLE IF NOT EXISTS public.sigma_rule_registry (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid(),
    org_id UUID REFERENCES public.organizations(id) ON DELETE SET NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'medium',
    owner TEXT NOT NULL DEFAULT 'soc-detection-eng',
    last_fired_at TIMESTAMPTZ,
    health_status TEXT NOT NULL DEFAULT 'healthy',
    test_case JSONB NOT NULL DEFAULT '{}'::jsonb,
    rule_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_sigma_rule_registry_owner_rule
    ON public.sigma_rule_registry(owner_id, rule_id);
CREATE INDEX IF NOT EXISTS idx_sigma_rule_registry_org
    ON public.sigma_rule_registry(org_id, rule_id);

ALTER TABLE public.sigma_rule_registry ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Tenant Sigma Registry Select" ON public.sigma_rule_registry;
CREATE POLICY "Tenant Sigma Registry Select" ON public.sigma_rule_registry
    FOR SELECT TO authenticated
    USING (owner_id = auth.uid() OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids())));

DROP POLICY IF EXISTS "Tenant Sigma Registry Manage" ON public.sigma_rule_registry;
CREATE POLICY "Tenant Sigma Registry Manage" ON public.sigma_rule_registry
    FOR ALL TO authenticated
    USING (
        (owner_id = auth.uid() OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids())))
        AND public.effective_role_rank(org_id) >= 1
    )
    WITH CHECK (
        (owner_id = auth.uid() OR (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids())))
        AND public.effective_role_rank(org_id) >= 1
    );
