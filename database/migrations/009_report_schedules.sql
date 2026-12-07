-- CyberOrbit SOC Database Migration
-- Migration: 009_report_schedules.sql
-- Description:
--   Persists per-tenant / per-organization scheduled SOC report digest configuration.

CREATE TABLE IF NOT EXISTS public.report_schedules (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID NOT NULL UNIQUE REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid(),
    org_id UUID REFERENCES public.organizations(id) ON DELETE SET NULL,
    enabled BOOLEAN NOT NULL DEFAULT false,
    cadence TEXT NOT NULL DEFAULT 'daily' CHECK (cadence IN ('daily', 'weekly')),
    last_run_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.report_schedules ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Manage own report schedule" ON public.report_schedules;
CREATE POLICY "Manage own report schedule" ON public.report_schedules
    FOR ALL
    USING (auth.uid() IS NOT NULL AND owner_id = auth.uid())
    WITH CHECK (auth.uid() IS NOT NULL AND owner_id = auth.uid());
