-- CyberOrbit SOC Database Migration
-- Migration: 011_research_features.sql
-- Description:
--   1. Adds shap_attributions and triage_debate JSONB columns to public.alerts.
--   2. Adds blast_radius JSONB column to public.response_actions.
--   3. Creates public.ml_drift_snapshots for tracking live ML concept drift (PSI & KS-test).

ALTER TABLE public.alerts
    ADD COLUMN IF NOT EXISTS shap_attributions JSONB DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS triage_debate JSONB;

ALTER TABLE public.response_actions
    ADD COLUMN IF NOT EXISTS blast_radius JSONB;

CREATE TABLE IF NOT EXISTS public.ml_drift_snapshots (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid(),
    model_version TEXT NOT NULL DEFAULT 'v1.0.0',
    overall_psi DOUBLE PRECISION NOT NULL DEFAULT 0,
    overall_ks DOUBLE PRECISION NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'HEALTHY' CHECK (status IN ('HEALTHY', 'MODERATE', 'DRIFTED')),
    sample_count INTEGER NOT NULL DEFAULT 0,
    drifted_features JSONB NOT NULL DEFAULT '[]'::jsonb,
    per_feature JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_ml_drift_snapshots_owner_created
    ON public.ml_drift_snapshots(owner_id, created_at DESC);

ALTER TABLE public.ml_drift_snapshots ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Tenant ML Drift Select" ON public.ml_drift_snapshots;
CREATE POLICY "Tenant ML Drift Select" ON public.ml_drift_snapshots
    FOR SELECT USING (auth.uid() IS NOT NULL AND owner_id = auth.uid());

DROP POLICY IF EXISTS "Tenant ML Drift Manage" ON public.ml_drift_snapshots;
CREATE POLICY "Tenant ML Drift Manage" ON public.ml_drift_snapshots
    FOR ALL
    USING (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD', 'ANALYST'))
    WITH CHECK (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD', 'ANALYST'));
