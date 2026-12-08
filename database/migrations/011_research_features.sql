-- CyberOrbit SOC Database Migration
-- Migration: 011_research_features.sql
-- Description:
--   Phase 0: Research & Explainability Schema Extensions:
--   1. Adds triage_debate (JSONB) and shap_attributions (JSONB) to public.alerts.
--   2. Creates public.ml_drift_snapshots for PSI/KS feature drift telemetry over time.
--   3. Adds blast_radius (JSONB) to public.response_actions for pre-approval impact checks.

-- 1. Alerts: Multi-Agent Debate & SHAP Feature Attributions
ALTER TABLE public.alerts
    ADD COLUMN IF NOT EXISTS triage_debate JSONB,
    ADD COLUMN IF NOT EXISTS shap_attributions JSONB;

-- 2. ML Drift Snapshots Table
CREATE TABLE IF NOT EXISTS public.ml_drift_snapshots (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid(),
    org_id UUID REFERENCES public.organizations(id) ON DELETE SET NULL,
    model_version TEXT NOT NULL DEFAULT '1.0.0',
    psi_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    ks_statistic DOUBLE PRECISION NOT NULL DEFAULT 0,
    drifted_features JSONB NOT NULL DEFAULT '[]'::jsonb,
    status TEXT NOT NULL DEFAULT 'HEALTHY' CHECK (status IN ('HEALTHY', 'WARNING', 'DRIFT_DETECTED')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_ml_drift_snapshots_owner_created
    ON public.ml_drift_snapshots (owner_id, created_at DESC);

ALTER TABLE public.ml_drift_snapshots ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Manage own ml drift snapshots" ON public.ml_drift_snapshots;
CREATE POLICY "Manage own ml drift snapshots" ON public.ml_drift_snapshots
    FOR ALL USING (owner_id = auth.uid()) WITH CHECK (owner_id = auth.uid());

DROP POLICY IF EXISTS "Org members access ml drift snapshots" ON public.ml_drift_snapshots;
CREATE POLICY "Org members access ml drift snapshots" ON public.ml_drift_snapshots
    FOR ALL USING (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()));

-- 3. Response Actions: Pre-Approval Blast-Radius Impact Check
ALTER TABLE public.response_actions
    ADD COLUMN IF NOT EXISTS blast_radius JSONB;
