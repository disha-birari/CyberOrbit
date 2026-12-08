-- CyberOrbit SOC Database Migration
-- Migration: 010_soar_playbooks.sql
-- Description:
--   Adds configurable If-This-Then-That SOAR Playbooks per tenant/organization.

CREATE TABLE IF NOT EXISTS public.soar_playbooks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid(),
    org_id UUID REFERENCES public.organizations(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    description TEXT,
    enabled BOOLEAN NOT NULL DEFAULT true,
    trigger_severity TEXT NOT NULL DEFAULT 'CRITICAL' CHECK (trigger_severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'ANY')),
    require_threat_intel BOOLEAN NOT NULL DEFAULT false,
    action_notify_webhook BOOLEAN NOT NULL DEFAULT true,
    action_queue_block_ip BOOLEAN NOT NULL DEFAULT true,
    action_block_ttl_minutes INTEGER NOT NULL DEFAULT 60,
    action_auto_create_incident BOOLEAN NOT NULL DEFAULT true,
    execution_count INTEGER NOT NULL DEFAULT 0,
    last_triggered_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.soar_playbooks ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Manage own soar playbooks" ON public.soar_playbooks;
CREATE POLICY "Manage own soar playbooks" ON public.soar_playbooks
    FOR ALL USING (owner_id = auth.uid()) WITH CHECK (owner_id = auth.uid());

DROP POLICY IF EXISTS "Org members access soar playbooks" ON public.soar_playbooks;
CREATE POLICY "Org members access soar playbooks" ON public.soar_playbooks
    FOR ALL USING (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()));
