-- CyberOrbit SOC Database Migration
-- Migration: 013_org_rls_complete.sql
-- Description:
--   Completes organization-shared RLS policies for security_rules, threat_indicators, and audit_logs
--   so teammates in the same active organization collaborate on the same rules, IOCs, and audit ledger.

DROP POLICY IF EXISTS "Org members access security_rules" ON public.security_rules;
CREATE POLICY "Org members access security_rules" ON public.security_rules
    FOR ALL USING (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()));

DROP POLICY IF EXISTS "Org members access threat_indicators" ON public.threat_indicators;
CREATE POLICY "Org members access threat_indicators" ON public.threat_indicators
    FOR ALL USING (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()));

DROP POLICY IF EXISTS "Org members access audit_logs" ON public.audit_logs;
CREATE POLICY "Org members access audit_logs" ON public.audit_logs
    FOR ALL USING (org_id IS NOT NULL AND org_id IN (SELECT public.user_org_ids()));
