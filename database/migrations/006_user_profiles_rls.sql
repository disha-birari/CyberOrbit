-- CyberOrbit SOC Database Migration
-- Migration: 006_user_profiles_rls.sql
-- Description:
--   1. Replaces overly broad SELECT policy on public.user_profiles.
--   2. Adds explicit INSERT and UPDATE policies scoped to auth.uid() = id so client sign-up
--      profile creation succeeds while protecting cross-tenant PII.

ALTER TABLE public.user_profiles ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Read user profiles" ON public.user_profiles;
DROP POLICY IF EXISTS "Read own or team profiles" ON public.user_profiles;
CREATE POLICY "Read own or team profiles"
    ON public.user_profiles
    FOR SELECT
    USING (
        auth.uid() = id
        OR public.current_user_role() IN ('ADMIN', 'SOC_LEAD')
    );

DROP POLICY IF EXISTS "Insert own profile" ON public.user_profiles;
CREATE POLICY "Insert own profile"
    ON public.user_profiles
    FOR INSERT
    WITH CHECK (auth.uid() = id);

DROP POLICY IF EXISTS "Update own profile" ON public.user_profiles;
CREATE POLICY "Update own profile"
    ON public.user_profiles
    FOR UPDATE
    USING (auth.uid() = id)
    WITH CHECK (auth.uid() = id);
