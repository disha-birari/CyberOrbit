-- CyberOrbit SOC Database Migration
-- Migration: 006_user_profiles_rls.sql
-- Description:
--   1. Ensures public.user_profiles and public.get_user_role() exist.
--   2. Replaces overly broad SELECT policy on public.user_profiles.
--   3. Adds explicit INSERT and UPDATE policies scoped to auth.uid() so client sign-up
--      profile creation succeeds while protecting cross-tenant PII.

CREATE TABLE IF NOT EXISTS public.user_profiles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
    email TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'ANALYST' CHECK (role IN ('ADMIN', 'SOC_LEAD', 'ANALYST', 'VIEWER')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.user_profiles ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION public.get_user_role()
RETURNS TEXT AS $$
  SELECT role
  FROM public.user_profiles
  WHERE id = auth.uid()
     OR user_id = auth.uid()
     OR email = (auth.jwt() ->> 'email')
  LIMIT 1;
$$ LANGUAGE sql SECURITY DEFINER STABLE;

DROP POLICY IF EXISTS "Read user profiles" ON public.user_profiles;
DROP POLICY IF EXISTS "Read own or team profiles" ON public.user_profiles;
CREATE POLICY "Read own or team profiles"
    ON public.user_profiles
    FOR SELECT
    USING (
        auth.uid() = id
        OR auth.uid() = user_id
        OR public.get_user_role() IN ('ADMIN', 'SOC_LEAD')
    );

DROP POLICY IF EXISTS "Insert own profile" ON public.user_profiles;
CREATE POLICY "Insert own profile"
    ON public.user_profiles
    FOR INSERT
    WITH CHECK (auth.uid() = id OR auth.uid() = user_id);

DROP POLICY IF EXISTS "Update own profile" ON public.user_profiles;
CREATE POLICY "Update own profile"
    ON public.user_profiles
    FOR UPDATE
    USING (auth.uid() = id OR auth.uid() = user_id)
    WITH CHECK (auth.uid() = id OR auth.uid() = user_id);
