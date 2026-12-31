-- CyberOrbit SOC Database Migration
-- Migration: 032_audit_chain_serialization.sql
-- Description:
--   Adds database-side advisory-locked RPC append_audit_log_locked() to serialize
--   hash-chained audit_logs inserts across concurrent server processes and team members.

ALTER TABLE public.audit_logs
  ADD COLUMN IF NOT EXISTS org_id UUID REFERENCES public.organizations(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS prev_hash TEXT,
  ADD COLUMN IF NOT EXISTS row_hash TEXT;

CREATE INDEX IF NOT EXISTS idx_audit_logs_org_ts
  ON public.audit_logs(org_id, timestamp DESC, id DESC);

CREATE OR REPLACE FUNCTION public.append_audit_log_locked(
  p_id UUID,
  p_owner_id UUID,
  p_org_id UUID,
  p_user TEXT,
  p_action TEXT,
  p_entity TEXT,
  p_old_value JSONB,
  p_new_value JSONB,
  p_timestamp TIMESTAMPTZ,
  p_prev_hash TEXT,
  p_row_hash TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_scope_key TEXT;
  v_latest_hash TEXT;
BEGIN
  v_scope_key := COALESCE(p_org_id::TEXT, p_owner_id::TEXT, 'global');
  PERFORM pg_advisory_xact_lock(hashtext(v_scope_key));

  IF p_org_id IS NOT NULL THEN
    SELECT row_hash INTO v_latest_hash
    FROM public.audit_logs
    WHERE org_id = p_org_id AND row_hash IS NOT NULL
    ORDER BY timestamp DESC, id DESC
    LIMIT 1;
  ELSIF p_owner_id IS NOT NULL THEN
    SELECT row_hash INTO v_latest_hash
    FROM public.audit_logs
    WHERE org_id IS NULL AND owner_id = p_owner_id AND row_hash IS NOT NULL
    ORDER BY timestamp DESC, id DESC
    LIMIT 1;
  ELSE
    SELECT row_hash INTO v_latest_hash
    FROM public.audit_logs
    WHERE org_id IS NULL AND owner_id IS NULL AND row_hash IS NOT NULL
    ORDER BY timestamp DESC, id DESC
    LIMIT 1;
  END IF;

  IF v_latest_hash IS DISTINCT FROM p_prev_hash THEN
    RETURN jsonb_build_object(
      'ok', false,
      'expected_prev_hash', v_latest_hash
    );
  END IF;

  INSERT INTO public.audit_logs (
    id, owner_id, org_id, "user", action, entity, old_value, new_value, timestamp, prev_hash, row_hash
  ) VALUES (
    p_id, p_owner_id, p_org_id, p_user, p_action, p_entity, p_old_value, p_new_value, p_timestamp, p_prev_hash, p_row_hash
  );

  RETURN jsonb_build_object('ok', true);
END;
$$;

REVOKE ALL ON FUNCTION public.append_audit_log_locked(UUID, UUID, UUID, TEXT, TEXT, TEXT, JSONB, JSONB, TIMESTAMPTZ, TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.append_audit_log_locked(UUID, UUID, UUID, TEXT, TEXT, TEXT, JSONB, JSONB, TIMESTAMPTZ, TEXT, TEXT) TO service_role;
