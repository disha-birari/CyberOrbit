-- Migration 035: Retention policies for telemetry events and external audit chain anchors.
-- Note: audit_logs are NEVER auto-deleted by prune_expired_telemetry() because they are
-- append-only tamper-evident records; export and anchor them via scripts/backup-and-anchor.mjs.

CREATE TABLE IF NOT EXISTS public.data_retention_policies (
  table_name TEXT PRIMARY KEY,
  retention_days INTEGER NOT NULL CHECK (retention_days > 0),
  auto_prune BOOLEAN NOT NULL DEFAULT false,
  description TEXT NOT NULL DEFAULT '',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO public.data_retention_policies (table_name, retention_days, auto_prune, description)
VALUES
  ('network_events', 30, true, 'Raw and normalized flow/packet telemetry'),
  ('traffic_metrics', 30, true, 'Aggregate throughput and connection metrics'),
  ('alerts', 180, false, 'Security alerts (archive before manual purge)'),
  ('audit_logs', 365, false, 'Append-only hash-chained audit trail (archive + anchor externally; never auto-pruned)')
ON CONFLICT (table_name) DO NOTHING;

CREATE TABLE IF NOT EXISTS public.audit_chain_anchors (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scope_key TEXT NOT NULL,
  org_id UUID REFERENCES public.organizations(id) ON DELETE SET NULL,
  owner_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  head_row_hash TEXT NOT NULL,
  head_timestamp TIMESTAMPTZ,
  row_count BIGINT NOT NULL DEFAULT 0,
  external_uri TEXT NOT NULL,
  anchored_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_audit_chain_anchors_scope
  ON public.audit_chain_anchors (scope_key, anchored_at DESC);

ALTER TABLE public.data_retention_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_chain_anchors ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "retention_policies_service_only" ON public.data_retention_policies;
CREATE POLICY "retention_policies_service_only" ON public.data_retention_policies
  FOR ALL TO service_role USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS "audit_chain_anchors_service_only" ON public.audit_chain_anchors;
CREATE POLICY "audit_chain_anchors_service_only" ON public.audit_chain_anchors
  FOR ALL TO service_role USING (true) WITH CHECK (true);

CREATE OR REPLACE FUNCTION public.prune_expired_telemetry(p_dry_run BOOLEAN DEFAULT true)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_ev_days INTEGER := 30;
  v_tm_days INTEGER := 30;
  v_ev_count BIGINT := 0;
  v_tm_count BIGINT := 0;
BEGIN
  SELECT retention_days INTO v_ev_days
  FROM public.data_retention_policies
  WHERE table_name = 'network_events' AND auto_prune = true;

  SELECT retention_days INTO v_tm_days
  FROM public.data_retention_policies
  WHERE table_name = 'traffic_metrics' AND auto_prune = true;

  IF v_ev_days IS NOT NULL THEN
    IF p_dry_run THEN
      SELECT count(*) INTO v_ev_count
      FROM public.network_events
      WHERE timestamp < now() - make_interval(days => v_ev_days);
    ELSE
      DELETE FROM public.network_events
      WHERE timestamp < now() - make_interval(days => v_ev_days);
      GET DIAGNOSTICS v_ev_count = ROW_COUNT;
    END IF;
  END IF;

  IF v_tm_days IS NOT NULL THEN
    IF p_dry_run THEN
      SELECT count(*) INTO v_tm_count
      FROM public.traffic_metrics
      WHERE timestamp < now() - make_interval(days => v_tm_days);
    ELSE
      DELETE FROM public.traffic_metrics
      WHERE timestamp < now() - make_interval(days => v_tm_days);
      GET DIAGNOSTICS v_tm_count = ROW_COUNT;
    END IF;
  END IF;

  RETURN jsonb_build_object(
    'dry_run', p_dry_run,
    'network_events_expired', v_ev_count,
    'traffic_metrics_expired', v_tm_count,
    'audit_logs_pruned', 0
  );
END;
$$;

REVOKE ALL ON FUNCTION public.prune_expired_telemetry(BOOLEAN) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.prune_expired_telemetry(BOOLEAN) TO service_role;
