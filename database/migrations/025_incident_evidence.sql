-- 025_incident_evidence.sql
-- Append-only evidence trail attached to incidents (SELECT + INSERT only; no DELETE/UPDATE).

CREATE TABLE IF NOT EXISTS public.incident_evidence (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  incident_id UUID NOT NULL,
  org_id UUID NULL,
  owner_id UUID NULL,
  kind TEXT NOT NULL DEFAULT 'note'
    CHECK (kind IN ('note', 'ioc', 'pcap_ref', 'screenshot_ref', 'command_output')),
  summary TEXT NOT NULL,
  reference TEXT NOT NULL DEFAULT '',
  added_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_incident_evidence_inc_created
  ON public.incident_evidence (incident_id, created_at ASC);

ALTER TABLE public.incident_evidence ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS evidence_read ON public.incident_evidence;
CREATE POLICY evidence_read ON public.incident_evidence
  FOR SELECT
  USING (
    owner_id = auth.uid()
    OR (
      org_id IS NOT NULL
      AND org_id IN (
        SELECT om.org_id
        FROM public.organization_members om
        WHERE om.user_id = auth.uid()
      )
    )
  );

DROP POLICY IF EXISTS evidence_insert ON public.incident_evidence;
CREATE POLICY evidence_insert ON public.incident_evidence
  FOR INSERT
  WITH CHECK (
    owner_id = auth.uid()
    OR (
      org_id IS NOT NULL
      AND org_id IN (
        SELECT om.org_id
        FROM public.organization_members om
        WHERE om.user_id = auth.uid()
      )
    )
  );

NOTIFY pgrst, 'reload schema';
