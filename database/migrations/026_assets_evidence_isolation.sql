-- Migration 026: stop cross-team writes to assets and incident evidence (tables added after 020)

DROP POLICY IF EXISTS own_team_insert ON public.assets;
CREATE POLICY own_team_insert ON public.assets AS RESTRICTIVE FOR INSERT
  WITH CHECK (owner_id = auth.uid() AND (org_id IS NULL OR org_id IN (SELECT public.user_org_ids())));

DROP POLICY IF EXISTS own_team_update ON public.assets;
CREATE POLICY own_team_update ON public.assets AS RESTRICTIVE FOR UPDATE
  USING (org_id IS NULL OR org_id IN (SELECT public.user_org_ids()))
  WITH CHECK (org_id IS NULL OR org_id IN (SELECT public.user_org_ids()));

-- Evidence must be written as yourself, on an incident of the same team (or your own)
DROP POLICY IF EXISTS own_team_insert ON public.incident_evidence;
CREATE POLICY own_team_insert ON public.incident_evidence AS RESTRICTIVE FOR INSERT
  WITH CHECK (
    owner_id = auth.uid()
    AND (org_id IS NULL OR org_id IN (SELECT public.user_org_ids()))
    AND EXISTS (
      SELECT 1 FROM public.incidents i
      WHERE i.id = incident_id
        AND (i.org_id = incident_evidence.org_id OR (i.org_id IS NULL AND i.owner_id = auth.uid()))
    )
  );
