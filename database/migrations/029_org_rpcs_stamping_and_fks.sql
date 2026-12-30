-- Migration 029: Org-aware RPCs, stamp_owner_org triggers, autonomy_policies uniqueness,
-- and defaults/FKs on assets and incident_evidence.

-- 1. Allow ADMINs to manage their own profile even if they are a solo user (no org yet)
DROP POLICY IF EXISTS "Admins manage user profiles" ON public.user_profiles;
CREATE POLICY "Admins manage user profiles" ON public.user_profiles
  FOR ALL
  USING (
    public.get_user_role() = 'ADMIN'
    AND (
      auth.uid() = id
      OR auth.uid() = user_id
      OR public.shares_org(user_id)
    )
  )
  WITH CHECK (
    public.get_user_role() = 'ADMIN'
    AND (
      auth.uid() = id
      OR auth.uid() = user_id
      OR public.shares_org(user_id)
    )
  );

-- 2. Attach stamp_owner_org() to all remaining tenant-scoped tables that have owner_id + org_id
DO $$
DECLARE
  t TEXT;
  has_owner BOOLEAN;
  has_org BOOLEAN;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'traffic_metrics',
    'threat_indicators',
    'security_rules',
    'response_actions',
    'audit_logs',
    'assets',
    'incident_evidence'
  ] LOOP
    SELECT EXISTS (
      SELECT 1 FROM information_schema.columns
      WHERE table_schema = 'public' AND table_name = t AND column_name = 'owner_id'
    ) INTO has_owner;
    SELECT EXISTS (
      SELECT 1 FROM information_schema.columns
      WHERE table_schema = 'public' AND table_name = t AND column_name = 'org_id'
    ) INTO has_org;

    IF has_owner AND has_org THEN
      EXECUTE format('DROP TRIGGER IF EXISTS trg_stamp_owner_org ON public.%I', t);
      EXECUTE format(
        'CREATE TRIGGER trg_stamp_owner_org BEFORE INSERT ON public.%I
         FOR EACH ROW EXECUTE FUNCTION public.stamp_owner_org()',
        t
      );
    END IF;
  END LOOP;
END $$;

-- 3. Default owner_id to auth.uid() and add incident_evidence.incident_id FK (NOT VALID for safe rollout)
ALTER TABLE IF EXISTS public.assets
  ALTER COLUMN owner_id SET DEFAULT auth.uid();

ALTER TABLE IF EXISTS public.incident_evidence
  ALTER COLUMN owner_id SET DEFAULT auth.uid();

DO $$
BEGIN
  IF to_regclass('public.incident_evidence') IS NOT NULL
     AND to_regclass('public.incidents') IS NOT NULL
     AND NOT EXISTS (
       SELECT 1 FROM pg_constraint
       WHERE conname = 'fk_incident_evidence_incident'
         AND conrelid = 'public.incident_evidence'::regclass
     ) THEN
    ALTER TABLE public.incident_evidence
      ADD CONSTRAINT fk_incident_evidence_incident
      FOREIGN KEY (incident_id) REFERENCES public.incidents(id)
      ON DELETE CASCADE NOT VALID;
  END IF;
END $$;

-- 4. Uniqueness on autonomy_policies (org-scoped and solo owner-scoped)
DO $$
BEGIN
  IF to_regclass('public.autonomy_policies') IS NOT NULL THEN
    IF EXISTS (
      SELECT 1 FROM information_schema.columns
      WHERE table_schema = 'public' AND table_name = 'autonomy_policies' AND column_name = 'org_id'
    ) THEN
      CREATE UNIQUE INDEX IF NOT EXISTS idx_autonomy_policies_unique_org
        ON public.autonomy_policies (org_id)
        WHERE org_id IS NOT NULL;
    END IF;
    IF EXISTS (
      SELECT 1 FROM information_schema.columns
      WHERE table_schema = 'public' AND table_name = 'autonomy_policies' AND column_name = 'owner_id'
    ) THEN
      CREATE UNIQUE INDEX IF NOT EXISTS idx_autonomy_policies_unique_solo_owner
        ON public.autonomy_policies (owner_id)
        WHERE org_id IS NULL AND owner_id IS NOT NULL;
    END IF;
  END IF;
END $$;

-- 5. Org-aware match_security_knowledge (own rows OR rows owned by an org teammate)
CREATE OR REPLACE FUNCTION public.match_security_knowledge(
    query_embedding vector(768),
    match_threshold FLOAT DEFAULT 0.65,
    match_count INT DEFAULT 3,
    p_owner_id UUID DEFAULT NULL
)
RETURNS TABLE (
    id UUID,
    source_type TEXT,
    source_id TEXT,
    title TEXT,
    content TEXT,
    metadata JSONB,
    similarity FLOAT
) AS $$
DECLARE
    v_effective_owner UUID;
BEGIN
    v_effective_owner := COALESCE(auth.uid(), p_owner_id);
    IF v_effective_owner IS NULL THEN
        RETURN;
    END IF;

    RETURN QUERY
    SELECT
        ske.id,
        ske.source_type,
        ske.source_id,
        ske.title,
        ske.content,
        ske.metadata,
        1 - (ske.embedding <=> query_embedding) AS similarity
    FROM public.security_knowledge_embeddings AS ske
    WHERE (
        ske.owner_id = v_effective_owner
        OR EXISTS (
          SELECT 1
          FROM public.organization_members m_caller
          JOIN public.organization_members m_owner
            ON m_owner.org_id = m_caller.org_id
          WHERE m_caller.user_id = v_effective_owner
            AND m_owner.user_id = ske.owner_id
        )
      )
      AND 1 - (ske.embedding <=> query_embedding) >= match_threshold
    ORDER BY ske.embedding <=> query_embedding
    LIMIT LEAST(GREATEST(match_count, 1), 10);
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public;

GRANT EXECUTE ON FUNCTION public.match_security_knowledge(vector, double precision, integer, uuid)
    TO authenticated, service_role;

NOTIFY pgrst, 'reload schema';
