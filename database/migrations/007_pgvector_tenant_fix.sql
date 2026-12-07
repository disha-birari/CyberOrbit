-- CyberOrbit SOC Database Migration
-- Migration: 007_pgvector_tenant_fix.sql
-- Description:
--   1. Ensures pgvector extension and public.security_knowledge_embeddings exist with owner_id & RLS.
--   2. Replaces global UNIQUE (source_type, source_id) with tenant-scoped UNIQUE (owner_id, source_type, source_id).
--   3. Drops legacy 3-argument match_security_knowledge() overload, creates/updates the 4-argument RPC,
--      and grants EXECUTE to authenticated and service_role.

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS public.security_knowledge_embeddings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid(),
    source_type TEXT NOT NULL CHECK (source_type IN ('incident', 'alert_note', 'mitre_ttp')),
    source_id TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    embedding vector(768) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE public.security_knowledge_embeddings
    ADD COLUMN IF NOT EXISTS owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid();

CREATE INDEX IF NOT EXISTS idx_security_knowledge_source
    ON public.security_knowledge_embeddings(source_type, source_id);

CREATE INDEX IF NOT EXISTS idx_security_knowledge_owner
    ON public.security_knowledge_embeddings(owner_id);

CREATE INDEX IF NOT EXISTS idx_security_knowledge_embedding_cosine
    ON public.security_knowledge_embeddings
    USING ivfflat (embedding vector_cosine_ops)
    WITH (lists = 50);

ALTER TABLE public.security_knowledge_embeddings ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Select security knowledge embeddings" ON public.security_knowledge_embeddings;
DROP POLICY IF EXISTS "RBAC Manage security knowledge embeddings" ON public.security_knowledge_embeddings;
DROP POLICY IF EXISTS "Tenant Knowledge Select" ON public.security_knowledge_embeddings;
CREATE POLICY "Tenant Knowledge Select" ON public.security_knowledge_embeddings
    FOR SELECT USING (auth.uid() IS NOT NULL AND owner_id = auth.uid());

DROP POLICY IF EXISTS "Tenant Knowledge Manage" ON public.security_knowledge_embeddings;
CREATE POLICY "Tenant Knowledge Manage" ON public.security_knowledge_embeddings
    FOR ALL
    USING (auth.uid() IS NOT NULL AND owner_id = auth.uid())
    WITH CHECK (auth.uid() IS NOT NULL AND owner_id = auth.uid());

DO $$
DECLARE
    con_name TEXT;
BEGIN
    SELECT con.conname INTO con_name
    FROM pg_constraint con
    JOIN pg_class rel ON rel.oid = con.conrelid
    JOIN pg_namespace nsp ON nsp.oid = rel.relnamespace
    WHERE nsp.nspname = 'public'
      AND rel.relname = 'security_knowledge_embeddings'
      AND con.contype = 'u'
      AND pg_get_constraintdef(con.oid) LIKE '%(source_type, source_id)%';

    IF con_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE public.security_knowledge_embeddings DROP CONSTRAINT %I', con_name);
    END IF;
END $$;

ALTER TABLE public.security_knowledge_embeddings
    DROP CONSTRAINT IF EXISTS security_knowledge_embeddings_owner_source_key;

ALTER TABLE public.security_knowledge_embeddings
    ADD CONSTRAINT security_knowledge_embeddings_owner_source_key
    UNIQUE (owner_id, source_type, source_id);

DROP FUNCTION IF EXISTS public.match_security_knowledge(vector, double precision, integer);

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
    WHERE ske.owner_id = v_effective_owner
      AND 1 - (ske.embedding <=> query_embedding) >= match_threshold
    ORDER BY ske.embedding <=> query_embedding
    LIMIT LEAST(GREATEST(match_count, 1), 10);
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public;

GRANT EXECUTE ON FUNCTION public.match_security_knowledge(vector, double precision, integer, uuid)
    TO authenticated, service_role;
