-- CyberOrbit SOC Database Migration
-- Migration: 007_pgvector_tenant_fix.sql
-- Description:
--   1. Replaces global UNIQUE (source_type, source_id) on public.security_knowledge_embeddings
--      with tenant-scoped UNIQUE (owner_id, source_type, source_id).
--   2. Drops the legacy 3-argument match_security_knowledge() overload from migration 003.
--   3. Grants EXECUTE on the 4-argument match_security_knowledge() RPC to authenticated and service_role.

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

GRANT EXECUTE ON FUNCTION public.match_security_knowledge(vector, double precision, integer, uuid)
    TO authenticated, service_role;
