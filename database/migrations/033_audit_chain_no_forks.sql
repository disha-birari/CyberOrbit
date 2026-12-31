-- Migration 033: one successor per audit-log row, so two server processes cannot fork a hash chain.
-- The writer retries when it loses the race (unique_violation).
DO $$
BEGIN
  CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_logs_chain_link
    ON public.audit_logs (COALESCE(org_id::text, owner_id::text, ''), COALESCE(prev_hash, 'GENESIS'))
    WHERE row_hash IS NOT NULL;
EXCEPTION WHEN unique_violation THEN
  RAISE NOTICE 'audit_logs already holds forked chains; index not created. Archive the old rows, then re-run this file.';
END $$;
