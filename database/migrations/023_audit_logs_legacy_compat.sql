-- Ensure audit_logs has required hash-chain & entity columns and legacy entity_type does not block inserts
ALTER TABLE public.audit_logs
  ADD COLUMN IF NOT EXISTS entity TEXT,
  ADD COLUMN IF NOT EXISTS prev_hash TEXT,
  ADD COLUMN IF NOT EXISTS row_hash TEXT;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM information_schema.columns
    WHERE table_schema = 'public'
      AND table_name = 'audit_logs'
      AND column_name = 'entity_type'
      AND is_nullable = 'NO'
  ) THEN
    ALTER TABLE public.audit_logs ALTER COLUMN entity_type DROP NOT NULL;
  END IF;
END $$;

NOTIFY pgrst, 'reload schema';
