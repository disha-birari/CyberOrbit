-- Ensure legacy audit_logs schemas with an extra entity_type column do not block inserts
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
