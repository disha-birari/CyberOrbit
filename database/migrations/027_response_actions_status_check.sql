-- Migration 027: Allow PENDING_SECOND_APPROVAL and EXPIRED in public.response_actions.status
-- Matches server/routes/response.ts two-person approval and TTL auto-rollback sweeper.

DO $$
DECLARE
    constraint_name TEXT;
BEGIN
    SELECT con.conname INTO constraint_name
    FROM pg_constraint con
    JOIN pg_class rel ON rel.oid = con.conrelid
    JOIN pg_namespace nsp ON nsp.oid = rel.relnamespace
    WHERE nsp.nspname = 'public'
      AND rel.relname = 'response_actions'
      AND con.contype = 'c'
      AND pg_get_constraintdef(con.oid) LIKE '%status%';

    IF constraint_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE public.response_actions DROP CONSTRAINT %I', constraint_name);
    END IF;

    ALTER TABLE public.response_actions
        ADD CONSTRAINT response_actions_status_check CHECK (
            status IN (
                'PENDING',
                'PENDING_SECOND_APPROVAL',
                'APPROVED',
                'REJECTED',
                'EXECUTED',
                'SIMULATED',
                'EXPIRED',
                'FAILED'
            )
        );
END $$;

NOTIFY pgrst, 'reload schema';
