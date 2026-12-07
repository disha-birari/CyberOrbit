-- CyberOrbit SOC Database Migration
-- Migration: 005_incidents_and_response_persistence.sql
-- Description:
--   1. Aligns public.incidents schema and status CHECK constraint with IncidentCorrelator & IncidentsView.
--   2. Adds risk_score, rule_ids, alert_count, evidence_summary, and related_alerts columns to public.incidents.
--   3. Expands public.response_actions.action CHECK constraint to support UNBLOCK_IP and MONITOR_HOST.

-- ==========================================
-- 1. EXTEND PUBLIC.INCIDENTS SCHEMA
-- ==========================================
ALTER TABLE public.incidents
    ADD COLUMN IF NOT EXISTS risk_score INTEGER DEFAULT 50 CHECK (risk_score BETWEEN 0 AND 100),
    ADD COLUMN IF NOT EXISTS rule_ids JSONB DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS alert_count INTEGER DEFAULT 1,
    ADD COLUMN IF NOT EXISTS evidence_summary TEXT,
    ADD COLUMN IF NOT EXISTS related_alerts JSONB DEFAULT '[]'::jsonb;

DO $$
DECLARE
    constraint_name TEXT;
BEGIN
    SELECT con.conname INTO constraint_name
    FROM pg_constraint con
    JOIN pg_class rel ON rel.oid = con.conrelid
    JOIN pg_namespace nsp ON nsp.oid = rel.relnamespace
    WHERE nsp.nspname = 'public'
      AND rel.relname = 'incidents'
      AND con.contype = 'c'
      AND pg_get_constraintdef(con.oid) LIKE '%status%';

    IF constraint_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE public.incidents DROP CONSTRAINT %I', constraint_name);
    END IF;

    ALTER TABLE public.incidents
        ADD CONSTRAINT incidents_status_check CHECK (
            status IN (
                'OPEN',
                'ACKNOWLEDGED',
                'INVESTIGATING',
                'CONTAINED',
                'RESOLVED',
                'FALSE_POSITIVE',
                'UNREVIEWED',
                'CONFIRMED',
                'MITIGATED',
                'DISMISSED'
            )
        );
END $$;

-- ==========================================
-- 2. EXPAND PUBLIC.RESPONSE_ACTIONS ACTIONS
-- ==========================================
ALTER TABLE public.response_actions
    ADD COLUMN IF NOT EXISTS requested_by TEXT NOT NULL DEFAULT 'Gemini SOC Copilot',
    ADD COLUMN IF NOT EXISTS approved_by TEXT DEFAULT 'Pending Analyst Review',
    ADD COLUMN IF NOT EXISTS action TEXT NOT NULL DEFAULT 'MONITOR_HOST',
    ADD COLUMN IF NOT EXISTS target TEXT NOT NULL DEFAULT 'Unknown Target',
    ADD COLUMN IF NOT EXISTS reason TEXT,
    ADD COLUMN IF NOT EXISTS timestamp TIMESTAMPTZ NOT NULL DEFAULT now(),
    ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'PENDING',
    ADD COLUMN IF NOT EXISTS incident_id UUID REFERENCES public.incidents(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS alert_id UUID REFERENCES public.alerts(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS command_executed TEXT;

DO $$
DECLARE
    constraint_name TEXT;
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'public' AND table_name = 'response_actions' AND column_name = 'action_type'
    ) THEN
        EXECUTE 'UPDATE public.response_actions SET action = COALESCE(NULLIF(action_type, ''''), action) WHERE action = ''MONITOR_HOST''';
    END IF;

    SELECT con.conname INTO constraint_name
    FROM pg_constraint con
    JOIN pg_class rel ON rel.oid = con.conrelid
    JOIN pg_namespace nsp ON nsp.oid = rel.relnamespace
    WHERE nsp.nspname = 'public'
      AND rel.relname = 'response_actions'
      AND con.contype = 'c'
      AND pg_get_constraintdef(con.oid) LIKE '%action%';

    IF constraint_name IS NOT NULL THEN
        EXECUTE format('ALTER TABLE public.response_actions DROP CONSTRAINT %I', constraint_name);
    END IF;

    ALTER TABLE public.response_actions
        ADD CONSTRAINT response_actions_action_check CHECK (
            action IN (
                'block_ip',
                'unblock_ip',
                'investigate_host',
                'monitor_traffic',
                'monitor_host',
                'isolate_host',
                'BLOCK_IP',
                'UNBLOCK_IP',
                'ISOLATE_HOST',
                'MONITOR_HOST',
                'RATE_LIMIT',
                'CHALLENGE'
            )
        );
END $$;
