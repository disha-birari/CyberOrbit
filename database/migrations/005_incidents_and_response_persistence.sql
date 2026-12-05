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
