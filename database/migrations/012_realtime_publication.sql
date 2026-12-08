-- CyberOrbit SOC Database Migration
-- Migration: 011_realtime_publication.sql
-- Description:
--   Idempotently ensures Supabase Realtime publication includes all 7 core SOC tables:
--   alerts, incidents, network_events, traffic_metrics, security_rules, threat_indicators, notifications.

DO $$
DECLARE
    tbl TEXT;
    target_tables TEXT[] := ARRAY[
        'alerts',
        'incidents',
        'network_events',
        'traffic_metrics',
        'security_rules',
        'threat_indicators',
        'notifications'
    ];
BEGIN
    IF EXISTS (SELECT 1 FROM pg_publication WHERE pubname = 'supabase_realtime') THEN
        FOREACH tbl IN ARRAY target_tables LOOP
            BEGIN
                EXECUTE format('ALTER PUBLICATION supabase_realtime ADD TABLE public.%I', tbl);
            EXCEPTION
                WHEN duplicate_object THEN
                    NULL;
            END;
        END LOOP;
    END IF;
END $$;
