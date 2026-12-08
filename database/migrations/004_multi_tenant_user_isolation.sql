-- CyberOrbit SOC Database Migration
-- Migration: 004_multi_tenant_user_isolation.sql
-- Description:
--   1. Adds owner_id (UUID -> auth.users) to all telemetry, alert, incident, rule, and audit tables.
--   2. Creates public.collector_tokens for per-user authenticated collector ingestion without service keys.
--   3. Replaces shared USING (true) policies with strict per-user RLS (auth.uid() = owner_id).
--   4. Updates RPCs (transition_alert_status, add_alert_note, match_security_knowledge) to enforce owner_id.

-- ==========================================
-- 1. ADD OWNER_ID TO ALL TENANT TABLES
-- ==========================================
ALTER TABLE public.alerts ADD COLUMN IF NOT EXISTS owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid();
ALTER TABLE public.network_events ADD COLUMN IF NOT EXISTS owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid();
ALTER TABLE public.traffic_metrics ADD COLUMN IF NOT EXISTS owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid();
ALTER TABLE public.incidents ADD COLUMN IF NOT EXISTS owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid();
ALTER TABLE public.security_rules ADD COLUMN IF NOT EXISTS owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid();
ALTER TABLE public.threat_indicators ADD COLUMN IF NOT EXISTS owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid();
ALTER TABLE public.response_actions ADD COLUMN IF NOT EXISTS owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid();
ALTER TABLE public.audit_logs ADD COLUMN IF NOT EXISTS owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid();
ALTER TABLE public.notifications ADD COLUMN IF NOT EXISTS owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid();
ALTER TABLE public.alert_status_history ADD COLUMN IF NOT EXISTS owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid();
ALTER TABLE public.alert_notes ADD COLUMN IF NOT EXISTS owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid();
ALTER TABLE public.security_knowledge_embeddings ADD COLUMN IF NOT EXISTS owner_id UUID REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid();

CREATE INDEX IF NOT EXISTS idx_alerts_owner_detected ON public.alerts(owner_id, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_network_events_owner_ts ON public.network_events(owner_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_traffic_metrics_owner_ts ON public.traffic_metrics(owner_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_owner_created ON public.incidents(owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_rules_owner ON public.security_rules(owner_id);
CREATE INDEX IF NOT EXISTS idx_threat_indicators_owner ON public.threat_indicators(owner_id);
CREATE INDEX IF NOT EXISTS idx_notifications_owner ON public.notifications(owner_id, created_at DESC);

-- Allow each user to have their own rule_code (e.g., RL-1001) without colliding with other users
ALTER TABLE public.security_rules DROP CONSTRAINT IF EXISTS security_rules_rule_code_key;
CREATE UNIQUE INDEX IF NOT EXISTS idx_security_rules_owner_code
    ON public.security_rules(owner_id, rule_code)
    WHERE rule_code IS NOT NULL;

-- ==========================================
-- 2. PER-USER COLLECTOR TOKENS TABLE
-- ==========================================
CREATE TABLE IF NOT EXISTS public.collector_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE DEFAULT auth.uid(),
    label TEXT NOT NULL DEFAULT 'Default Sensor',
    token_hash TEXT NOT NULL UNIQUE,
    token_prefix TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT true,
    last_used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_collector_tokens_owner ON public.collector_tokens(owner_id);
ALTER TABLE public.collector_tokens ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS "Manage own collector tokens" ON public.collector_tokens;
CREATE POLICY "Manage own collector tokens" ON public.collector_tokens
    FOR ALL
    USING (auth.uid() IS NOT NULL AND owner_id = auth.uid())
    WITH CHECK (auth.uid() IS NOT NULL AND owner_id = auth.uid());

-- ==========================================
-- 3. STRICT PER-USER RLS POLICIES
-- ==========================================
-- Alerts
DROP POLICY IF EXISTS "Public select access for alerts" ON public.alerts;
DROP POLICY IF EXISTS "RBAC Alerts Insert" ON public.alerts;
DROP POLICY IF EXISTS "RBAC Alerts Update" ON public.alerts;
DROP POLICY IF EXISTS "RBAC Alerts Delete" ON public.alerts;
DROP POLICY IF EXISTS "Tenant Alerts Select" ON public.alerts;
DROP POLICY IF EXISTS "Tenant Alerts Insert" ON public.alerts;
DROP POLICY IF EXISTS "Tenant Alerts Update" ON public.alerts;
DROP POLICY IF EXISTS "Tenant Alerts Delete" ON public.alerts;

CREATE POLICY "Tenant Alerts Select" ON public.alerts
    FOR SELECT USING (auth.uid() IS NOT NULL AND owner_id = auth.uid());
CREATE POLICY "Tenant Alerts Insert" ON public.alerts
    FOR INSERT WITH CHECK (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD', 'ANALYST'));
CREATE POLICY "Tenant Alerts Update" ON public.alerts
    FOR UPDATE
    USING (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD', 'ANALYST'))
    WITH CHECK (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD', 'ANALYST'));
CREATE POLICY "Tenant Alerts Delete" ON public.alerts
    FOR DELETE USING (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD'));

-- Alert Status History & Notes
DROP POLICY IF EXISTS "Select alert status history" ON public.alert_status_history;
DROP POLICY IF EXISTS "Insert alert status history RBAC" ON public.alert_status_history;
DROP POLICY IF EXISTS "Tenant Alert History Select" ON public.alert_status_history;
DROP POLICY IF EXISTS "Tenant Alert History Insert" ON public.alert_status_history;
CREATE POLICY "Tenant Alert History Select" ON public.alert_status_history
    FOR SELECT USING (auth.uid() IS NOT NULL AND owner_id = auth.uid());
CREATE POLICY "Tenant Alert History Insert" ON public.alert_status_history
    FOR INSERT WITH CHECK (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD', 'ANALYST'));

DROP POLICY IF EXISTS "Select alert notes" ON public.alert_notes;
DROP POLICY IF EXISTS "Insert alert notes RBAC" ON public.alert_notes;
DROP POLICY IF EXISTS "Tenant Alert Notes Select" ON public.alert_notes;
DROP POLICY IF EXISTS "Tenant Alert Notes Insert" ON public.alert_notes;
CREATE POLICY "Tenant Alert Notes Select" ON public.alert_notes
    FOR SELECT USING (auth.uid() IS NOT NULL AND owner_id = auth.uid());
CREATE POLICY "Tenant Alert Notes Insert" ON public.alert_notes
    FOR INSERT WITH CHECK (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD', 'ANALYST'));

-- Network Events & Traffic Metrics
DROP POLICY IF EXISTS "Public select access for network_events" ON public.network_events;
DROP POLICY IF EXISTS "Public insert access for network_events" ON public.network_events;
DROP POLICY IF EXISTS "Tenant Network Events Select" ON public.network_events;
DROP POLICY IF EXISTS "Tenant Network Events Insert" ON public.network_events;
CREATE POLICY "Tenant Network Events Select" ON public.network_events
    FOR SELECT USING (auth.uid() IS NOT NULL AND owner_id = auth.uid());
CREATE POLICY "Tenant Network Events Insert" ON public.network_events
    FOR INSERT WITH CHECK (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD', 'ANALYST'));

DROP POLICY IF EXISTS "Public select access for traffic_metrics" ON public.traffic_metrics;
DROP POLICY IF EXISTS "Public insert access for traffic_metrics" ON public.traffic_metrics;
DROP POLICY IF EXISTS "Tenant Traffic Metrics Select" ON public.traffic_metrics;
DROP POLICY IF EXISTS "Tenant Traffic Metrics Insert" ON public.traffic_metrics;
CREATE POLICY "Tenant Traffic Metrics Select" ON public.traffic_metrics
    FOR SELECT USING (auth.uid() IS NOT NULL AND owner_id = auth.uid());
CREATE POLICY "Tenant Traffic Metrics Insert" ON public.traffic_metrics
    FOR INSERT WITH CHECK (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD', 'ANALYST'));

-- Incidents
DROP POLICY IF EXISTS "Public select access for incidents" ON public.incidents;
DROP POLICY IF EXISTS "Public insert/update access for incidents" ON public.incidents;
DROP POLICY IF EXISTS "RBAC Incidents Modify" ON public.incidents;
DROP POLICY IF EXISTS "Tenant Incidents Select" ON public.incidents;
DROP POLICY IF EXISTS "Tenant Incidents Manage" ON public.incidents;
CREATE POLICY "Tenant Incidents Select" ON public.incidents
    FOR SELECT USING (auth.uid() IS NOT NULL AND owner_id = auth.uid());
CREATE POLICY "Tenant Incidents Manage" ON public.incidents
    FOR ALL
    USING (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD', 'ANALYST'))
    WITH CHECK (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD', 'ANALYST'));

-- Security Rules
DROP POLICY IF EXISTS "Public select access for security_rules" ON public.security_rules;
DROP POLICY IF EXISTS "Public manage access for security_rules" ON public.security_rules;
DROP POLICY IF EXISTS "RBAC Security Rules Manage" ON public.security_rules;
DROP POLICY IF EXISTS "Tenant Security Rules Select" ON public.security_rules;
DROP POLICY IF EXISTS "Tenant Security Rules Manage" ON public.security_rules;
CREATE POLICY "Tenant Security Rules Select" ON public.security_rules
    FOR SELECT USING (auth.uid() IS NOT NULL AND owner_id = auth.uid());
CREATE POLICY "Tenant Security Rules Manage" ON public.security_rules
    FOR ALL
    USING (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD'))
    WITH CHECK (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD'));

-- Threat Indicators & Notifications & Response Actions & Audit Logs
DROP POLICY IF EXISTS "Public select access for threat_indicators" ON public.threat_indicators;
DROP POLICY IF EXISTS "Tenant Threat Indicators Select" ON public.threat_indicators;
DROP POLICY IF EXISTS "Tenant Threat Indicators Manage" ON public.threat_indicators;
CREATE POLICY "Tenant Threat Indicators Select" ON public.threat_indicators
    FOR SELECT USING (auth.uid() IS NOT NULL AND owner_id = auth.uid());
CREATE POLICY "Tenant Threat Indicators Manage" ON public.threat_indicators
    FOR ALL
    USING (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD', 'ANALYST'))
    WITH CHECK (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD', 'ANALYST'));

DROP POLICY IF EXISTS "RBAC Response Actions Select" ON public.response_actions;
DROP POLICY IF EXISTS "RBAC Response Actions Manage" ON public.response_actions;
DROP POLICY IF EXISTS "Tenant Response Actions Select" ON public.response_actions;
DROP POLICY IF EXISTS "Tenant Response Actions Manage" ON public.response_actions;
CREATE POLICY "Tenant Response Actions Select" ON public.response_actions
    FOR SELECT USING (auth.uid() IS NOT NULL AND owner_id = auth.uid());
CREATE POLICY "Tenant Response Actions Manage" ON public.response_actions
    FOR ALL
    USING (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD'))
    WITH CHECK (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD'));

DROP POLICY IF EXISTS "Tenant Notifications Select" ON public.notifications;
DROP POLICY IF EXISTS "Tenant Notifications Manage" ON public.notifications;
CREATE POLICY "Tenant Notifications Select" ON public.notifications
    FOR SELECT USING (auth.uid() IS NOT NULL AND owner_id = auth.uid());
CREATE POLICY "Tenant Notifications Manage" ON public.notifications
    FOR ALL
    USING (auth.uid() IS NOT NULL AND owner_id = auth.uid())
    WITH CHECK (auth.uid() IS NOT NULL AND owner_id = auth.uid());

DROP POLICY IF EXISTS "Tenant Audit Logs Select" ON public.audit_logs;
DROP POLICY IF EXISTS "Tenant Audit Logs Insert" ON public.audit_logs;
CREATE POLICY "Tenant Audit Logs Select" ON public.audit_logs
    FOR SELECT USING (auth.uid() IS NOT NULL AND owner_id = auth.uid());
CREATE POLICY "Tenant Audit Logs Insert" ON public.audit_logs
    FOR INSERT WITH CHECK (auth.uid() IS NOT NULL AND owner_id = auth.uid());

DROP POLICY IF EXISTS "Select security knowledge embeddings" ON public.security_knowledge_embeddings;
DROP POLICY IF EXISTS "RBAC Manage security knowledge embeddings" ON public.security_knowledge_embeddings;
DROP POLICY IF EXISTS "Tenant Knowledge Select" ON public.security_knowledge_embeddings;
DROP POLICY IF EXISTS "Tenant Knowledge Manage" ON public.security_knowledge_embeddings;
CREATE POLICY "Tenant Knowledge Select" ON public.security_knowledge_embeddings
    FOR SELECT USING (auth.uid() IS NOT NULL AND owner_id = auth.uid());
CREATE POLICY "Tenant Knowledge Manage" ON public.security_knowledge_embeddings
    FOR ALL
    USING (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD', 'ANALYST'))
    WITH CHECK (auth.uid() IS NOT NULL AND owner_id = auth.uid() AND public.get_user_role() IN ('ADMIN', 'SOC_LEAD', 'ANALYST'));

-- ==========================================
-- 4. UPDATE SECURITY DEFINER RPCs FOR TENANT ISOLATION
-- ==========================================
CREATE OR REPLACE FUNCTION public.transition_alert_status(
    p_alert_id UUID,
    p_new_status TEXT,
    p_expected_version INTEGER,
    p_reason TEXT DEFAULT NULL,
    p_assigned_to TEXT DEFAULT NULL
)
RETURNS public.alerts AS $$
DECLARE
    v_uid UUID;
    v_role TEXT;
    v_actor_email TEXT;
    v_actor_name TEXT;
    v_alert public.alerts;
    v_updated public.alerts;
BEGIN
    v_uid := auth.uid();
    v_actor_email := auth.jwt() ->> 'email';

    IF v_uid IS NULL THEN
        RAISE EXCEPTION 'UNAUTHORIZED: Authenticated user session required.'
            USING ERRCODE = '42501';
    END IF;

    SELECT role, name INTO v_role, v_actor_name
    FROM public.user_profiles
    WHERE user_id = v_uid OR (v_actor_email IS NOT NULL AND email = v_actor_email)
    LIMIT 1;

    IF v_role IS NULL OR v_role NOT IN ('ADMIN', 'SOC_LEAD', 'ANALYST') THEN
        RAISE EXCEPTION 'UNAUTHORIZED: Role % is not permitted to transition alert statuses.', COALESCE(v_role, 'ANONYMOUS')
            USING ERRCODE = '42501';
    END IF;

    SELECT * INTO v_alert
    FROM public.alerts
    WHERE id = p_alert_id AND owner_id = v_uid
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'NOT_FOUND: Alert % does not exist for your tenant.', p_alert_id
            USING ERRCODE = 'P0002';
    END IF;

    IF COALESCE(v_alert.version, 1) <> p_expected_version THEN
        RAISE EXCEPTION 'CONFLICT: Alert % was modified concurrently (current v%, expected v%). Reload before retrying.',
            p_alert_id, COALESCE(v_alert.version, 1), p_expected_version
            USING ERRCODE = '40001';
    END IF;

    IF NOT public.is_valid_alert_transition(v_alert.status, p_new_status) THEN
        RAISE EXCEPTION 'INVALID_TRANSITION: Transition from % to % is not permitted.',
            v_alert.status, p_new_status
            USING ERRCODE = '22023';
    END IF;

    UPDATE public.alerts
    SET
        status = p_new_status,
        reviewed_by = COALESCE(v_actor_email, v_actor_name, 'AUTHENTICATED_ANALYST'),
        reviewed_at = now(),
        updated_by = COALESCE(v_actor_email, v_actor_name, 'AUTHENTICATED_ANALYST'),
        assigned_to = COALESCE(p_assigned_to, assigned_to)
    WHERE id = p_alert_id
      AND owner_id = v_uid
      AND COALESCE(version, 1) = p_expected_version
    RETURNING * INTO v_updated;

    INSERT INTO public.alert_status_history (
        alert_id, owner_id, previous_status, new_status, changed_by,
        changed_by_name, changed_by_role, reason, version_after
    ) VALUES (
        p_alert_id, v_uid, v_alert.status, v_updated.status,
        COALESCE(v_actor_email, 'AUTHENTICATED_ANALYST'), v_actor_name,
        v_role, NULLIF(trim(COALESCE(p_reason, '')), ''), v_updated.version
    );

    INSERT INTO public.audit_logs (
        owner_id, "user", action, entity, old_value, new_value, timestamp
    ) VALUES (
        v_uid,
        COALESCE(v_actor_email, v_actor_name, 'AUTHENTICATED_ANALYST'),
        'ALERT_STATUS_CHANGED',
        p_alert_id::TEXT,
        jsonb_build_object('status', v_alert.status, 'version', v_alert.version),
        jsonb_build_object('status', v_updated.status, 'version', v_updated.version, 'reason', p_reason),
        now()
    );

    RETURN v_updated;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public;

CREATE OR REPLACE FUNCTION public.add_alert_note(
    p_alert_id UUID,
    p_note TEXT
)
RETURNS public.alert_notes AS $$
DECLARE
    v_uid UUID;
    v_role TEXT;
    v_actor_email TEXT;
    v_actor_name TEXT;
    v_trimmed TEXT;
    v_inserted public.alert_notes;
BEGIN
    v_uid := auth.uid();
    IF v_uid IS NULL THEN
        RAISE EXCEPTION 'UNAUTHORIZED: Authenticated user session required.'
            USING ERRCODE = '42501';
    END IF;

    v_trimmed := trim(COALESCE(p_note, ''));
    IF char_length(v_trimmed) = 0 THEN
        RAISE EXCEPTION 'VALIDATION_ERROR: Investigation note cannot be empty.'
            USING ERRCODE = '22023';
    END IF;

    v_actor_email := auth.jwt() ->> 'email';
    SELECT role, name INTO v_role, v_actor_name
    FROM public.user_profiles
    WHERE user_id = v_uid OR (v_actor_email IS NOT NULL AND email = v_actor_email)
    LIMIT 1;

    IF v_role IS NULL OR v_role NOT IN ('ADMIN', 'SOC_LEAD', 'ANALYST') THEN
        RAISE EXCEPTION 'UNAUTHORIZED: Role % is not permitted to add investigation notes.', COALESCE(v_role, 'ANONYMOUS')
            USING ERRCODE = '42501';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM public.alerts WHERE id = p_alert_id AND owner_id = v_uid) THEN
        RAISE EXCEPTION 'NOT_FOUND: Alert % not accessible for your tenant.', p_alert_id
            USING ERRCODE = 'P0002';
    END IF;

    INSERT INTO public.alert_notes (
        alert_id, owner_id, author_email, author_name, author_role, note
    ) VALUES (
        p_alert_id, v_uid, COALESCE(v_actor_email, 'AUTHENTICATED_ANALYST'),
        v_actor_name, v_role, v_trimmed
    )
    RETURNING * INTO v_inserted;

    INSERT INTO public.audit_logs (
        owner_id, "user", action, entity, old_value, new_value, timestamp
    ) VALUES (
        v_uid,
        COALESCE(v_actor_email, v_actor_name, 'AUTHENTICATED_ANALYST'),
        'ALERT_NOTE_ADDED',
        p_alert_id::TEXT,
        NULL,
        jsonb_build_object('note_id', v_inserted.id, 'note_length', char_length(v_trimmed)),
        now()
    );

    RETURN v_inserted;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public;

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
