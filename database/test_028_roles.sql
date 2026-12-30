-- Self-check for migration 028. Run on a scratch database only: psql -v ON_ERROR_STOP=1 -f ...
BEGIN;
INSERT INTO auth.users(id, email) VALUES
  ('11111111-1111-1111-1111-111111111111', 'lead@test.io'), ('22222222-2222-2222-2222-222222222222', 'viewer@test.io');
INSERT INTO organizations(id, name, slug, created_by) VALUES
  ('aaaaaaaa-0000-0000-0000-000000000000', 't', 'test-028', '11111111-1111-1111-1111-111111111111');
INSERT INTO organization_members(org_id, user_id, role) VALUES
  ('aaaaaaaa-0000-0000-0000-000000000000', '11111111-1111-1111-1111-111111111111', 'ADMIN'),
  ('aaaaaaaa-0000-0000-0000-000000000000', '22222222-2222-2222-2222-222222222222', 'VIEWER');
UPDATE user_profiles SET org_id = 'aaaaaaaa-0000-0000-0000-000000000000';
ALTER TABLE user_profiles DISABLE TRIGGER trg_prevent_self_role_escalation;
UPDATE user_profiles SET role = 'ADMIN' WHERE email = 'lead@test.io';
INSERT INTO alerts(owner_id, org_id, severity, event, ip, asset, attack_vector) VALUES
  ('11111111-1111-1111-1111-111111111111', 'aaaaaaaa-0000-0000-0000-000000000000', 'CRITICAL', 'e', '1.1.1.1', 'db', 'v');
INSERT INTO response_actions(owner_id, org_id, action, target) VALUES
  ('11111111-1111-1111-1111-111111111111', 'aaaaaaaa-0000-0000-0000-000000000000', 'BLOCK_IP', '203.0.113.5');

CREATE FUNCTION pg_temp.denied(q text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE n int;
BEGIN
  EXECUTE q; GET DIAGNOSTICS n = ROW_COUNT;
  IF n > 0 THEN RAISE EXCEPTION 'ALLOWED but should be denied: %', q; END IF;
EXCEPTION WHEN insufficient_privilege THEN NULL;
END $$;

SET LOCAL ROLE authenticated;
SET LOCAL t.uid = '22222222-2222-2222-2222-222222222222';
SET LOCAL t.email = 'viewer@test.io';
SELECT pg_temp.denied($$UPDATE response_actions SET status = 'APPROVED'$$);
SELECT pg_temp.denied($$DELETE FROM alerts$$);
SELECT pg_temp.denied($$INSERT INTO protected_assets(owner_id, cidr, label, reason) VALUES (auth.uid(), '0.0.0.0/0', 'x', 'x')$$);
SELECT pg_temp.denied($$INSERT INTO collector_tokens(owner_id, token_hash, token_prefix) VALUES (auth.uid(), 'h', 'p')$$);
SELECT pg_temp.denied($$INSERT INTO organization_members(org_id, user_id) VALUES ('aaaaaaaa-0000-0000-0000-000000000000', auth.uid())$$);
INSERT INTO audit_logs(owner_id, action, "user", entity) VALUES (auth.uid(), 'LOGIN', 'viewer@test.io', 'u');

SET LOCAL t.uid = '11111111-1111-1111-1111-111111111111';
SET LOCAL t.email = 'lead@test.io';
DO $$
DECLARE n int;
BEGIN
  UPDATE response_actions SET status = 'APPROVED'; GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 1 THEN RAISE EXCEPTION 'ADMIN could not approve'; END IF;
END $$;
SELECT pg_temp.denied($$INSERT INTO audit_logs(owner_id, action, "user", entity) VALUES (auth.uid(), 'RESPONSE_APPROVED', 'x', 'x')$$);
RESET ROLE;
SET LOCAL ROLE anon;
DO $$ BEGIN IF EXISTS (SELECT 1 FROM ai_analyses) THEN RAISE EXCEPTION 'anon can read ai_analyses'; END IF; END $$;
ROLLBACK;
