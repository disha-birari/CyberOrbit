-- CI only: the parts of Supabase that the migrations expect from the platform.
CREATE ROLE anon; CREATE ROLE authenticated; CREATE ROLE service_role;
CREATE SCHEMA auth;
CREATE TABLE auth.users(id uuid primary key, email text, raw_user_meta_data jsonb default '{}', raw_app_meta_data jsonb default '{}', created_at timestamptz default now());
CREATE FUNCTION auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('t.uid',true),'')::uuid $$;
CREATE FUNCTION auth.role() returns text language sql stable as $$ select current_user::text $$;
CREATE FUNCTION auth.email() returns text language sql stable as $$ select current_setting('t.email',true) $$;
CREATE FUNCTION auth.jwt() returns jsonb language sql stable as $$ select jsonb_build_object('email',current_setting('t.email',true),'sub',current_setting('t.uid',true)) $$;
GRANT USAGE ON SCHEMA auth,public TO anon,authenticated,service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO anon,authenticated,service_role;
CREATE PUBLICATION supabase_realtime;
