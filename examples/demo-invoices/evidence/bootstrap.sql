-- Pre-migration bootstrap for Luregate's local disposable PostgreSQL + pgTAP run.
-- Assumes the cluster-level roles `anon` and `authenticated` already exist without
-- SUPERUSER or BYPASSRLS privileges.

CREATE EXTENSION pgtap;

CREATE SCHEMA auth;

CREATE FUNCTION auth.uid()
RETURNS uuid
LANGUAGE sql
STABLE
AS $$
  SELECT nullif(
    (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub'),
    ''
  )::uuid;
$$;

GRANT USAGE ON SCHEMA public TO anon, authenticated;
GRANT USAGE ON SCHEMA auth TO anon, authenticated;
GRANT EXECUTE ON FUNCTION auth.uid() TO anon, authenticated;
