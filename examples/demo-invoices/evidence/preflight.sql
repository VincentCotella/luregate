-- Post-migration grants and setup preflight for the demo-invoices evidence run.
-- Emulates Supabase's default SELECT grant on public tables so PostgreSQL evaluates
-- RLS policies for `anon` and `authenticated` instead of aborting on table ACLs,
-- then fails loudly if any test fixture invariant is broken.

GRANT SELECT ON TABLE public.invoices TO anon, authenticated;

DO $$
DECLARE
  total_rows integer;
  alice_rows integer;
  bob_rows integer;
  non_bypass_roles integer;
  pgtap_installed integer;
BEGIN
  SELECT count(*)
    INTO pgtap_installed
    FROM pg_extension
   WHERE extname = 'pgtap';

  IF pgtap_installed <> 1 THEN
    RAISE EXCEPTION 'pgtap extension is not installed in the test database';
  END IF;

  SELECT count(*),
         count(*) FILTER (WHERE user_id = '11111111-1111-1111-1111-111111111111'),
         count(*) FILTER (WHERE user_id = '22222222-2222-2222-2222-222222222222')
    INTO total_rows, alice_rows, bob_rows
    FROM public.invoices;

  IF total_rows <> 2 OR alice_rows <> 1 OR bob_rows <> 1 THEN
    RAISE EXCEPTION 'Expected 2 seeded rows in public.invoices (1 Alice, 1 Bob), got total=%, alice=%, bob=%',
      total_rows, alice_rows, bob_rows;
  END IF;

  SELECT count(*)
    INTO non_bypass_roles
    FROM pg_roles
   WHERE rolname IN ('anon', 'authenticated')
     AND NOT rolsuper
     AND NOT rolbypassrls;

  IF non_bypass_roles <> 2 THEN
    RAISE EXCEPTION 'Expected anon and authenticated roles without SUPERUSER or BYPASSRLS';
  END IF;

  PERFORM set_config(
    'request.jwt.claims',
    '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}',
    true
  );
  IF auth.uid() IS DISTINCT FROM '11111111-1111-1111-1111-111111111111'::uuid THEN
    RAISE EXCEPTION 'auth.uid() failed to resolve Alice JWT sub claim';
  END IF;

  PERFORM set_config(
    'request.jwt.claims',
    '{"sub":"22222222-2222-2222-2222-222222222222","role":"authenticated"}',
    true
  );
  IF auth.uid() IS DISTINCT FROM '22222222-2222-2222-2222-222222222222'::uuid THEN
    RAISE EXCEPTION 'auth.uid() failed to resolve Bob JWT sub claim';
  END IF;

  PERFORM set_config('request.jwt.claims', '{}', true);
  IF auth.uid() IS NOT NULL THEN
    RAISE EXCEPTION 'auth.uid() must return NULL when request.jwt.claims is empty';
  END IF;
END;
$$;
