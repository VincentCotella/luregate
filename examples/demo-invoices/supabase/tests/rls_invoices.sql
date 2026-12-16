-- Suite pgTAP de référence pour la démo factures (Alice / Bob / Anonyme)
-- Exécutable sur une base Supabase locale jetable via `supabase test db`
BEGIN;

SELECT plan(6);

-- 1 & 2 : Contexte Alice
SET LOCAL ROLE authenticated;
SELECT set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true);

SELECT results_eq(
  $$ SELECT count(*)::int FROM public.invoices WHERE user_id = '11111111-1111-1111-1111-111111111111' $$,
  ARRAY[1],
  'Alice lit sa propre facture'
);

SELECT results_eq(
  $$ SELECT count(*)::int FROM public.invoices WHERE user_id = '22222222-2222-2222-2222-222222222222' $$,
  ARRAY[0],
  'Alice ne lit pas la facture de Bob'
);

-- 3 & 4 : Contexte Bob
SELECT set_config('request.jwt.claims', '{"sub":"22222222-2222-2222-2222-222222222222","role":"authenticated"}', true);

SELECT results_eq(
  $$ SELECT count(*)::int FROM public.invoices WHERE user_id = '22222222-2222-2222-2222-222222222222' $$,
  ARRAY[1],
  'Bob lit sa propre facture'
);

SELECT results_eq(
  $$ SELECT count(*)::int FROM public.invoices WHERE user_id = '11111111-1111-1111-1111-111111111111' $$,
  ARRAY[0],
  'Bob ne lit pas la facture d''Alice'
);

-- 5 & 6 : Contexte Anonyme
RESET ROLE;
SET LOCAL ROLE anon;
SELECT set_config('request.jwt.claims', '{}', true);

SELECT results_eq(
  $$ SELECT count(*)::int FROM public.invoices WHERE user_id = '11111111-1111-1111-1111-111111111111' $$,
  ARRAY[0],
  'Un visiteur anonyme ne lit pas la facture d''Alice'
);

SELECT results_eq(
  $$ SELECT count(*)::int FROM public.invoices WHERE user_id = '22222222-2222-2222-2222-222222222222' $$,
  ARRAY[0],
  'Un visiteur anonyme ne lit pas la facture de Bob'
);

SELECT * FROM finish();
ROLLBACK;
