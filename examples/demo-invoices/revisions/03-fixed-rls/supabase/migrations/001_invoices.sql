-- Révision 03 (corrigée) : RLS active + isolation stricte par propriétaire pour authenticated, aucun accès anon.
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  reference text NOT NULL,
  amount_cents integer NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

CREATE POLICY "owner_read_own_invoices"
  ON public.invoices
  FOR SELECT
  TO authenticated
  USING ((select auth.uid()) = user_id);
