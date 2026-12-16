-- Révision 01 (cassée) : l'assistant IA a créé la table invoices et une politique trop permissive pour débloquer l'export.
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  reference text NOT NULL,
  amount_cents integer NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

-- Erreur classique de vibe coding : USING (true) autorise Bob à lire les factures d'Alice !
CREATE POLICY "allow_authenticated_read_invoices"
  ON public.invoices
  FOR SELECT
  TO authenticated
  USING (true);
