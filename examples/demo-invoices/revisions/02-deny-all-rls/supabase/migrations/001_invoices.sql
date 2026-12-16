-- Révision 02 (refuse tout) : RLS activée mais la politique SELECT a été supprimée pour "corriger" vite.
-- Résultat : ni Alice ni Bob ne peuvent plus lire leurs propres factures.
CREATE TABLE public.invoices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL,
  reference text NOT NULL,
  amount_cents integer NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;
