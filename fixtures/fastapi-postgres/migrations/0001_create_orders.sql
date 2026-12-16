CREATE TABLE IF NOT EXISTS public.orders (
  id uuid PRIMARY KEY,
  account_id uuid NOT NULL,
  currency char(3) NOT NULL DEFAULT 'USD',
  amount_cents integer NOT NULL CHECK (amount_cents >= 0),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_orders_account_id ON public.orders (account_id);
