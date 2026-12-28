-- Migration SasPay : colonnes additionnelles à sub_payments
-- Exécution : psql -U <utilisateur> -d <base> -h <hôte> -v ON_ERROR_STOP=1 -f migration_saspay.sql

BEGIN;
  ALTER TABLE sub_payments ADD COLUMN IF NOT EXISTS saspay_session_id TEXT;
  ALTER TABLE sub_payments ADD COLUMN IF NOT EXISTS saspay_transaction_id TEXT;
  ALTER TABLE sub_payments ADD COLUMN processed_at BIGINT;
COMMIT;