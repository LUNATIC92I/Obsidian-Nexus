-- Make the audit trail append-only for the application role, in addition to the hash chain.
-- Run as the database owner/superuser after the API created the schema:
--   docker compose exec -T postgres psql -U "$POSTGRES_USER" -d onx < infrastructure/database/harden.sql
CREATE OR REPLACE FUNCTION onx_audit_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only';
END $$;

DROP TRIGGER IF EXISTS audit_log_no_update ON audit_log;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION onx_audit_immutable();

DROP TRIGGER IF EXISTS custody_no_update ON custody_entries;
CREATE TRIGGER custody_no_update BEFORE UPDATE OR DELETE ON custody_entries
  FOR EACH ROW EXECUTE FUNCTION onx_audit_immutable();
