-- Executed once by the PostgreSQL container on first start.
-- The application role owns the schema (tables are created by the API at startup).
-- After the first start, run infrastructure/database/harden.sql to make the audit log append-only at the database level.
CREATE EXTENSION IF NOT EXISTS pg_trgm;
