-- Apply with psql autocommit, never inside a transaction (VACUUM requirement).
-- No customer deletion, subscription changes, or durability weakening.
\set ON_ERROR_STOP on
SET lock_timeout = '2s';
SET statement_timeout = '45s';
SET vacuum_cost_delay = '5ms';
VACUUM (ANALYZE) client_inbounds;
VACUUM (ANALYZE) client_traffics;
VACUUM (ANALYZE) node_client_traffics;
ANALYZE settings;
ANALYZE o3_client_sync_outbox;
ALTER TABLE client_inbounds SET (
    autovacuum_analyze_threshold = 100,
    autovacuum_analyze_scale_factor = 0.02,
    autovacuum_vacuum_threshold = 100,
    autovacuum_vacuum_scale_factor = 0.05
);
-- Roll back table tuning only, if needed:
-- ALTER TABLE client_inbounds RESET (
--   autovacuum_analyze_threshold, autovacuum_analyze_scale_factor,
--   autovacuum_vacuum_threshold, autovacuum_vacuum_scale_factor);
