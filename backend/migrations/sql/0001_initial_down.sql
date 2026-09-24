-- Reverts 0001_initial_up.sql. Destroys all application data.
DROP TABLE IF EXISTS app_settings;
DROP TABLE IF EXISTS audit_log;
DROP TABLE IF EXISTS score_events;
DROP TABLE IF EXISTS submission_wallets;
DROP TABLE IF EXISTS submissions;
DROP TABLE IF EXISTS domain_intel;
DROP TABLE IF EXISTS scoring_configs;
DROP TABLE IF EXISTS ctfs;
DROP TABLE IF EXISTS users;
DROP FUNCTION IF EXISTS scamhunt_audit_log_guard();
DROP FUNCTION IF EXISTS scamhunt_valid_tiers(jsonb);
DROP FUNCTION IF EXISTS scamhunt_set_updated_at();
