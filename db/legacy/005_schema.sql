-- Moves the filter's tables out of the public schema, and leaves sign-in to
-- canopy-signin, which has its own tables.

DO $$
DECLARE part REGCLASS;
BEGIN
    FOR part IN SELECT inhrelid::regclass FROM pg_inherits WHERE inhparent = 'public.access_log'::regclass LOOP
        EXECUTE format('ALTER TABLE %s SET SCHEMA filter', part);
    END LOOP;
END;
$$;
ALTER TABLE access_log SET SCHEMA filter;
ALTER TABLE access_log_gaps SET SCHEMA filter;
ALTER TABLE log_settings SET SCHEMA filter;
ALTER TABLE groups SET SCHEMA filter;
ALTER TABLE group_networks SET SCHEMA filter;
ALTER TABLE rules SET SCHEMA filter;
ALTER TABLE rule_schedules SET SCHEMA filter;
ALTER TABLE rule_groups SET SCHEMA filter;
ALTER TABLE users SET SCHEMA filter;
ALTER TABLE client_sessions SET SCHEMA filter;
ALTER TABLE sign_in_settings SET SCHEMA filter;
ALTER FUNCTION maintain_access_log(TIMESTAMPTZ) SET SCHEMA filter;

DROP TABLE sign_in_codes; -- they only last a minute

ALTER TABLE filter.sign_in_settings ADD COLUMN browser_sign_in BOOLEAN NOT NULL DEFAULT TRUE;
UPDATE filter.sign_in_settings SET browser_sign_in = login_url IS NOT NULL;
ALTER TABLE filter.sign_in_settings DROP COLUMN login_url;
