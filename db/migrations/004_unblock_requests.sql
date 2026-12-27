-- Gives every block an ID that people can pass on to staff.
ALTER TABLE access_log ADD COLUMN request_id TEXT;
CREATE INDEX idx_access_log_request ON access_log (request_id) WHERE request_id IS NOT NULL;

-- Blocked pages that people asked to have unblocked. The filter adds them as
-- pending; the dashboard answers them. The details are copied from access_log.
CREATE TABLE unblock_requests (
    request_id   TEXT PRIMARY KEY,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    blocked_at   TIMESTAMPTZ NOT NULL,
    client_ip    INET,
    user_name    TEXT,
    group_id     INTEGER NOT NULL, -- no foreign key: requests outlive groups
    host         TEXT NOT NULL,
    url          TEXT,
    reason       TEXT,
    status       TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'refused')),
    decided_by   TEXT,
    decided_at   TIMESTAMPTZ
);
-- Asking again for the same site changes nothing while the first is waiting.
CREATE UNIQUE INDEX idx_unblock_requests_pending
    ON unblock_requests (host, COALESCE(user_name, host(client_ip), '')) WHERE status = 'pending';

-- As before, but requests are deleted along with the history they came from.
CREATE OR REPLACE FUNCTION maintain_access_log(p_now TIMESTAMPTZ DEFAULT now()) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE
    today     DATE := (p_now AT TIME ZONE 'UTC')::date;
    keep_days INTEGER;
    day       DATE;
    part      TEXT;
BEGIN
    PERFORM pg_advisory_xact_lock('access_log'::regclass::oid::bigint);

    FOR i IN -1..7 LOOP
        day := today + i;
        part := 'access_log_' || to_char(day, 'YYYYMMDD');
        IF to_regclass(part) IS NULL THEN
            EXECUTE format('CREATE TABLE %I PARTITION OF access_log FOR VALUES FROM (%L) TO (%L)',
                part, day || ' 00:00:00+00', (day + 1) || ' 00:00:00+00');
        END IF;
    END LOOP;

    SELECT retention_days INTO keep_days FROM log_settings;
    IF keep_days IS NULL THEN
        RETURN; -- no setting: never delete by guesswork
    END IF;
    FOR part IN
        SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
        WHERE i.inhparent = 'access_log'::regclass AND c.relname ~ '^access_log_[0-9]{8}$'
    LOOP
        IF to_date(right(part, 8), 'YYYYMMDD') < today - keep_days THEN
            EXECUTE format('DROP TABLE %I', part);
        END IF;
    END LOOP;
    DELETE FROM access_log_gaps WHERE recorded_at < p_now - make_interval(days => keep_days);
    DELETE FROM unblock_requests WHERE blocked_at < p_now - make_interval(days => keep_days);
END;
$$;
