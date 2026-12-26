CREATE TABLE groups (
    id   SERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE CHECK (name <> '')
);

-- Group 1 applies to every client outside group_networks, so it must exist.
INSERT INTO groups (name) VALUES ('Default');

-- Which client networks belong to which group; the most specific network wins.
-- IPv4 ranges must be written as IPv4, not as ::ffff:a.b.c.d.
CREATE TABLE group_networks (
    network  CIDR PRIMARY KEY CHECK (NOT (network <<= '::ffff:0.0.0.0/96'::cidr)),
    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE RESTRICT
);

CREATE TABLE rules (
    id      SERIAL PRIMARY KEY,
    type    VARCHAR(16) NOT NULL CHECK (type IN ('domain', 'keyword')),
    pattern TEXT NOT NULL,
    action  VARCHAR(16) NOT NULL CHECK (action IN ('block', 'accept'))
);

CREATE TABLE rule_schedules (
    rule_id    INTEGER NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
    start_time TIME NOT NULL,
    end_time   TIME NOT NULL,
    days_mask  INTEGER NOT NULL -- bit 0 = Monday ... bit 6 = Sunday (ISODOW - 1)
);

CREATE TABLE rule_groups (
    rule_id  INTEGER NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE RESTRICT
);

CREATE INDEX idx_group_networks_group_id ON group_networks(group_id);
CREATE INDEX idx_rule_groups_group_id ON rule_groups(group_id);
CREATE INDEX idx_rule_schedules_rule_id ON rule_schedules(rule_id);

-- Browsing history written by the filter: page visits, blocked requests and
-- connections to accepted sites. Partitioned by UTC day so that old logs can
-- be dropped instantly; maintain_access_log() manages the partitions.
CREATE TABLE access_log (
    id        BIGINT GENERATED ALWAYS AS IDENTITY,
    logged_at TIMESTAMPTZ NOT NULL,
    client_ip INET,
    user_name TEXT,             -- NULL if nobody was signed in
    group_id  INTEGER NOT NULL, -- no foreign key: history outlives groups
    kind      TEXT NOT NULL CHECK (kind IN ('visit', 'prefetch', 'block', 'tunnel')),
    method    TEXT NOT NULL,
    host      TEXT NOT NULL,
    url       TEXT,             -- NULL for tunnels, which are never decrypted
    status    INTEGER,
    reason    TEXT,             -- which rule matched, for blocks
    PRIMARY KEY (logged_at, id)
) PARTITION BY RANGE (logged_at);

CREATE INDEX idx_access_log_client ON access_log (client_ip, logged_at);
CREATE INDEX idx_access_log_host ON access_log (host, logged_at);

-- Entries the filter had to discard, e.g. during a long database outage.
CREATE TABLE access_log_gaps (
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    dropped     BIGINT NOT NULL CHECK (dropped > 0)
);

-- A single row of settings. Lowering retention_days permanently deletes older
-- logs the next time maintenance runs (at startup and hourly).
CREATE TABLE log_settings (
    singleton      BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    retention_days INTEGER NOT NULL DEFAULT 365 CHECK (retention_days BETWEEN 1 AND 3650)
);
INSERT INTO log_settings DEFAULT VALUES;

-- Creates partitions from yesterday to a week ahead and drops expired ones.
CREATE FUNCTION maintain_access_log(p_now TIMESTAMPTZ DEFAULT now()) RETURNS void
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
END;
$$;

-- Which person is using which client address. The filter reads these tables;
-- canopy-signin and canopy-radius (and the filter itself, when a browser
-- completes a sign-in) write sessions to them.

-- Clients in these groups must sign in before they can browse.
ALTER TABLE groups ADD COLUMN require_sign_in BOOLEAN NOT NULL DEFAULT FALSE;

-- People who belong to a particular group. Anyone signed in but not listed
-- gets the group of the network they are on. Names are stored in lower case.
CREATE TABLE users (
    username TEXT PRIMARY KEY CHECK (username <> '' AND username = lower(username)),
    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE RESTRICT
);
CREATE INDEX idx_users_group_id ON users(group_id);

-- Current sessions, one per address. History is kept in access_log.
CREATE TABLE client_sessions (
    ip         INET PRIMARY KEY,
    username   TEXT NOT NULL CHECK (username <> '' AND username = lower(username)),
    source     TEXT NOT NULL CHECK (source IN ('oidc', 'radius')),
    source_id  TEXT NOT NULL DEFAULT '', -- the RADIUS accounting session
    started_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,     -- when the source last reported it
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_client_sessions_source ON client_sessions(source, source_id);

-- One-time codes that carry a completed OpenID Connect sign-in from
-- canopy-signin to the filter, which knows the browser's real address.
CREATE TABLE sign_in_codes (
    code_hash  BYTEA PRIMARY KEY,
    username   TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

-- A single row of settings for browser sign-ins.
CREATE TABLE sign_in_settings (
    singleton    BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    login_url    TEXT CHECK (login_url ~ '^https?://'), -- e.g. https://signin.example.org/login
    idle_minutes INTEGER NOT NULL DEFAULT 30 CHECK (idle_minutes BETWEEN 2 AND 1440),
    max_hours    INTEGER NOT NULL DEFAULT 10 CHECK (max_hours BETWEEN 1 AND 720)
);
INSERT INTO sign_in_settings DEFAULT VALUES;

-- Search engines and YouTube only show filtered results to groups with these
-- switched on.
ALTER TABLE groups
    ADD COLUMN safe_search  BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN youtube_mode TEXT NOT NULL DEFAULT 'off' CHECK (youtube_mode IN ('off', 'moderate', 'strict'));
