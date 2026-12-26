-- Adds sign-in. New databases get this from schema.sql.
BEGIN;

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

COMMIT;
