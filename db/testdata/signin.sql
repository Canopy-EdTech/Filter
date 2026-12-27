-- A copy of internal/database/migrations/002_signin.sql in the Dashboard
-- repository, which owns these tables.
CREATE SCHEMA signin;

-- Written by canopy-signin when it starts.
CREATE TABLE signin.settings (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    login_url TEXT NOT NULL CHECK (login_url ~ '^https?://')
);

-- The products people sign in to. Each one registers itself.
CREATE TABLE signin.services (
    id           TEXT PRIMARY KEY CHECK (id <> ''),
    complete_url TEXT NOT NULL CHECK (complete_url ~ '^https?://') -- where browsers return with a code
);

-- One-time codes. A service deletes a code to find out who signed in, and must
-- only accept codes that carry its own name.
CREATE TABLE signin.codes (
    code_hash  BYTEA PRIMARY KEY, -- SHA-256
    service    TEXT NOT NULL REFERENCES signin.services(id) ON DELETE CASCADE,
    username   TEXT NOT NULL CHECK (username = lower(username)),
    expires_at TIMESTAMPTZ NOT NULL
);
