-- Adds SafeSearch and YouTube Restricted Mode.

ALTER TABLE groups
    ADD COLUMN safe_search  BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN youtube_mode TEXT NOT NULL DEFAULT 'off' CHECK (youtube_mode IN ('off', 'moderate', 'strict'));

