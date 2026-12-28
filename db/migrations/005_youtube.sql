-- Rules for YouTube channels, categories and videos. Their patterns are the ID
-- of the channel or video, or the English name of the category; label is a
-- readable name for them.
ALTER TABLE rules
    DROP CONSTRAINT rules_type_check,
    ADD CONSTRAINT rules_type_check CHECK (type IN ('domain', 'keyword', 'youtube_channel', 'youtube_category', 'youtube_video')),
    ADD CONSTRAINT rules_youtube_action CHECK (type NOT LIKE 'youtube%' OR action IN ('block', 'accept')),
    ADD COLUMN label TEXT;

ALTER TABLE groups
    -- Only videos that a rule accepts can be watched.
    ADD COLUMN youtube_only_allowed  BOOLEAN NOT NULL DEFAULT FALSE,
    -- 'hide' removes the Shorts player and feed, 'block' the videos too.
    ADD COLUMN youtube_shorts        TEXT NOT NULL DEFAULT 'allow' CHECK (youtube_shorts IN ('allow', 'hide', 'block')),
    ADD COLUMN youtube_hide_comments BOOLEAN NOT NULL DEFAULT FALSE;

-- What blocked videos and channels are called, so that staff can tell what
-- they are asked to unblock. IDs of channels start with UC.
CREATE TABLE youtube_items (
    id           TEXT PRIMARY KEY,
    title        TEXT NOT NULL,
    channel_id   TEXT,
    channel_name TEXT,
    category     TEXT,
    seen_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- The video or channel a block is about. No foreign key: its details may be
-- unknown.
ALTER TABLE access_log ADD COLUMN youtube_id TEXT;
ALTER TABLE unblock_requests ADD COLUMN youtube_id TEXT;

-- On YouTube, asking for one video is not asking for another.
DROP INDEX idx_unblock_requests_pending;
CREATE UNIQUE INDEX idx_unblock_requests_pending
    ON unblock_requests (host, COALESCE(user_name, host(client_ip), ''), COALESCE(youtube_id, '')) WHERE status = 'pending';

-- As before, but also forgets videos nobody has come across for as long.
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
    DELETE FROM youtube_items WHERE seen_at < p_now - make_interval(days => keep_days);
END;
$$;
