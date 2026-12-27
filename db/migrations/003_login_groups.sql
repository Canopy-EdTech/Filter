-- Puts people in a group by the groups their login provider says they are in.
-- If several match, the one with the lowest position wins. People listed in
-- users keep the group given there. Names are stored in lower case.
CREATE TABLE login_groups (
    name     TEXT PRIMARY KEY CHECK (name <> '' AND name = lower(name)),
    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE RESTRICT,
    position SERIAL
);
CREATE INDEX idx_login_groups_group_id ON login_groups(group_id);

-- What the provider said when this person signed in.
ALTER TABLE client_sessions ADD COLUMN login_groups TEXT[] NOT NULL DEFAULT '{}';
