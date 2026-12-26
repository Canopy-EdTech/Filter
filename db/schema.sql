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
