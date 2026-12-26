-- Upgrades a database created before the groups and group_networks tables
-- existed. New databases get the same result from schema.sql alone.
BEGIN;

CREATE TABLE groups (
    id   SERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE CHECK (name <> '')
);

-- Keep every group id that rules already refer to; group 1 must always exist.
INSERT INTO groups (id, name) VALUES (1, 'Default');
INSERT INTO groups (id, name)
SELECT DISTINCT group_id, 'Group ' || group_id FROM rule_groups WHERE group_id <> 1;
SELECT setval(pg_get_serial_sequence('groups', 'id'), GREATEST((SELECT max(id) FROM groups), 1));

ALTER TABLE rule_groups
    ADD CONSTRAINT rule_groups_group_id_fkey FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE RESTRICT;

CREATE TABLE group_networks (
    network  CIDR PRIMARY KEY CHECK (NOT (network <<= '::ffff:0.0.0.0/96'::cidr)),
    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE RESTRICT
);

CREATE INDEX idx_group_networks_group_id ON group_networks(group_id);

COMMIT;
