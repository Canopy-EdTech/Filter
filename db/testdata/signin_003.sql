-- The groups that the identity provider says the person is in, in lower case.
ALTER TABLE signin.codes ADD COLUMN groups TEXT[] NOT NULL DEFAULT '{}';
