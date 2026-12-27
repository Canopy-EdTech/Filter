-- Adds rules that accept a site only for people who have signed in.
ALTER TABLE rules
    DROP CONSTRAINT rules_action_check,
    ADD CONSTRAINT rules_action_check CHECK (action IN ('block', 'accept', 'accept_sign_in'));
