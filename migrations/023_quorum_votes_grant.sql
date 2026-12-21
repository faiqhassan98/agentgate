-- migration 022 created quorum_votes but omitted the gateway_role grant.
-- Only SELECT and INSERT are needed: no UPDATE or DELETE ever touches this table.
GRANT SELECT, INSERT ON quorum_votes TO gateway_role;
