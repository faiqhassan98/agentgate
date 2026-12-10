-- Move statement_timeout and lock_timeout from the per-session connect hook
-- (pool.on('connect')) to a role-level default. This ensures the limits apply
-- even if the application hook fails to fire, and survives connection reuse.
ALTER ROLE agentgate_app SET statement_timeout = '5s';
ALTER ROLE agentgate_app SET lock_timeout      = '3s';
