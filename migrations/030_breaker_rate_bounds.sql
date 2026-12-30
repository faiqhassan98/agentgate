-- 030 — bounds on the circuit breaker and the read rate cap, and retired audit
-- key ids that stay recorded.
--
-- Threat model: the agentgate_app login, no keys. It can write circuit_breaker
-- and rate_cap (the gateway itself upserts them). Before this migration:
--   * circuit_breaker.error_count or rate_cap.action_count at 2147483647 made
--     the gateway's next increment fail with "integer out of range". The
--     breaker update runs in the executor's outcome transaction, so a real
--     call's outcome could not be recorded.
--   * A breaker row tripped with no reset_at, or one in the year 3000, blocked
--     the tool for good; a future last_error_at kept a tripped row from being
--     re-armed.
--   * rate_cap rows for future minutes with huge counts made reads escalate
--     when those minutes came; the sweeper only deletes past windows.
-- Now the database bounds every value, so whatever the login leaves ends
-- within a day of it being cut off (the gateway also ignores a trip longer
-- than its own CIRCUIT_BREAKER_RESET_SECONDS, at most 86400, and recover-runs
-- clears both tables):
--   circuit_breaker: error_count 0..1000; last_error_at and tripped_at finite
--     and at most 2 s ahead of the database clock; a tripped row has a
--     reset_at, at most 1 day (+ 2 s) ahead of the clock when written and after
--     tripped_at.
--   rate_cap: action_count 0..1000000; window_start finite and not ahead of
--     the clock (+ 2 s): the gateway only ever writes the current minute.
-- Rows already outside these bounds are deleted (breaker and rate-cap state
-- is short-lived; the gateway rebuilds it from the next failure or call). The
-- counts are reported as NOTICEs.
--
-- audit_key_registry.retired_at: retiring an id (register-audit-keys --retire)
-- now keeps it, marked retired, instead of deleting it. A gateway needs every
-- id that isn't retired in its ring; recover-runs refuses to remove a run
-- whose proposed event names a retired id unless told to
-- (--allow-retired-keys): such a run may be genuine, and can no longer be
-- checked.

-- ---------------------------------------------------------------------------
-- 1. Repair, then bound, circuit_breaker
-- ---------------------------------------------------------------------------
DO $$
DECLARE n int;
BEGIN
  DELETE FROM circuit_breaker
   WHERE error_count NOT BETWEEN 0 AND 1000
      OR (last_error_at IS NOT NULL AND (NOT isfinite(last_error_at) OR last_error_at > clock_timestamp() + interval '2 seconds'))
      OR (tripped_at IS NOT NULL AND (NOT isfinite(tripped_at) OR tripped_at > clock_timestamp() + interval '2 seconds'))
      OR (reset_at IS NOT NULL AND (NOT isfinite(reset_at) OR reset_at > clock_timestamp() + interval '1 day 2 seconds'))
      OR (tripped AND reset_at IS NULL)
      OR (tripped_at IS NOT NULL AND reset_at IS NOT NULL AND reset_at <= tripped_at);
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n > 0 THEN RAISE NOTICE 'migration 030: removed % circuit_breaker row(s) outside the new bounds', n; END IF;
END $$;

ALTER TABLE circuit_breaker
  ADD CONSTRAINT chk_circuit_breaker_error_count CHECK (error_count BETWEEN 0 AND 1000),
  ADD CONSTRAINT chk_circuit_breaker_tripped_reset CHECK (NOT tripped OR reset_at IS NOT NULL),
  ADD CONSTRAINT chk_circuit_breaker_reset_after_trip CHECK (tripped_at IS NULL OR reset_at IS NULL OR reset_at > tripped_at);

CREATE FUNCTION chk_circuit_breaker_times()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  IF NEW.last_error_at IS NOT NULL
     AND (NOT isfinite(NEW.last_error_at) OR NEW.last_error_at > clock_timestamp() + interval '2 seconds') THEN
    RAISE EXCEPTION 'circuit_breaker: last_error_at must be finite and not ahead of the database clock'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.tripped_at IS NOT NULL
     AND (NOT isfinite(NEW.tripped_at) OR NEW.tripped_at > clock_timestamp() + interval '2 seconds') THEN
    RAISE EXCEPTION 'circuit_breaker: tripped_at must be finite and not ahead of the database clock'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.reset_at IS NOT NULL
     AND NEW.reset_at IS DISTINCT FROM (CASE WHEN TG_OP = 'UPDATE' THEN OLD.reset_at END)
     AND (NOT isfinite(NEW.reset_at) OR NEW.reset_at > clock_timestamp() + interval '1 day 2 seconds') THEN
    RAISE EXCEPTION 'circuit_breaker: reset_at must be finite and at most 1 day ahead of the database clock'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION chk_circuit_breaker_times() FROM PUBLIC;

CREATE TRIGGER trig_circuit_breaker_times
  BEFORE INSERT OR UPDATE ON circuit_breaker
  FOR EACH ROW EXECUTE FUNCTION chk_circuit_breaker_times();

-- ---------------------------------------------------------------------------
-- 2. Repair, then bound, rate_cap
-- ---------------------------------------------------------------------------
DO $$
DECLARE n int;
BEGIN
  DELETE FROM rate_cap
   WHERE action_count NOT BETWEEN 0 AND 1000000
      OR NOT isfinite(window_start)
      OR window_start > clock_timestamp() + interval '2 seconds';
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n > 0 THEN RAISE NOTICE 'migration 030: removed % rate_cap row(s) outside the new bounds', n; END IF;
END $$;

ALTER TABLE rate_cap
  ADD CONSTRAINT chk_rate_cap_action_count CHECK (action_count BETWEEN 0 AND 1000000);

CREATE FUNCTION chk_rate_cap_window()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
  IF NOT isfinite(NEW.window_start) OR NEW.window_start > clock_timestamp() + interval '2 seconds' THEN
    RAISE EXCEPTION 'rate_cap: window_start must be finite and not ahead of the database clock'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION chk_rate_cap_window() FROM PUBLIC;

CREATE TRIGGER trig_rate_cap_window
  BEFORE INSERT OR UPDATE OF window_start ON rate_cap
  FOR EACH ROW EXECUTE FUNCTION chk_rate_cap_window();

-- ---------------------------------------------------------------------------
-- 3. Retired audit key ids stay recorded
-- ---------------------------------------------------------------------------
ALTER TABLE audit_key_registry ADD COLUMN retired_at TIMESTAMPTZ;
