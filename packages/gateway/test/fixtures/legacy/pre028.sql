--
-- PostgreSQL database dump
--


-- Dumped from database version 16.16 (Debian 16.16-1.pgdg13+1)
-- Dumped by pg_dump version 16.16 (Debian 16.16-1.pgdg13+1)

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: public; Type: SCHEMA; Schema: -; Owner: -
--

CREATE SCHEMA public;


--
-- Name: approval_receipts_immutable(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.approval_receipts_immutable() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
  RAISE EXCEPTION 'approval_receipts: rows are immutable';
  RETURN NULL;
END;
$$;


--
-- Name: audit_events_append(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.audit_events_append() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
  h_seq  bigint;
  h_hash text;
BEGIN
  SELECT h.seq_no, h.event_hash INTO h_seq, h_hash
    FROM public.audit_chain_head h WHERE h.id = 1 FOR UPDATE;
  IF h_seq IS NULL THEN
    RAISE EXCEPTION 'audit_events: append refused: audit_chain_head row is missing'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF TG_LEVEL = 'STATEMENT' THEN
    RETURN NULL;
  END IF;
  IF NEW.seq_no IS DISTINCT FROM h_seq + 1 OR NEW.prev_event_hash IS DISTINCT FROM h_hash THEN
    RAISE EXCEPTION 'audit_events: append only at the chain head + 1 (seq_no %), with prev_event_hash equal to the head hash', h_seq + 1
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  UPDATE public.audit_chain_head SET seq_no = NEW.seq_no, event_hash = NEW.event_hash WHERE id = 1;
  RETURN NULL;
END;
$$;


--
-- Name: audit_jsonb_ok(jsonb); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.audit_jsonb_ok(v jsonb) RETURNS boolean
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $_$
  SELECT v IS NULL OR NOT (
    jsonb_path_exists(v, 'strict $.**{32 to last}')
    OR jsonb_path_exists(v, 'strict $.** ? (@.type() == "number" && (@ > 1.7976931348623157e308 || @ < -1.7976931348623157e308))')
  )
$_$;


--
-- Name: audit_lock_head(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.audit_lock_head() RETURNS TABLE(seq_no bigint, event_hash character)
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
  SELECT h.seq_no, h.event_hash FROM public.audit_chain_head h WHERE h.id = 1 FOR UPDATE
$$;


--
-- Name: chk_action_runs_delete(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.chk_action_runs_delete() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
  floor_days INT;
BEGIN
  IF OLD.current_state = 'outcome_unknown' THEN
    RAISE EXCEPTION
      'action_runs: run % in state outcome_unknown may not be deleted', OLD.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  SELECT min_days INTO floor_days FROM public.retention_policy WHERE id = 1;
  IF floor_days IS NULL THEN
    RAISE EXCEPTION 'action_runs: retention_policy is missing; no run may be deleted'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  IF OLD.current_state NOT IN ('executed', 'failed', 'blocked', 'rejected', 'expired')
     OR OLD.retention_delete_at IS NULL
     OR OLD.retention_delete_at > clock_timestamp()
     OR OLD.terminal_at IS NULL
     OR OLD.terminal_at + make_interval(days => floor_days) > clock_timestamp()
  THEN
    RAISE EXCEPTION
      'action_runs: illegal delete of run % in state % (retention_delete_at=%, terminal_at=%, minimum retention % days)',
      OLD.id, OLD.current_state, OLD.retention_delete_at, OLD.terminal_at, floor_days
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  RETURN OLD;
END;
$$;


--
-- Name: chk_action_runs_finite_times(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.chk_action_runs_finite_times() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
  IF NOT (COALESCE(isfinite(NEW.created_at), true)
      AND COALESCE(isfinite(NEW.updated_at), true)
      AND COALESCE(isfinite(NEW.ttl_expires_at), true)
      AND COALESCE(isfinite(NEW.retention_delete_at), true)
      AND COALESCE(isfinite(NEW.terminal_at), true)
      AND COALESCE(isfinite(NEW.execution_claimed_at), true)
      AND COALESCE(isfinite(NEW.result_expires_at), true))
  THEN
    RAISE EXCEPTION 'action_runs: every timestamp must be finite (run %)', NEW.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END;
$$;


--
-- Name: chk_action_runs_insert(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.chk_action_runs_insert() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
  IF NEW.current_state IS DISTINCT FROM 'proposed'
     OR NEW.approved_by          IS NOT NULL
     OR NEW.retention_delete_at  IS NOT NULL
     OR NEW.terminal_at          IS NOT NULL
     OR NEW.execution_claimed_at IS NOT NULL
     OR NEW.execution_result     IS NOT NULL
     OR NEW.result_encrypted     IS NOT NULL
     OR NEW.result_key_id        IS NOT NULL
     OR NEW.result_expires_at    IS NOT NULL
     OR NEW.result_too_large     IS DISTINCT FROM false
     OR NEW.failure_status       IS NOT NULL
     OR NEW.failure_message      IS NOT NULL
  THEN
    RAISE EXCEPTION
      'action_runs: a new run must be inserted as a fresh proposal (state proposed, no decision or execution columns)'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  IF EXISTS (SELECT 1 FROM public.audit_events WHERE action_run_id = NEW.id) THEN
    RAISE EXCEPTION
      'action_runs: run id % already has audit events; a deleted run cannot be re-created', NEW.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  IF EXISTS (SELECT 1 FROM public.approval_receipts WHERE correlation_id = NEW.correlation_id)
     OR EXISTS (SELECT 1 FROM public.audit_events
                 WHERE metadata ? 'correlation_id' AND metadata->>'correlation_id' = NEW.correlation_id)
  THEN
    RAISE EXCEPTION
      'action_runs: correlation_id was already used by another run'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  RETURN NEW;
END;
$$;


--
-- Name: chk_action_runs_update(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.chk_action_runs_update() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
DECLARE
  floor_days INT;
BEGIN
  -- ---- Immutable columns: once written at INSERT they must never change ----
  IF NEW.id                 IS DISTINCT FROM OLD.id
  OR NEW.payload_hash       IS DISTINCT FROM OLD.payload_hash
  OR NEW.tool_name          IS DISTINCT FROM OLD.tool_name
  OR NEW.actor_id           IS DISTINCT FROM OLD.actor_id
  OR NEW.idempotency_key    IS DISTINCT FROM OLD.idempotency_key
  OR NEW.catalog_version    IS DISTINCT FROM OLD.catalog_version
  OR NEW.correlation_id     IS DISTINCT FROM OLD.correlation_id
  OR NEW.created_at         IS DISTINCT FROM OLD.created_at
  OR NEW.ttl_expires_at     IS DISTINCT FROM OLD.ttl_expires_at
  OR NEW.action_class       IS DISTINCT FROM OLD.action_class
  OR NEW.risk_tier          IS DISTINCT FROM OLD.risk_tier
  OR NEW.quorum_threshold   IS DISTINCT FROM OLD.quorum_threshold
  THEN
    RAISE EXCEPTION
      'action_runs: immutable column modified on run %', OLD.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  -- ---- payload_encrypted may only change to NULL (erasure on terminal transition) ----
  IF NEW.payload_encrypted IS NOT NULL
     AND NEW.payload_encrypted IS DISTINCT FROM OLD.payload_encrypted
  THEN
    RAISE EXCEPTION
      'action_runs: payload_encrypted may only be changed to NULL (run %)', OLD.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  -- ---- approved_by: only changes in pending_approval → approved transition ----
  IF NEW.approved_by IS DISTINCT FROM OLD.approved_by THEN
    IF NOT (OLD.current_state = 'pending_approval' AND NEW.current_state = 'approved') THEN
      RAISE EXCEPTION
        'action_runs: approved_by violates no_self_approval or immutability on run %', OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
  END IF;

  -- ---- terminal_at: set here, by the database, when the run becomes terminal ----
  IF NEW.current_state IS DISTINCT FROM OLD.current_state
     AND NEW.current_state IN ('executed', 'failed', 'blocked', 'rejected', 'expired')
  THEN
    NEW.terminal_at := clock_timestamp();
  ELSIF NEW.terminal_at IS DISTINCT FROM OLD.terminal_at THEN
    RAISE EXCEPTION
      'action_runs: terminal_at is set by the database and is immutable (run %)', OLD.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  -- ---- retention_delete_at: set once, in a terminal transition, not before the floor ----
  IF NEW.retention_delete_at IS DISTINCT FROM OLD.retention_delete_at THEN
    IF OLD.retention_delete_at IS NOT NULL THEN
      RAISE EXCEPTION
        'action_runs: retention_delete_at is immutable once set (run %)', OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    IF NEW.current_state IS NOT DISTINCT FROM OLD.current_state
       OR NEW.current_state NOT IN ('executed', 'failed', 'blocked', 'rejected', 'expired')
    THEN
      RAISE EXCEPTION
        'action_runs: retention_delete_at may only be set in a terminal state transition (run %)', OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    SELECT min_days INTO floor_days FROM public.retention_policy WHERE id = 1;
    -- One minute of slack: the gateway computes its value a moment before this trigger runs.
    IF floor_days IS NULL
       OR NEW.retention_delete_at IS NULL
       OR NEW.retention_delete_at < NEW.terminal_at + make_interval(days => floor_days) - interval '1 minute'
    THEN
      RAISE EXCEPTION
        'action_runs: retention_delete_at is before the minimum retention of % days (run %)', floor_days, OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
  END IF;

  -- ---- execution_claimed_at: set once, on an executing run (a claim can't be undone) ----
  IF NEW.execution_claimed_at IS DISTINCT FROM OLD.execution_claimed_at THEN
    IF OLD.execution_claimed_at IS NOT NULL
       OR NEW.execution_claimed_at IS NULL
       OR NEW.current_state <> 'executing'
    THEN
      RAISE EXCEPTION
        'action_runs: execution_claimed_at can be set once, while executing (run %)', OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
  END IF;

  -- ---- result_expires_at: set once ----
  IF NEW.result_expires_at IS DISTINCT FROM OLD.result_expires_at
     AND OLD.result_expires_at IS NOT NULL
  THEN
    RAISE EXCEPTION
      'action_runs: result_expires_at is immutable once set (run %)', OLD.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  -- ---- State must follow the legal transition table (must match machine.ts exactly) ----
  IF NEW.current_state IS DISTINCT FROM OLD.current_state THEN
    IF OLD.current_state = 'outcome_unknown' THEN
      IF NEW.current_state NOT IN ('executed', 'failed') THEN
        RAISE EXCEPTION
          'action_runs: illegal transition outcome_unknown -> % on run %',
          NEW.current_state, OLD.id
          USING ERRCODE = 'integrity_constraint_violation';
      END IF;
      RETURN NEW;
    END IF;

    IF OLD.current_state IN ('executed', 'failed', 'blocked', 'rejected', 'expired') THEN
      RAISE EXCEPTION
        'action_runs: attempted transition from terminal state % on run %',
        OLD.current_state, OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    IF NOT (
      (OLD.current_state = 'proposed'          AND NEW.current_state IN ('pending_approval', 'executing', 'blocked'))
      OR (OLD.current_state = 'pending_approval' AND NEW.current_state IN ('approved', 'rejected', 'expired', 'failed'))
      OR (OLD.current_state = 'approved'         AND NEW.current_state IN ('executing', 'failed'))
      OR (OLD.current_state = 'executing'        AND NEW.current_state IN ('executed', 'failed', 'outcome_unknown'))
    ) THEN
      RAISE EXCEPTION
        'action_runs: illegal transition % -> % on run %',
        OLD.current_state, NEW.current_state, OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;


--
-- Name: chk_approval_receipts_insert(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.chk_approval_receipts_insert() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $_$
DECLARE
  e   public.audit_events%ROWTYPE;
  seq BIGINT;
BEGIN
  -- Same expression as the generated column (generated columns are computed after BEFORE triggers).
  seq := CASE WHEN jsonb_typeof(NEW.receipt_json->'audit_seq_no') = 'number'
                   AND (NEW.receipt_json->>'audit_seq_no') ~ '^[0-9]{1,18}$'
              THEN (NEW.receipt_json->>'audit_seq_no')::bigint
         END;
  IF seq IS NULL THEN
    RAISE EXCEPTION 'approval_receipts: the receipt names no decision event (audit_seq_no)'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF NEW.receipt_json->>'correlation_id' IS DISTINCT FROM NEW.correlation_id
     OR NEW.receipt_json->>'decision'    IS DISTINCT FROM NEW.decision
     OR NEW.receipt_json->>'key_id'      IS DISTINCT FROM NEW.key_id
  THEN
    RAISE EXCEPTION 'approval_receipts: the row and its receipt_json disagree'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  SELECT * INTO e FROM public.audit_events WHERE seq_no = seq;
  IF NOT FOUND
     OR e.event_type <> NEW.decision
     OR e.event_hash <> NEW.receipt_json->>'audit_event_hash'
  THEN
    RAISE EXCEPTION 'approval_receipts: audit event #% is not this decision', seq
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  IF e.metadata ? 'correlation_id' THEN
    IF e.metadata->>'correlation_id' IS DISTINCT FROM NEW.correlation_id THEN
      RAISE EXCEPTION 'approval_receipts: audit event #% is for another correlation_id', seq
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
  ELSIF NOT EXISTS (SELECT 1 FROM public.action_runs
                     WHERE id = e.action_run_id AND correlation_id = NEW.correlation_id) THEN
    RAISE EXCEPTION 'approval_receipts: audit event #% is for another run', seq
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  RETURN NEW;
END;
$_$;


--
-- Name: chk_audit_events_insert(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.chk_audit_events_insert() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
  -- The writer stamps DB time, or a verified previous event's time at most 1 s ahead.
  IF NOT COALESCE(isfinite(NEW.created_at), false)
     OR NEW.created_at > clock_timestamp() + interval '2 seconds'
  THEN
    RAISE EXCEPTION 'audit_events: created_at must be a finite time, at most 2 seconds ahead of the database clock'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF NOT public.audit_jsonb_ok(NEW.metadata) OR NOT public.audit_jsonb_ok(NEW.payload_redacted) THEN
    RAISE EXCEPTION 'audit_events: metadata and payload_redacted must nest fewer than 32 levels and hold only finite numbers'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END;
$$;


--
-- Name: chk_identity_delete(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.chk_identity_delete() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
  RAISE EXCEPTION 'identities cannot be deleted'
    USING ERRCODE = 'integrity_constraint_violation';
END;
$$;


--
-- Name: chk_identity_hash_xref(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.chk_identity_hash_xref() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
  -- Only run the cross-column check when token_next_hash is being set.
  IF NEW.token_next_hash IS NULL THEN
    RETURN NEW;
  END IF;

  -- The check on other identities: does any other identity already own this hash?
  IF EXISTS (
    SELECT 1 FROM identities
     WHERE id <> NEW.id
       AND (token_hash = NEW.token_next_hash OR token_next_hash = NEW.token_next_hash)
  ) THEN
    RAISE EXCEPTION
      'token_next_hash conflicts with an existing token_hash or token_next_hash on another identity'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  RETURN NEW;
END;
$$;


--
-- Name: chk_identity_update(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.chk_identity_update() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
  -- Immutable fields
  IF NEW.id <> OLD.id THEN
    RAISE EXCEPTION 'identities.id is immutable' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF NEW.role <> OLD.role THEN
    RAISE EXCEPTION 'identities.role is immutable' USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  IF NEW.created_at <> OLD.created_at THEN
    RAISE EXCEPTION 'identities.created_at is immutable' USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  -- token_hash may only change via a commit operation:
  --   NEW.token_hash = OLD.token_next_hash AND NEW.token_next_hash IS NULL
  IF NEW.token_hash <> OLD.token_hash THEN
    IF NOT (
      OLD.token_next_hash IS NOT NULL AND
      NEW.token_hash = OLD.token_next_hash AND
      NEW.token_next_hash IS NULL
    ) THEN
      RAISE EXCEPTION 'identities.token_hash can only change via commit (set to current token_next_hash)'
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
  END IF;

  -- token_next_hash transitions:
  --   rotate: NULL -> value          (OK)
  --   commit clear: value -> NULL    (OK — handled together with token_hash above)
  --   rotate twice: value -> diff    (REJECTED)
  --   disable etc: value unchanged   (OK — only other fields change)
  IF OLD.token_next_hash IS NOT NULL AND NEW.token_next_hash IS NOT NULL
     AND NEW.token_next_hash IS DISTINCT FROM OLD.token_next_hash
  THEN
    RAISE EXCEPTION 'cannot rotate: an uncommitted next token already exists (commit first)'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  -- disabled_at: NULL -> value is allowed (disable).
  -- value -> NULL (re-enable) is REJECTED.
  IF OLD.disabled_at IS NOT NULL AND NEW.disabled_at IS NULL THEN
    RAISE EXCEPTION 'identities cannot be re-enabled once disabled'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  RETURN NEW;
END;
$$;


--
-- Name: chk_quorum_votes_insert(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.chk_quorum_votes_insert() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
  IF NOT COALESCE(isfinite(NEW.voted_at), false) OR NEW.voted_at > clock_timestamp() + interval '2 seconds' THEN
    RAISE EXCEPTION 'quorum_votes: voted_at must be a finite time, not ahead of the database clock'
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;
  RETURN NEW;
END;
$$;


--
-- Name: prevent_audit_mutation(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.prevent_audit_mutation() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only — % is not permitted', TG_OP;
END;
$$;


--
-- Name: tool_catalogs_append_only(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.tool_catalogs_append_only() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
  RAISE EXCEPTION 'tool_catalogs is append-only — UPDATE/DELETE not permitted';
END;
$$;


--
-- Name: tool_catalogs_no_mutate(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.tool_catalogs_no_mutate() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public', 'pg_temp'
    AS $$
BEGIN
  RAISE EXCEPTION 'tool_catalogs is append-only — % not permitted', TG_OP;
END;
$$;


SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: action_runs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.action_runs (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    idempotency_key character varying(128) NOT NULL,
    correlation_id character varying(64) NOT NULL,
    tool_name character varying(128) NOT NULL,
    action_class character varying(16) NOT NULL,
    actor_id character varying(128) NOT NULL,
    payload_hash character(64) NOT NULL,
    payload_encrypted bytea,
    current_state character varying(32) NOT NULL,
    risk_tier integer NOT NULL,
    ttl_expires_at timestamp with time zone,
    approved_by character varying(128),
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    retention_delete_at timestamp with time zone,
    catalog_version text,
    payload_key_id text DEFAULT 'k1'::text NOT NULL,
    execution_claimed_at timestamp with time zone,
    execution_result jsonb,
    quorum_threshold integer DEFAULT 1 NOT NULL,
    result_encrypted bytea,
    result_key_id text,
    result_expires_at timestamp with time zone,
    result_too_large boolean DEFAULT false NOT NULL,
    failure_status smallint,
    failure_message character varying(300),
    terminal_at timestamp with time zone,
    CONSTRAINT action_runs_action_class_check CHECK (((action_class)::text = ANY ((ARRAY['read'::character varying, 'write'::character varying, 'destructive'::character varying])::text[]))),
    CONSTRAINT action_runs_quorum_threshold_check CHECK ((quorum_threshold >= 1)),
    CONSTRAINT action_runs_risk_tier_check CHECK (((risk_tier >= 1) AND (risk_tier <= 3))),
    CONSTRAINT chk_action_runs_current_state CHECK (((current_state)::text = ANY ((ARRAY['proposed'::character varying, 'pending_approval'::character varying, 'approved'::character varying, 'executing'::character varying, 'executed'::character varying, 'failed'::character varying, 'blocked'::character varying, 'rejected'::character varying, 'expired'::character varying, 'outcome_unknown'::character varying])::text[]))),
    CONSTRAINT chk_action_runs_failure_status CHECK (((failure_status IS NULL) OR ((failure_status >= 100) AND (failure_status <= 599)))),
    CONSTRAINT chk_action_runs_payload_hash CHECK ((payload_hash ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT chk_action_runs_result_key CHECK (((result_encrypted IS NULL) = (result_key_id IS NULL))),
    CONSTRAINT chk_action_runs_result_size CHECK (((result_encrypted IS NULL) OR (octet_length(result_encrypted) <= 262172))),
    CONSTRAINT no_self_approval CHECK (((approved_by IS NULL) OR ((approved_by)::text <> (actor_id)::text)))
);


--
-- Name: approval_receipts; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.approval_receipts (
    correlation_id character varying(64) NOT NULL,
    decision text NOT NULL,
    receipt_json jsonb NOT NULL,
    signature text NOT NULL,
    key_id text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    decision_seq_no bigint GENERATED ALWAYS AS (
CASE
    WHEN ((jsonb_typeof((receipt_json -> 'audit_seq_no'::text)) = 'number'::text) AND ((receipt_json ->> 'audit_seq_no'::text) ~ '^[0-9]{1,18}$'::text)) THEN ((receipt_json ->> 'audit_seq_no'::text))::bigint
    ELSE NULL::bigint
END) STORED,
    id bigint NOT NULL,
    CONSTRAINT approval_receipts_decision_check CHECK ((decision = ANY (ARRAY['approved'::text, 'rejected'::text])))
);


--
-- Name: approval_receipts_id_seq; Type: SEQUENCE; Schema: public; Owner: -
--

ALTER TABLE public.approval_receipts ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.approval_receipts_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: audit_binding_cutoff; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.audit_binding_cutoff (
    id integer NOT NULL,
    seq_no bigint NOT NULL,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT audit_binding_cutoff_id_check CHECK ((id = 1)),
    CONSTRAINT audit_binding_cutoff_seq_no_check CHECK ((seq_no >= 0))
);


--
-- Name: audit_chain_head; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.audit_chain_head (
    id integer NOT NULL,
    seq_no bigint NOT NULL,
    event_hash character(64) NOT NULL,
    CONSTRAINT audit_chain_head_id_check CHECK ((id = 1)),
    CONSTRAINT chk_audit_chain_head_event_hash CHECK ((event_hash ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT chk_audit_chain_head_seq_range CHECK (((seq_no >= 0) AND (seq_no <= '9007199254740991'::bigint)))
);


--
-- Name: audit_events; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.audit_events (
    seq_no bigint NOT NULL,
    action_run_id uuid,
    event_type character varying(32) NOT NULL,
    actor_id character varying(128) NOT NULL,
    tool_name character varying(128) NOT NULL,
    payload_hash character(64) NOT NULL,
    payload_redacted jsonb,
    metadata jsonb,
    prev_event_hash character(64) NOT NULL,
    event_hash character(64) NOT NULL,
    created_at timestamp with time zone NOT NULL,
    hmac_key_id text DEFAULT 'k1'::text NOT NULL,
    hash_version smallint DEFAULT 1 NOT NULL,
    CONSTRAINT chk_audit_events_event_hash CHECK ((event_hash ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT chk_audit_events_event_type CHECK (((event_type)::text = ANY ((ARRAY['approval_hash_mismatch'::character varying, 'approved'::character varying, 'blocked'::character varying, 'circuit_tripped'::character varying, 'detail_viewed'::character varying, 'escalated'::character varying, 'evidence_exported'::character varying, 'executed'::character varying, 'execution_claimed'::character varying, 'executing'::character varying, 'expired'::character varying, 'failed'::character varying, 'idempotency_mismatch'::character varying, 'idempotency_mismatch_capped'::character varying, 'identity_committed'::character varying, 'identity_created'::character varying, 'identity_disabled'::character varying, 'identity_rotated'::character varying, 'outcome_unknown'::character varying, 'proposed'::character varying, 'quorum_vote'::character varying, 'receipt_write_failed'::character varying, 'rejected'::character varying])::text[]))),
    CONSTRAINT chk_audit_events_payload_hash CHECK ((payload_hash ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT chk_audit_events_prev_event_hash CHECK ((prev_event_hash ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT chk_audit_run_id_null CHECK (((action_run_id IS NOT NULL) OR ((event_type)::text = ANY ((ARRAY['identity_created'::character varying, 'identity_rotated'::character varying, 'identity_committed'::character varying, 'identity_disabled'::character varying, 'circuit_tripped'::character varying])::text[]))))
);


--
-- Name: circuit_breaker; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.circuit_breaker (
    tool_name character varying(128) NOT NULL,
    error_count integer DEFAULT 0 NOT NULL,
    last_error_at timestamp with time zone,
    tripped boolean DEFAULT false NOT NULL,
    tripped_at timestamp with time zone,
    reset_at timestamp with time zone
);


--
-- Name: identities; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.identities (
    id text NOT NULL,
    role text NOT NULL,
    token_hash bytea NOT NULL,
    token_next_hash bytea,
    display_name text,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    disabled_at timestamp with time zone,
    CONSTRAINT chk_id_chars CHECK ((id ~ '^[A-Za-z0-9._@:-]{1,128}$'::text)),
    CONSTRAINT chk_id_role CHECK ((role = ANY (ARRAY['agent'::text, 'approver'::text]))),
    CONSTRAINT chk_token_hash_len CHECK ((octet_length(token_hash) = 32)),
    CONSTRAINT chk_token_next_diff CHECK (((token_next_hash IS NULL) OR (token_next_hash <> token_hash))),
    CONSTRAINT chk_token_next_len CHECK (((token_next_hash IS NULL) OR (octet_length(token_next_hash) = 32)))
);


--
-- Name: quorum_votes; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.quorum_votes (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    action_run_id uuid NOT NULL,
    approver_id text NOT NULL,
    via text,
    voted_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    payload_hash text NOT NULL,
    CONSTRAINT quorum_votes_via_check CHECK ((via = ANY (ARRAY['ui'::text, 'slack'::text])))
);


--
-- Name: rate_cap; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.rate_cap (
    actor_id character varying(128) NOT NULL,
    tool_name character varying(128) NOT NULL,
    window_start timestamp with time zone NOT NULL,
    action_count integer DEFAULT 0 NOT NULL
);


--
-- Name: retention_policy; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.retention_policy (
    id integer NOT NULL,
    min_days integer NOT NULL,
    CONSTRAINT retention_policy_id_check CHECK ((id = 1)),
    CONSTRAINT retention_policy_min_days_check CHECK (((min_days >= 1) AND (min_days <= 3650)))
);


--
-- Name: tool_catalogs; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.tool_catalogs (
    version text NOT NULL,
    content jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Data for Name: action_runs; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.action_runs VALUES ('4d560c69-6d78-4a71-9862-72884d1f58e0', 'f2640579-bc3a-448c-9f69-86140a2fb149', 'e86f9c83-0ab1-417a-8746-3637682a1df9', 'create_pull_request', 'write', 'legacy-agent', '378cc552a29d6f569aadc4470ab1d1864fe753b18925e24cb20fa1c3c75ac5f0', NULL, 'rejected', 2, '2026-12-30 20:05:23.645+00', NULL, '2026-12-30 20:05:17.644782+00', '2026-12-30 20:05:17.665878+00', '2027-01-29 20:05:17.665878+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', NULL, NULL, 1, NULL, NULL, NULL, false, NULL, NULL, '2026-12-30 20:05:17.665966+00');
INSERT INTO public.action_runs VALUES ('a518ca23-c465-409d-af2a-e349e4dc3dbe', 'b26490b5-f548-4ce1-bef7-8970bfd6b9a4', '872511af-557e-43f6-8933-14f55135d04f', 'create_pull_request', 'write', 'legacy-agent', 'a78062567ad6e9241eb591d2ac205a437297432896522a0cbc19dec288d701cf', NULL, 'rejected', 2, '2026-12-30 20:05:23.674+00', NULL, '2026-12-30 20:05:17.673751+00', '2026-12-30 20:05:17.692031+00', '2027-01-29 20:05:17.692031+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', NULL, NULL, 1, NULL, NULL, NULL, false, NULL, NULL, '2026-12-30 20:05:17.692087+00');
INSERT INTO public.action_runs VALUES ('d7ecef24-c1d5-4ec7-ab8f-0d19f6fe9ef3', 'ae2d12d5-1160-4207-8c22-7484b28b46fb', '5c5ad38f-f17c-429e-9f32-b6d5e242f880', 'create_pull_request', 'write', 'legacy-agent', '18e11e1c72d8dbbe56754ea5104a84aad6389a3ce41216bb0b5a6c63e9197083', NULL, 'blocked', 2, '2026-12-30 20:05:23.723+00', NULL, '2026-12-30 20:05:17.722933+00', '2026-12-30 20:05:17.726338+00', '2027-01-29 20:05:17.726338+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', NULL, NULL, 1, NULL, NULL, NULL, false, NULL, NULL, '2026-12-30 20:05:17.72639+00');
INSERT INTO public.action_runs VALUES ('0182688e-ab5a-44be-894a-71921c984641', '55a9e797-fc07-4ae0-b444-6fbdcd3c4013', '5bad3c6d-a85e-4424-b2e0-0e77b42a98ae', 'create_pull_request', 'write', 'legacy-agent', '1e824d2dfb7f8f9fb00585bebb96cbd670791f26a0358a82625e006904b90c18', NULL, 'failed', 2, '2026-12-30 20:05:23.618+00', 'legacy-approver', '2026-12-30 20:05:17.617562+00', '2026-12-30 20:05:17.846983+00', '2027-01-29 20:05:17.846983+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', '2026-12-30 20:05:17.812411+00', NULL, 1, NULL, NULL, NULL, false, 422, 'Validation failed for fetch-stub-canary using Bearer ghp_legacy_fixture_not_a_token', '2026-12-30 20:05:17.84704+00');
INSERT INTO public.action_runs VALUES ('a092693c-5f68-4c80-b5e5-256f8f6594da', '092de74a-278a-49c6-8992-ec701aec86e4', 'c2378c39-4f8c-4dac-ad15-3bc54cce38e5', 'create_pull_request', 'write', 'legacy-agent', '28e95f8abd9d77c33b54e8d5f8e30483b38f3ac07ec7f4b4905af5f72c67bf50', NULL, 'executed', 2, '2026-12-30 20:05:23.524+00', 'legacy-approver', '2026-12-30 20:05:17.523813+00', '2026-12-30 20:05:17.866303+00', '2027-01-29 20:05:17.866303+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', '2026-12-30 20:05:17.861058+00', '{"body": "hmac:34e28f7ca58948b4", "title": "hmac:7e0c47d9c5b0091f", "hmac:a1aee91375640cef": "hmac:46e2ad34cc395232"}', 1, '\x767f8658803af3431f43da1ba7105cb36cefe5e3de17a54437618c943daebf3b55269193548d3d15cb3dc1730112a94754f3e1bcfe4f2eed2e60c8c9a6ea2d4d6ab20af8248094fa1b5b3ba66f685b5bcef84ab06194e5a0538c61dbfda22e40b5e97acad2104ae1a25d782f8a58e5f92bf098aea034e2f23786fb718a65d69c792269157a713c85ee0ca9', 'k1', '2026-12-31 20:05:17.871484+00', false, NULL, NULL, '2026-12-30 20:05:17.866357+00');
INSERT INTO public.action_runs VALUES ('b8218608-db36-4c36-8898-bc50e6f71e53', 'c6dd6b2f-e8c7-4854-8923-0e588470d9c0', '04cf78b1-8194-4027-a65a-fb0cc6749ac4', 'create_pull_request', 'write', 'legacy-agent', 'eb993eb014ae86a6c87b81a1a2ec472371b4aaa144e89ae257760e16fdcd6b72', NULL, 'failed', 2, '2026-12-30 20:05:23.59+00', 'legacy-approver', '2026-12-30 20:05:17.589663+00', '2026-12-30 20:05:17.88671+00', '2027-01-29 20:05:17.88671+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', '2026-12-30 20:05:17.880137+00', NULL, 1, NULL, NULL, NULL, false, 422, 'Validation failed for fetch-stub-canary using Bearer ghp_legacy_fixture_not_a_token', '2026-12-30 20:05:17.886766+00');
INSERT INTO public.action_runs VALUES ('cc26f92e-3294-4eb3-ae1d-adef41409590', 'bd33deb4-7abe-483c-8ec6-e3f65dffc76c', '055c5999-4fc2-4ab4-9415-8c97310b4609', 'create_pull_request', 'write', 'legacy-agent', '579c850194f34e98fa0286068384aca60a9a2efaccee0bc2758112a059222328', NULL, 'executed', 2, '2026-12-30 20:05:23.482+00', 'legacy-approver', '2026-12-30 20:05:17.481953+00', '2026-12-30 20:05:17.902138+00', '2027-01-29 20:05:17.902138+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', '2026-12-30 20:05:17.897212+00', '{"body": "hmac:34e28f7ca58948b4", "title": "hmac:7e0c47d9c5b0091f", "hmac:a1aee91375640cef": "hmac:46e2ad34cc395232"}', 1, '\x61c706b92220381e19fc8a7111d4c2a27e8e0186bed13da6a3ab1c22f08f96117f3c0c80320428a97a213e99fa13665ffa663e40a3948a027b1a2571a45961b6af671f51fa4311aaa38e318bd69a34de638877840294e29e8c2ecfa9192aa6f724f8221b4929af2eec6d7d7bfc4a0edc383154a26aff31d4d9fb6f3a892483922b0c9e8e8aa5b183fd74a4', 'k1', '2026-12-31 20:05:17.907265+00', false, NULL, NULL, '2026-12-30 20:05:17.902212+00');
INSERT INTO public.action_runs VALUES ('f58f8df2-90ab-4dc3-807e-82b71588fbd8', 'f4233d5a-686a-4642-9846-7bc312e77bda', 'fa1a0f59-340c-4c84-ab14-0051838a82e8', 'create_pull_request', 'write', 'legacy-agent', '1f411e9f6103fc65de85d84b43deb91ec00be61409444ca5a4beeaa8e2a40fec', NULL, 'executed', 2, '2026-12-30 20:05:23.558+00', 'legacy-approver', '2026-12-30 20:05:17.558287+00', '2026-12-30 20:05:17.923972+00', '2027-01-29 20:05:17.923972+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', '2026-12-30 20:05:17.918553+00', '{"body": "hmac:34e28f7ca58948b4", "title": "hmac:7e0c47d9c5b0091f", "hmac:a1aee91375640cef": "hmac:46e2ad34cc395232"}', 1, '\xd232ffd2dd01908dbdb804406ebe9bd54de7187413ceb472133405f16d88989da19d3f92c4f9b2444ee466eeaa1edbedc1d679b6a63d288c80e36bdd3aef4888ff3b41a6caed14fbebfeeeaecb73aa1292cc0de8d1eedb7e73e95c1a2764ec939b2fca618715cf24b83868fa0e4437f5ebe54955e6bf0ec2adf3bae99c1bca01e7cf8f4a206a5657ff2a9f', 'k1', '2026-12-31 20:05:17.927403+00', false, NULL, NULL, '2026-12-30 20:05:17.924027+00');
INSERT INTO public.action_runs VALUES ('c3b86237-dace-4af7-8632-7bc4fba3f851', '7a0acd43-e6fd-4bd7-84aa-a8063684139b', 'efdf0c5f-5bc5-4f64-8424-e19d668b9031', 'get_issue', 'read', 'legacy-agent', 'c1da5f17591d2738f7d2789694402d75ef7df96677d5eb53c1abe8bbddf3894e', NULL, 'executed', 1, '2026-12-30 20:05:23.428+00', NULL, '2026-12-30 20:05:17.42797+00', '2026-12-30 20:05:18.449995+00', '2027-01-29 20:05:18.449995+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', '2026-12-30 20:05:18.438713+00', '{"number": 1, "hmac:708f2fc6578e2092": "hmac:7e0c47d9c5b0091f", "hmac:7f92aa42ed1e6bdb": "hmac:34e28f7ca58948b4"}', 1, '\x0adfe8262e20b0cf59f0b42c6c52f418f4bbd56a8c313749b88c96a08596514bce4de3217aeedc2c439b4071c142cd0d686da949c92e4971c615eb9fd13c7f1b8672dc7919d8acfc5b62493c205bbfc12e685cbf8ab7de5abdc61952db190b55c1ab7ab09cdce9d3f01a376f2800703672fbad785fbf96ac6ab725e176690d95bb46c4e7f9af85572d2b9f', 'k1', '2026-12-31 20:05:18.458208+00', false, NULL, NULL, '2026-12-30 20:05:18.450161+00');
INSERT INTO public.action_runs VALUES ('e1ad6305-66f8-4467-a999-fe002ef09182', 'b4f03a58-56ec-49d4-8aaf-35933d0cbab9', 'e0c5b8fe-0b54-437e-9a11-658897911f25', 'get_issue', 'read', 'legacy-agent', 'c7ed0e8d30fe1900102460fd9844d3e4ad5ca00979c095ebe1c591a3cbb4342e', NULL, 'failed', 1, '2026-12-30 20:05:23.47+00', NULL, '2026-12-30 20:05:17.46954+00', '2026-12-30 20:05:18.493354+00', '2027-01-29 20:05:18.493354+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', '2026-12-30 20:05:18.488084+00', NULL, 1, NULL, NULL, NULL, false, 422, 'Validation failed for fetch-stub-canary using Bearer ghp_legacy_fixture_not_a_token', '2026-12-30 20:05:18.493413+00');
INSERT INTO public.action_runs VALUES ('c8849040-4d8f-4b67-b47d-ceac2890efd5', '299be689-d7b3-415f-844a-023cb4c43476', 'a3f94ddf-8eca-48c5-ad03-f5d269238277', 'create_pull_request', 'write', 'legacy-agent', '9a9663b73cf2602e13496676ef0577c83d8ca2fafabd38162956f1c3f58c4cae', NULL, 'expired', 2, '2026-12-30 20:05:23.699+00', NULL, '2026-12-30 20:05:17.699099+00', '2026-12-30 20:05:23.863698+00', '2027-01-29 20:05:23.863698+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', NULL, NULL, 1, NULL, NULL, NULL, false, NULL, NULL, '2026-12-30 20:05:23.863913+00');
INSERT INTO public.action_runs VALUES ('79d12c75-dedf-4e58-bac9-b85245487697', 'c4759259-af74-4b4e-b29d-a54b6e863bea', 'e2fddbd5-d3d5-4d69-893b-cc9b3b8fc601', 'create_pull_request', 'write', 'legacy-agent', 'b5664d44ef88f863469c393485589e89662576b9149909108cd879950cea21b2', NULL, 'expired', 2, '2026-12-30 20:05:23.711+00', NULL, '2026-12-30 20:05:17.710602+00', '2026-12-30 20:05:23.877132+00', '2027-01-29 20:05:23.877132+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', NULL, NULL, 1, NULL, NULL, NULL, false, NULL, NULL, '2026-12-30 20:05:23.877236+00');
INSERT INTO public.action_runs VALUES ('30fb317c-5729-46f4-afb3-e2d09272d879', 'eac83bc5-2f25-4c9e-b14b-eea2d3633b4b', 'cc0daf10-3a8f-4868-a2c0-152b950cb64d', 'get_issue', 'read', 'legacy-agent', 'c1da5f17591d2738f7d2789694402d75ef7df96677d5eb53c1abe8bbddf3894e', NULL, 'executed', 1, '2026-12-30 20:05:23.455+00', NULL, '2026-12-30 20:05:17.454707+00', '2026-12-30 20:05:18.47599+00', '2027-01-29 20:05:18.47599+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', '2026-12-30 20:05:18.468374+00', '{"number": 1, "hmac:708f2fc6578e2092": "hmac:7e0c47d9c5b0091f", "hmac:7f92aa42ed1e6bdb": "hmac:34e28f7ca58948b4"}', 1, '\x8a6af13c919cc3b245abde4d23fe18ff0f50cb9011e367f73e47bfd52ee262ae288a08f0764b8346bc1815d6eb8744420fa97e0ac442c21e3a56598d1654301ee14ce61595e05a338d364c8750b8f2487777f996fc26ca2de813f0d232eba061682713eef4517ee6e0977a817db6b753235ef63e2af21902c53a1d4bd862c341eddb00a4e8e397a83caa6c', 'k1', '2026-12-31 20:05:18.480677+00', false, NULL, NULL, '2026-12-30 20:05:18.476052+00');
INSERT INTO public.action_runs VALUES ('ece9001f-8053-4e98-b672-bcdafff06099', '3867b7f2-3396-42d4-8461-3d3d48999d72', '46150663-99c9-4c02-9cf7-ae57519c8bf1', 'create_pull_request', 'write', 'legacy-agent', 'e901f341c020cd83f8f0effdf8fe7ae3575b4b0350d9344c5e7135c33b5f8493', '\x6ff688fa8b35533b1a35d1a8614f97e2e808a49ca0899778614951452a381d9ea30963a45c9a24c964750364fe3fc4bc87b11395a1dc149cf2ffd18937d869c9cc2eb010da51dcff96a7bbcdbe4f5cf9f4be298578785e00ab7185198780d49c9414fa670e209e173b453972f9633c0efb2982227c662c2cf2da7b029ea4fb48b66626ac3658ebcf8300743f05a7a7003e8b824f682f8c99', 'pending_approval', 2, '2026-12-30 20:05:30.09+00', NULL, '2026-12-30 20:05:24.08962+00', '2026-12-30 20:05:24.093788+00', NULL, '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', NULL, NULL, 1, NULL, NULL, NULL, false, NULL, NULL, NULL);
INSERT INTO public.action_runs VALUES ('748bd176-45fc-4bbd-a668-e4127dae5844', 'b513a0a0-2fb6-4448-9455-b5116f46558f', 'e2360277-c1f1-4562-845c-db537b6576cf', 'create_pull_request', 'write', 'legacy-agent', '4d9b7d556225a72c81f9371f22ea95ddddb33842352208435df40349be326927', NULL, 'blocked', 2, '2026-12-30 20:05:30.102+00', NULL, '2026-12-30 20:05:24.102086+00', '2026-12-30 20:05:24.106158+00', '2027-01-29 20:05:24.106158+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', NULL, NULL, 1, NULL, NULL, NULL, false, NULL, NULL, '2026-12-30 20:05:24.106238+00');


--
-- Data for Name: approval_receipts; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.approval_receipts OVERRIDING SYSTEM VALUE VALUES ('055c5999-4fc2-4ab4-9415-8c97310b4609', 'approved', '{"v": 1, "key_id": "rk1", "decision": "approved", "tool_name": "create_pull_request", "decided_at": "2026-12-30T20:05:17.514Z", "approver_id": "legacy-approver", "audit_seq_no": 10, "binding_hash": "579c850194f34e98fa0286068384aca60a9a2efaccee0bc2758112a059222328", "hash_version": 1, "correlation_id": "055c5999-4fc2-4ab4-9415-8c97310b4609", "ttl_expires_at": "2026-12-30T20:05:23.482Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "audit_event_hash": "a415ffe287c09ac83a5bdd0eeddcea0d82e5745ba26e19e3afc61839c4334f29"}', 'jpcEsrj4l7spXRoRw2WUO1UWey36JNZ3ejipSrOj7YpwrLWZPyzZisa9siCy352erU3glIhvsho3QtBCtq_lAQ', 'rk1', '2026-12-30 20:05:17.509378+00', DEFAULT, 1);
INSERT INTO public.approval_receipts OVERRIDING SYSTEM VALUE VALUES ('c2378c39-4f8c-4dac-ad15-3bc54cce38e5', 'approved', '{"v": 1, "key_id": "rk1", "decision": "approved", "tool_name": "create_pull_request", "decided_at": "2026-12-30T20:05:17.550Z", "approver_id": "legacy-approver", "audit_seq_no": 14, "binding_hash": "28e95f8abd9d77c33b54e8d5f8e30483b38f3ac07ec7f4b4905af5f72c67bf50", "hash_version": 1, "correlation_id": "c2378c39-4f8c-4dac-ad15-3bc54cce38e5", "ttl_expires_at": "2026-12-30T20:05:23.524Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "audit_event_hash": "b27a98870b795b487fcac32e148d218f5d858dae9e2cd8dbf670dbe1a26f16fa"}', 'ODHce9xTDweoZYFqe3Gn8tsaO4ADZwoR2RbsS27iAfnc5FCUQZYYhKtihwR9-3aAAq4CyS2h8T-5zCRlHXm5Cw', 'rk1', '2026-12-30 20:05:17.545596+00', DEFAULT, 2);
INSERT INTO public.approval_receipts OVERRIDING SYSTEM VALUE VALUES ('fa1a0f59-340c-4c84-ab14-0051838a82e8', 'approved', '{"v": 1, "key_id": "rk1", "decision": "approved", "tool_name": "create_pull_request", "decided_at": "2026-12-30T20:05:17.582Z", "approver_id": "legacy-approver", "audit_seq_no": 18, "binding_hash": "1f411e9f6103fc65de85d84b43deb91ec00be61409444ca5a4beeaa8e2a40fec", "hash_version": 1, "correlation_id": "fa1a0f59-340c-4c84-ab14-0051838a82e8", "ttl_expires_at": "2026-12-30T20:05:23.558Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "audit_event_hash": "38a0674ccc6371c67a32702df9fb036bc385ccac33d85dcbf48d83036d53be62"}', 'niXs6Hm6r9RLRgouZ4FYGihTQE7a5VybJHWWGwGtJ3VqorVCq4uIYc1nqfgcZf6N-OGfF15c7Y89KRnBuA22Aw', 'rk1', '2026-12-30 20:05:17.57798+00', DEFAULT, 3);
INSERT INTO public.approval_receipts OVERRIDING SYSTEM VALUE VALUES ('04cf78b1-8194-4027-a65a-fb0cc6749ac4', 'approved', '{"v": 1, "key_id": "rk1", "decision": "approved", "tool_name": "create_pull_request", "decided_at": "2026-12-30T20:05:17.610Z", "approver_id": "legacy-approver", "audit_seq_no": 22, "binding_hash": "eb993eb014ae86a6c87b81a1a2ec472371b4aaa144e89ae257760e16fdcd6b72", "hash_version": 1, "correlation_id": "04cf78b1-8194-4027-a65a-fb0cc6749ac4", "ttl_expires_at": "2026-12-30T20:05:23.590Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "audit_event_hash": "5bd4fd548f9ef552d4996bd76416b06394879cee0671b13a1fe945fc2dc1f07b"}', '8mWMfYouCY5L5IgdtRl1OuiF3wZC1vDWv1qLZoUPrvVePsMeq_-OGBgyPDRtECyR1Jr1yoSOVEMa4_vsylNnBQ', 'rk1', '2026-12-30 20:05:17.606477+00', DEFAULT, 4);
INSERT INTO public.approval_receipts OVERRIDING SYSTEM VALUE VALUES ('5bad3c6d-a85e-4424-b2e0-0e77b42a98ae', 'approved', '{"v": 1, "key_id": "rk1", "decision": "approved", "tool_name": "create_pull_request", "decided_at": "2026-12-30T20:05:17.638Z", "approver_id": "legacy-approver", "audit_seq_no": 26, "binding_hash": "1e824d2dfb7f8f9fb00585bebb96cbd670791f26a0358a82625e006904b90c18", "hash_version": 1, "correlation_id": "5bad3c6d-a85e-4424-b2e0-0e77b42a98ae", "ttl_expires_at": "2026-12-30T20:05:23.618Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "audit_event_hash": "6d6c147326cd41ecdc1d81dbdfff4169534daccf3b2447aa2a3de47bd6eb80cb"}', 'jAtRb3gg-hy85sbHtRRLeKWvH596UlSaKL2x0XksupunXl5pnaY_v83Lu-ZZqzhlEUb9PGYgIEnrmmORLwUFAw', 'rk1', '2026-12-30 20:05:17.634442+00', DEFAULT, 5);
INSERT INTO public.approval_receipts OVERRIDING SYSTEM VALUE VALUES ('e86f9c83-0ab1-417a-8746-3637682a1df9', 'rejected', '{"v": 1, "key_id": "rk1", "decision": "rejected", "tool_name": "create_pull_request", "decided_at": "2026-12-30T20:05:17.667Z", "approver_id": "legacy-approver", "audit_seq_no": 30, "binding_hash": "378cc552a29d6f569aadc4470ab1d1864fe753b18925e24cb20fa1c3c75ac5f0", "hash_version": 1, "correlation_id": "e86f9c83-0ab1-417a-8746-3637682a1df9", "ttl_expires_at": "2026-12-30T20:05:23.645Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "audit_event_hash": "c2f0132aed79144e22dd5424943a5911db0c8317663f0d5cf479ec13769ef6f0"}', 'cJOPdeHvGLSWLToy947SVy2VWfW_TXuSI9_RUePAo57UgSpQBeq9hU26tajsMgCpwAnqsevnIGW1-ScW4a66DQ', 'rk1', '2026-12-30 20:05:17.662298+00', DEFAULT, 6);
INSERT INTO public.approval_receipts OVERRIDING SYSTEM VALUE VALUES ('872511af-557e-43f6-8933-14f55135d04f', 'rejected', '{"v": 1, "key_id": "rk1", "decision": "rejected", "tool_name": "create_pull_request", "decided_at": "2026-12-30T20:05:17.693Z", "approver_id": "legacy-approver", "audit_seq_no": 34, "binding_hash": "a78062567ad6e9241eb591d2ac205a437297432896522a0cbc19dec288d701cf", "hash_version": 1, "correlation_id": "872511af-557e-43f6-8933-14f55135d04f", "ttl_expires_at": "2026-12-30T20:05:23.674Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "audit_event_hash": "28ea651ebfe1811b76b0bb769084f78c591b96c53c477da7db87ee36f222e4cb"}', 'bIrokbpjl6G7u-rfgzH0frMMZoz_6iNtjDij6SCwcGwvwpGQ92mE1XfGvvWUtJv5OKC8-2aBYnVVgZ4jvKQ3Dw', 'rk1', '2026-12-30 20:05:17.689395+00', DEFAULT, 7);


--
-- Data for Name: audit_binding_cutoff; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.audit_binding_cutoff VALUES (1, 0, '2026-12-30 20:05:16.59603+00');


--
-- Data for Name: audit_chain_head; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.audit_chain_head VALUES (1, 67, '80158658931f8bb7a80b84a8a90962615c7d3670c663637d3e4a9a5a17f44b1e');


--
-- Data for Name: audit_events; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.audit_events VALUES (1, 'c3b86237-dace-4af7-8632-7bc4fba3f851', 'proposed', 'legacy-agent', 'get_issue', 'c1da5f17591d2738f7d2789694402d75ef7df96677d5eb53c1abe8bbddf3894e', '{"repo": "ok", "owner": "octo", "number": 1}', '{"risk_tier": 1, "action_class": "read", "correlation_id": "efdf0c5f-5bc5-4f64-8424-e19d668b9031", "ttl_expires_at": "2026-12-30T20:05:23.428Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "7a0acd43-e6fd-4bd7-84aa-a8063684139b", "quorum_threshold": 1}', '0000000000000000000000000000000000000000000000000000000000000000', '600156b93ca289a77f38ad327f6d19e567e053ff32ce3aa3ef46bc2cb0d6e969', '2026-12-30 20:05:17.441+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (2, 'c3b86237-dace-4af7-8632-7bc4fba3f851', 'executing', 'legacy-agent', 'get_issue', 'c1da5f17591d2738f7d2789694402d75ef7df96677d5eb53c1abe8bbddf3894e', NULL, '{"to": "executing", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "outcome": "allow"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": null, "correlation_id": "efdf0c5f-5bc5-4f64-8424-e19d668b9031"}', '600156b93ca289a77f38ad327f6d19e567e053ff32ce3aa3ef46bc2cb0d6e969', '200f84b13b4508d28f61275596f0b28cd3f8d8e77cc6187a277f6a1a26b3f1e8', '2026-12-30 20:05:17.441+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (3, '30fb317c-5729-46f4-afb3-e2d09272d879', 'proposed', 'legacy-agent', 'get_issue', 'c1da5f17591d2738f7d2789694402d75ef7df96677d5eb53c1abe8bbddf3894e', '{"repo": "ok", "owner": "octo", "number": 1}', '{"risk_tier": 1, "action_class": "read", "correlation_id": "cc0daf10-3a8f-4868-a2c0-152b950cb64d", "ttl_expires_at": "2026-12-30T20:05:23.455Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "eac83bc5-2f25-4c9e-b14b-eea2d3633b4b", "quorum_threshold": 1}', '200f84b13b4508d28f61275596f0b28cd3f8d8e77cc6187a277f6a1a26b3f1e8', '7aebbc60dfb34977e24750234ebbb63f49dc27fcda7bf4011dff3d76452db95e', '2026-12-30 20:05:17.459+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (4, '30fb317c-5729-46f4-afb3-e2d09272d879', 'executing', 'legacy-agent', 'get_issue', 'c1da5f17591d2738f7d2789694402d75ef7df96677d5eb53c1abe8bbddf3894e', NULL, '{"to": "executing", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "outcome": "allow"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": null, "correlation_id": "cc0daf10-3a8f-4868-a2c0-152b950cb64d"}', '7aebbc60dfb34977e24750234ebbb63f49dc27fcda7bf4011dff3d76452db95e', '7fd65070b51c6ed7b009a45085a844878d7e7d9c2d86125190276b799052a030', '2026-12-30 20:05:17.459+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (5, 'e1ad6305-66f8-4467-a999-fe002ef09182', 'proposed', 'legacy-agent', 'get_issue', 'c7ed0e8d30fe1900102460fd9844d3e4ad5ca00979c095ebe1c591a3cbb4342e', '{"repo": "bad", "owner": "octo", "number": 1}', '{"risk_tier": 1, "action_class": "read", "correlation_id": "e0c5b8fe-0b54-437e-9a11-658897911f25", "ttl_expires_at": "2026-12-30T20:05:23.470Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "b4f03a58-56ec-49d4-8aaf-35933d0cbab9", "quorum_threshold": 1}', '7fd65070b51c6ed7b009a45085a844878d7e7d9c2d86125190276b799052a030', '95e199627b078b7281ec7750808d2f127b67f045594164538415f044d1bd95d1', '2026-12-30 20:05:17.474+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (6, 'e1ad6305-66f8-4467-a999-fe002ef09182', 'executing', 'legacy-agent', 'get_issue', 'c7ed0e8d30fe1900102460fd9844d3e4ad5ca00979c095ebe1c591a3cbb4342e', NULL, '{"to": "executing", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "outcome": "allow"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": null, "correlation_id": "e0c5b8fe-0b54-437e-9a11-658897911f25"}', '95e199627b078b7281ec7750808d2f127b67f045594164538415f044d1bd95d1', '8cac0b3f2f94bb252c82789cd07dea2977e29294e3f84cf8c2ed8abcce93c6bb', '2026-12-30 20:05:17.474+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (7, 'cc26f92e-3294-4eb3-ae1d-adef41409590', 'proposed', 'legacy-agent', 'create_pull_request', '579c850194f34e98fa0286068384aca60a9a2efaccee0bc2758112a059222328', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "octo", "title": "hmac:60d77359d7ade429"}', '{"risk_tier": 2, "action_class": "write", "correlation_id": "055c5999-4fc2-4ab4-9415-8c97310b4609", "ttl_expires_at": "2026-12-30T20:05:23.482Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "bd33deb4-7abe-483c-8ec6-e3f65dffc76c", "quorum_threshold": 1}', '8cac0b3f2f94bb252c82789cd07dea2977e29294e3f84cf8c2ed8abcce93c6bb', '7c5102cf6e3256212d931ef9ca1b9557e3ca3c5d73f8ddad7250ddac8db62ac2', '2026-12-30 20:05:17.489+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (8, 'cc26f92e-3294-4eb3-ae1d-adef41409590', 'escalated', 'legacy-agent', 'create_pull_request', '579c850194f34e98fa0286068384aca60a9a2efaccee0bc2758112a059222328', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION", "correlation_id": "055c5999-4fc2-4ab4-9415-8c97310b4609"}', '7c5102cf6e3256212d931ef9ca1b9557e3ca3c5d73f8ddad7250ddac8db62ac2', '0eb7fe9a14b65c138e4e3ed3faf2c1c178983503135f904cc7d8421b155196bd', '2026-12-30 20:05:17.489+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (9, 'cc26f92e-3294-4eb3-ae1d-adef41409590', 'detail_viewed', 'legacy-approver', 'create_pull_request', '0000000000000000000000000000000000000000000000000000000000000000', NULL, '{"approver_id": "legacy-approver", "correlation_id": "055c5999-4fc2-4ab4-9415-8c97310b4609"}', '0eb7fe9a14b65c138e4e3ed3faf2c1c178983503135f904cc7d8421b155196bd', '7eb358ff121a81443797910bf668519500cdc76210481630ad2cfa13cb2f00b2', '2026-12-30 20:05:17.501+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (10, 'cc26f92e-3294-4eb3-ae1d-adef41409590', 'approved', 'legacy-approver', 'create_pull_request', '579c850194f34e98fa0286068384aca60a9a2efaccee0bc2758112a059222328', NULL, '{"to": "approved", "from": "pending_approval", "reason": null, "receipt": {"key_id": "rk1", "ttl_expires_at": "2026-12-30T20:05:23.482Z", "quorum_threshold": 1}, "correlation_id": "055c5999-4fc2-4ab4-9415-8c97310b4609"}', '7eb358ff121a81443797910bf668519500cdc76210481630ad2cfa13cb2f00b2', 'a415ffe287c09ac83a5bdd0eeddcea0d82e5745ba26e19e3afc61839c4334f29', '2026-12-30 20:05:17.514+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (11, 'a092693c-5f68-4c80-b5e5-256f8f6594da', 'proposed', 'legacy-agent', 'create_pull_request', '28e95f8abd9d77c33b54e8d5f8e30483b38f3ac07ec7f4b4905af5f72c67bf50', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "octo", "title": "hmac:a941cc56e6f0c720"}', '{"risk_tier": 2, "action_class": "write", "correlation_id": "c2378c39-4f8c-4dac-ad15-3bc54cce38e5", "ttl_expires_at": "2026-12-30T20:05:23.524Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "092de74a-278a-49c6-8992-ec701aec86e4", "quorum_threshold": 1}', 'a415ffe287c09ac83a5bdd0eeddcea0d82e5745ba26e19e3afc61839c4334f29', 'd58a120dfbe08e03628030030abca7141d62cc3a47fc8516276c342dc7d4efbb', '2026-12-30 20:05:17.531+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (12, 'a092693c-5f68-4c80-b5e5-256f8f6594da', 'escalated', 'legacy-agent', 'create_pull_request', '28e95f8abd9d77c33b54e8d5f8e30483b38f3ac07ec7f4b4905af5f72c67bf50', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION", "correlation_id": "c2378c39-4f8c-4dac-ad15-3bc54cce38e5"}', 'd58a120dfbe08e03628030030abca7141d62cc3a47fc8516276c342dc7d4efbb', '1f27699b4a06d2a5795227bd4453b253e737479a8eaa7774e1f7e99a2e665455', '2026-12-30 20:05:17.531+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (13, 'a092693c-5f68-4c80-b5e5-256f8f6594da', 'detail_viewed', 'legacy-approver', 'create_pull_request', '0000000000000000000000000000000000000000000000000000000000000000', NULL, '{"approver_id": "legacy-approver", "correlation_id": "c2378c39-4f8c-4dac-ad15-3bc54cce38e5"}', '1f27699b4a06d2a5795227bd4453b253e737479a8eaa7774e1f7e99a2e665455', '7a2db328349c97e5bfe3350760ec4149ea0fc1fe126c3628d9bf6a326ee91ad8', '2026-12-30 20:05:17.539+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (14, 'a092693c-5f68-4c80-b5e5-256f8f6594da', 'approved', 'legacy-approver', 'create_pull_request', '28e95f8abd9d77c33b54e8d5f8e30483b38f3ac07ec7f4b4905af5f72c67bf50', NULL, '{"to": "approved", "from": "pending_approval", "reason": null, "receipt": {"key_id": "rk1", "ttl_expires_at": "2026-12-30T20:05:23.524Z", "quorum_threshold": 1}, "correlation_id": "c2378c39-4f8c-4dac-ad15-3bc54cce38e5"}', '7a2db328349c97e5bfe3350760ec4149ea0fc1fe126c3628d9bf6a326ee91ad8', 'b27a98870b795b487fcac32e148d218f5d858dae9e2cd8dbf670dbe1a26f16fa', '2026-12-30 20:05:17.55+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (15, 'f58f8df2-90ab-4dc3-807e-82b71588fbd8', 'proposed', 'legacy-agent', 'create_pull_request', '1f411e9f6103fc65de85d84b43deb91ec00be61409444ca5a4beeaa8e2a40fec', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "octo", "title": "hmac:3f14c365c72085c3"}', '{"risk_tier": 2, "action_class": "write", "correlation_id": "fa1a0f59-340c-4c84-ab14-0051838a82e8", "ttl_expires_at": "2026-12-30T20:05:23.558Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "f4233d5a-686a-4642-9846-7bc312e77bda", "quorum_threshold": 1}', 'b27a98870b795b487fcac32e148d218f5d858dae9e2cd8dbf670dbe1a26f16fa', 'f4b4da8bc4bdce924bfad2cff36fe48a3c1d4d3b530e92c8bbe56df10599d038', '2026-12-30 20:05:17.563+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (16, 'f58f8df2-90ab-4dc3-807e-82b71588fbd8', 'escalated', 'legacy-agent', 'create_pull_request', '1f411e9f6103fc65de85d84b43deb91ec00be61409444ca5a4beeaa8e2a40fec', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION", "correlation_id": "fa1a0f59-340c-4c84-ab14-0051838a82e8"}', 'f4b4da8bc4bdce924bfad2cff36fe48a3c1d4d3b530e92c8bbe56df10599d038', '4ae55eca33e6d9c81a6ed4e94e099a2fcb0f9e01ae9f347242d377e246e5db6d', '2026-12-30 20:05:17.563+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (17, 'f58f8df2-90ab-4dc3-807e-82b71588fbd8', 'detail_viewed', 'legacy-approver', 'create_pull_request', '0000000000000000000000000000000000000000000000000000000000000000', NULL, '{"approver_id": "legacy-approver", "correlation_id": "fa1a0f59-340c-4c84-ab14-0051838a82e8"}', '4ae55eca33e6d9c81a6ed4e94e099a2fcb0f9e01ae9f347242d377e246e5db6d', '2421a4e0e4bf3bd1088399dc7ce7e9299d56d8be1b3680654feae071540ba4f9', '2026-12-30 20:05:17.572+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (18, 'f58f8df2-90ab-4dc3-807e-82b71588fbd8', 'approved', 'legacy-approver', 'create_pull_request', '1f411e9f6103fc65de85d84b43deb91ec00be61409444ca5a4beeaa8e2a40fec', NULL, '{"to": "approved", "from": "pending_approval", "reason": null, "receipt": {"key_id": "rk1", "ttl_expires_at": "2026-12-30T20:05:23.558Z", "quorum_threshold": 1}, "correlation_id": "fa1a0f59-340c-4c84-ab14-0051838a82e8"}', '2421a4e0e4bf3bd1088399dc7ce7e9299d56d8be1b3680654feae071540ba4f9', '38a0674ccc6371c67a32702df9fb036bc385ccac33d85dcbf48d83036d53be62', '2026-12-30 20:05:17.582+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (19, 'b8218608-db36-4c36-8898-bc50e6f71e53', 'proposed', 'legacy-agent', 'create_pull_request', 'eb993eb014ae86a6c87b81a1a2ec472371b4aaa144e89ae257760e16fdcd6b72', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "bad", "owner": "octo", "title": "hmac:2ab5323fe186a0a9"}', '{"risk_tier": 2, "action_class": "write", "correlation_id": "04cf78b1-8194-4027-a65a-fb0cc6749ac4", "ttl_expires_at": "2026-12-30T20:05:23.590Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "c6dd6b2f-e8c7-4854-8923-0e588470d9c0", "quorum_threshold": 1}', '38a0674ccc6371c67a32702df9fb036bc385ccac33d85dcbf48d83036d53be62', '5e708e3edec48d1e674b79c05ae2c0dfd86d86eb13afee9a00f55ec085500591', '2026-12-30 20:05:17.594+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (20, 'b8218608-db36-4c36-8898-bc50e6f71e53', 'escalated', 'legacy-agent', 'create_pull_request', 'eb993eb014ae86a6c87b81a1a2ec472371b4aaa144e89ae257760e16fdcd6b72', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION", "correlation_id": "04cf78b1-8194-4027-a65a-fb0cc6749ac4"}', '5e708e3edec48d1e674b79c05ae2c0dfd86d86eb13afee9a00f55ec085500591', 'a9d3aa891ea01d608e0e9e73d9340f5d8bad1d31d056db28bf6ba946a037db3b', '2026-12-30 20:05:17.594+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (21, 'b8218608-db36-4c36-8898-bc50e6f71e53', 'detail_viewed', 'legacy-approver', 'create_pull_request', '0000000000000000000000000000000000000000000000000000000000000000', NULL, '{"approver_id": "legacy-approver", "correlation_id": "04cf78b1-8194-4027-a65a-fb0cc6749ac4"}', 'a9d3aa891ea01d608e0e9e73d9340f5d8bad1d31d056db28bf6ba946a037db3b', '3c947c2fb06a6dea5f2758565faa9489595ed274a3b0cadac7953a38aaa5ea48', '2026-12-30 20:05:17.602+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (22, 'b8218608-db36-4c36-8898-bc50e6f71e53', 'approved', 'legacy-approver', 'create_pull_request', 'eb993eb014ae86a6c87b81a1a2ec472371b4aaa144e89ae257760e16fdcd6b72', NULL, '{"to": "approved", "from": "pending_approval", "reason": null, "receipt": {"key_id": "rk1", "ttl_expires_at": "2026-12-30T20:05:23.590Z", "quorum_threshold": 1}, "correlation_id": "04cf78b1-8194-4027-a65a-fb0cc6749ac4"}', '3c947c2fb06a6dea5f2758565faa9489595ed274a3b0cadac7953a38aaa5ea48', '5bd4fd548f9ef552d4996bd76416b06394879cee0671b13a1fe945fc2dc1f07b', '2026-12-30 20:05:17.61+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (23, '0182688e-ab5a-44be-894a-71921c984641', 'proposed', 'legacy-agent', 'create_pull_request', '1e824d2dfb7f8f9fb00585bebb96cbd670791f26a0358a82625e006904b90c18', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "bad", "owner": "octo", "title": "hmac:d82615a39d2fb693"}', '{"risk_tier": 2, "action_class": "write", "correlation_id": "5bad3c6d-a85e-4424-b2e0-0e77b42a98ae", "ttl_expires_at": "2026-12-30T20:05:23.618Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "55a9e797-fc07-4ae0-b444-6fbdcd3c4013", "quorum_threshold": 1}', '5bd4fd548f9ef552d4996bd76416b06394879cee0671b13a1fe945fc2dc1f07b', 'eba058ec6c94e6fa53b257416b37de823c17d2d4a5d0d55fe32acd39d4700ff5', '2026-12-30 20:05:17.622+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (24, '0182688e-ab5a-44be-894a-71921c984641', 'escalated', 'legacy-agent', 'create_pull_request', '1e824d2dfb7f8f9fb00585bebb96cbd670791f26a0358a82625e006904b90c18', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION", "correlation_id": "5bad3c6d-a85e-4424-b2e0-0e77b42a98ae"}', 'eba058ec6c94e6fa53b257416b37de823c17d2d4a5d0d55fe32acd39d4700ff5', '53f9ad8a5dee49f22418cc20348e4b660abf21f818bb2951c96f69f8c48f15f2', '2026-12-30 20:05:17.622+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (25, '0182688e-ab5a-44be-894a-71921c984641', 'detail_viewed', 'legacy-approver', 'create_pull_request', '0000000000000000000000000000000000000000000000000000000000000000', NULL, '{"approver_id": "legacy-approver", "correlation_id": "5bad3c6d-a85e-4424-b2e0-0e77b42a98ae"}', '53f9ad8a5dee49f22418cc20348e4b660abf21f818bb2951c96f69f8c48f15f2', 'a74dd7f6f23c54d3f44c788d36aa89d34cfb868b82618db21502980287e0bd28', '2026-12-30 20:05:17.629+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (26, '0182688e-ab5a-44be-894a-71921c984641', 'approved', 'legacy-approver', 'create_pull_request', '1e824d2dfb7f8f9fb00585bebb96cbd670791f26a0358a82625e006904b90c18', NULL, '{"to": "approved", "from": "pending_approval", "reason": null, "receipt": {"key_id": "rk1", "ttl_expires_at": "2026-12-30T20:05:23.618Z", "quorum_threshold": 1}, "correlation_id": "5bad3c6d-a85e-4424-b2e0-0e77b42a98ae"}', 'a74dd7f6f23c54d3f44c788d36aa89d34cfb868b82618db21502980287e0bd28', '6d6c147326cd41ecdc1d81dbdfff4169534daccf3b2447aa2a3de47bd6eb80cb', '2026-12-30 20:05:17.638+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (27, '4d560c69-6d78-4a71-9862-72884d1f58e0', 'proposed', 'legacy-agent', 'create_pull_request', '378cc552a29d6f569aadc4470ab1d1864fe753b18925e24cb20fa1c3c75ac5f0', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "octo", "title": "hmac:60b10842421eae84"}', '{"risk_tier": 2, "action_class": "write", "correlation_id": "e86f9c83-0ab1-417a-8746-3637682a1df9", "ttl_expires_at": "2026-12-30T20:05:23.645Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "f2640579-bc3a-448c-9f69-86140a2fb149", "quorum_threshold": 1}', '6d6c147326cd41ecdc1d81dbdfff4169534daccf3b2447aa2a3de47bd6eb80cb', '1ee7b6e97e83c1a655315f8a35a64c9d2475db0f05e68eb328f15c028816274b', '2026-12-30 20:05:17.65+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (28, '4d560c69-6d78-4a71-9862-72884d1f58e0', 'escalated', 'legacy-agent', 'create_pull_request', '378cc552a29d6f569aadc4470ab1d1864fe753b18925e24cb20fa1c3c75ac5f0', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION", "correlation_id": "e86f9c83-0ab1-417a-8746-3637682a1df9"}', '1ee7b6e97e83c1a655315f8a35a64c9d2475db0f05e68eb328f15c028816274b', 'f6c36acc9dc9dbffc80c3325d38fb94e99dba763c96dcc3da9e052c04612cdba', '2026-12-30 20:05:17.65+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (29, '4d560c69-6d78-4a71-9862-72884d1f58e0', 'detail_viewed', 'legacy-approver', 'create_pull_request', '0000000000000000000000000000000000000000000000000000000000000000', NULL, '{"approver_id": "legacy-approver", "correlation_id": "e86f9c83-0ab1-417a-8746-3637682a1df9"}', 'f6c36acc9dc9dbffc80c3325d38fb94e99dba763c96dcc3da9e052c04612cdba', 'f01cd437d14d030fc943fc897b93bffc61f3cec2235f337c15e1455441105488', '2026-12-30 20:05:17.657+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (30, '4d560c69-6d78-4a71-9862-72884d1f58e0', 'rejected', 'legacy-approver', 'create_pull_request', '378cc552a29d6f569aadc4470ab1d1864fe753b18925e24cb20fa1c3c75ac5f0', NULL, '{"to": "rejected", "from": "pending_approval", "reason": "REJECTED_BY_APPROVER", "receipt": {"key_id": "rk1", "ttl_expires_at": "2026-12-30T20:05:23.645Z", "quorum_threshold": 1}, "correlation_id": "e86f9c83-0ab1-417a-8746-3637682a1df9", "rejection_note": "legacy fixture"}', 'f01cd437d14d030fc943fc897b93bffc61f3cec2235f337c15e1455441105488', 'c2f0132aed79144e22dd5424943a5911db0c8317663f0d5cf479ec13769ef6f0', '2026-12-30 20:05:17.667+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (31, 'a518ca23-c465-409d-af2a-e349e4dc3dbe', 'proposed', 'legacy-agent', 'create_pull_request', 'a78062567ad6e9241eb591d2ac205a437297432896522a0cbc19dec288d701cf', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "octo", "title": "hmac:f749ee399f4f8ab5"}', '{"risk_tier": 2, "action_class": "write", "correlation_id": "872511af-557e-43f6-8933-14f55135d04f", "ttl_expires_at": "2026-12-30T20:05:23.674Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "b26490b5-f548-4ce1-bef7-8970bfd6b9a4", "quorum_threshold": 1}', 'c2f0132aed79144e22dd5424943a5911db0c8317663f0d5cf479ec13769ef6f0', '3e331a120ceed1632c5eedffc53996c507a7628551059302374949e5c10789c6', '2026-12-30 20:05:17.678+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (32, 'a518ca23-c465-409d-af2a-e349e4dc3dbe', 'escalated', 'legacy-agent', 'create_pull_request', 'a78062567ad6e9241eb591d2ac205a437297432896522a0cbc19dec288d701cf', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION", "correlation_id": "872511af-557e-43f6-8933-14f55135d04f"}', '3e331a120ceed1632c5eedffc53996c507a7628551059302374949e5c10789c6', '8df74d60312e03bf3a26e1a9df0f131d6f35eb0b571d25a8dab56581ca694f2f', '2026-12-30 20:05:17.678+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (33, 'a518ca23-c465-409d-af2a-e349e4dc3dbe', 'detail_viewed', 'legacy-approver', 'create_pull_request', '0000000000000000000000000000000000000000000000000000000000000000', NULL, '{"approver_id": "legacy-approver", "correlation_id": "872511af-557e-43f6-8933-14f55135d04f"}', '8df74d60312e03bf3a26e1a9df0f131d6f35eb0b571d25a8dab56581ca694f2f', '536ccb0fdf7ee8bb99dcffd65e33039e9883c7dcd1727db4be26e0090ea43cc3', '2026-12-30 20:05:17.685+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (34, 'a518ca23-c465-409d-af2a-e349e4dc3dbe', 'rejected', 'legacy-approver', 'create_pull_request', 'a78062567ad6e9241eb591d2ac205a437297432896522a0cbc19dec288d701cf', NULL, '{"to": "rejected", "from": "pending_approval", "reason": "REJECTED_BY_APPROVER", "receipt": {"key_id": "rk1", "ttl_expires_at": "2026-12-30T20:05:23.674Z", "quorum_threshold": 1}, "correlation_id": "872511af-557e-43f6-8933-14f55135d04f", "rejection_note": "legacy fixture"}', '536ccb0fdf7ee8bb99dcffd65e33039e9883c7dcd1727db4be26e0090ea43cc3', '28ea651ebfe1811b76b0bb769084f78c591b96c53c477da7db87ee36f222e4cb', '2026-12-30 20:05:17.693+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (35, 'c8849040-4d8f-4b67-b47d-ceac2890efd5', 'proposed', 'legacy-agent', 'create_pull_request', '9a9663b73cf2602e13496676ef0577c83d8ca2fafabd38162956f1c3f58c4cae', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "octo", "title": "hmac:2dba50cf266390fc"}', '{"risk_tier": 2, "action_class": "write", "correlation_id": "a3f94ddf-8eca-48c5-ad03-f5d269238277", "ttl_expires_at": "2026-12-30T20:05:23.699Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "299be689-d7b3-415f-844a-023cb4c43476", "quorum_threshold": 1}', '28ea651ebfe1811b76b0bb769084f78c591b96c53c477da7db87ee36f222e4cb', '62a7024d5921831f570ea05de3eba1524712b6f2bcf5d9b25c532b35f6618bb4', '2026-12-30 20:05:17.704+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (36, 'c8849040-4d8f-4b67-b47d-ceac2890efd5', 'escalated', 'legacy-agent', 'create_pull_request', '9a9663b73cf2602e13496676ef0577c83d8ca2fafabd38162956f1c3f58c4cae', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION", "correlation_id": "a3f94ddf-8eca-48c5-ad03-f5d269238277"}', '62a7024d5921831f570ea05de3eba1524712b6f2bcf5d9b25c532b35f6618bb4', '5f615df9e37a1f06797330c6ade13cb258211120cd2b9dbc1cd21d1ced79804d', '2026-12-30 20:05:17.704+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (37, '79d12c75-dedf-4e58-bac9-b85245487697', 'proposed', 'legacy-agent', 'create_pull_request', 'b5664d44ef88f863469c393485589e89662576b9149909108cd879950cea21b2', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "octo", "title": "hmac:4eab4069a39a4c93"}', '{"risk_tier": 2, "action_class": "write", "correlation_id": "e2fddbd5-d3d5-4d69-893b-cc9b3b8fc601", "ttl_expires_at": "2026-12-30T20:05:23.711Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "c4759259-af74-4b4e-b29d-a54b6e863bea", "quorum_threshold": 1}', '5f615df9e37a1f06797330c6ade13cb258211120cd2b9dbc1cd21d1ced79804d', '691eccc433d8efe73bba02cd66c85e45e4e716748f631f310010ea6ca99bf22d', '2026-12-30 20:05:17.716+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (38, '79d12c75-dedf-4e58-bac9-b85245487697', 'escalated', 'legacy-agent', 'create_pull_request', 'b5664d44ef88f863469c393485589e89662576b9149909108cd879950cea21b2', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION", "correlation_id": "e2fddbd5-d3d5-4d69-893b-cc9b3b8fc601"}', '691eccc433d8efe73bba02cd66c85e45e4e716748f631f310010ea6ca99bf22d', '1d78df08eb9f2c467ae5db115805a28f09ab9c70c63f1323e48200d46033e1aa', '2026-12-30 20:05:17.716+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (39, 'd7ecef24-c1d5-4ec7-ab8f-0d19f6fe9ef3', 'proposed', 'legacy-agent', 'create_pull_request', '18e11e1c72d8dbbe56754ea5104a84aad6389a3ce41216bb0b5a6c63e9197083', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "evil", "title": "hmac:013e48120dfb428f"}', '{"risk_tier": 2, "action_class": "write", "correlation_id": "5c5ad38f-f17c-429e-9f32-b6d5e242f880", "ttl_expires_at": "2026-12-30T20:05:23.723Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "ae2d12d5-1160-4207-8c22-7484b28b46fb", "quorum_threshold": 1}', '1d78df08eb9f2c467ae5db115805a28f09ab9c70c63f1323e48200d46033e1aa', '88ee27fed5d964d74f5b5f14f222203b51f2d18c236aa78bc73939f647fb8e38', '2026-12-30 20:05:17.727+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (40, 'd7ecef24-c1d5-4ec7-ab8f-0d19f6fe9ef3', 'blocked', 'legacy-agent', 'create_pull_request', '18e11e1c72d8dbbe56754ea5104a84aad6389a3ce41216bb0b5a6c63e9197083', NULL, '{"to": "blocked", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "reason": "BLOCKED_RESOURCE_NOT_ALLOWED", "outcome": "block"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "BLOCKED_RESOURCE_NOT_ALLOWED", "correlation_id": "5c5ad38f-f17c-429e-9f32-b6d5e242f880"}', '88ee27fed5d964d74f5b5f14f222203b51f2d18c236aa78bc73939f647fb8e38', '49950f10e8d21ff6521a96fbb708281ee650e0ce5335ab31aef76ac7890517ad', '2026-12-30 20:05:17.727+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (41, '0182688e-ab5a-44be-894a-71921c984641', 'executing', 'legacy-agent', 'create_pull_request', '1e824d2dfb7f8f9fb00585bebb96cbd670791f26a0358a82625e006904b90c18', NULL, '{"to": "executing", "from": "approved", "reason": null, "source": "executor", "correlation_id": "5bad3c6d-a85e-4424-b2e0-0e77b42a98ae"}', '49950f10e8d21ff6521a96fbb708281ee650e0ce5335ab31aef76ac7890517ad', '4ae75879d1d7bd6a0e1463c29a2767697715f2049066110f34e7d710a3a0337d', '2026-12-30 20:05:17.81+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (42, '0182688e-ab5a-44be-894a-71921c984641', 'execution_claimed', 'legacy-agent', 'create_pull_request', '1e824d2dfb7f8f9fb00585bebb96cbd670791f26a0358a82625e006904b90c18', NULL, '{"claimed_at": "2026-12-30T20:05:17.812411Z", "authorisation": "approval", "correlation_id": "5bad3c6d-a85e-4424-b2e0-0e77b42a98ae", "authorised_by_seq": 26}', '4ae75879d1d7bd6a0e1463c29a2767697715f2049066110f34e7d710a3a0337d', 'a0d2ceabe9fc186dcf843f9fd3027020c26001115a713be0a9f5196f6488637d', '2026-12-30 20:05:17.814+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (58, '30fb317c-5729-46f4-afb3-e2d09272d879', 'execution_claimed', 'legacy-agent', 'get_issue', 'c1da5f17591d2738f7d2789694402d75ef7df96677d5eb53c1abe8bbddf3894e', NULL, '{"claimed_at": "2026-12-30T20:05:18.468374Z", "authorisation": "auto_allow", "correlation_id": "cc0daf10-3a8f-4868-a2c0-152b950cb64d", "authorised_by_seq": 4}', '70887b0acdab98d03ef058e50dee2df93d62ac6728c7c21a226d614d68567e9c', '5aa0e46a622f59dd3a964b8b679f972a4960209148163f4027737576a5bf3a83', '2026-12-30 20:05:18.47+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (43, '0182688e-ab5a-44be-894a-71921c984641', 'failed', 'legacy-agent', 'create_pull_request', '1e824d2dfb7f8f9fb00585bebb96cbd670791f26a0358a82625e006904b90c18', NULL, '{"to": "failed", "from": "executing", "reason": "EXECUTION_FAILED", "source": "executor", "transient": false, "status_code": 422, "correlation_id": "5bad3c6d-a85e-4424-b2e0-0e77b42a98ae", "failure_message_mac": "bc9e11410d143f13a9d49ebab2f9b7c4afca15b589b21726a225f126bb590431"}', 'a0d2ceabe9fc186dcf843f9fd3027020c26001115a713be0a9f5196f6488637d', '8a8e54bb636e3d486c8c97232bfbd135e359e7b6e588baaca2e59b8159fb756c', '2026-12-30 20:05:17.848+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (44, 'a092693c-5f68-4c80-b5e5-256f8f6594da', 'executing', 'legacy-agent', 'create_pull_request', '28e95f8abd9d77c33b54e8d5f8e30483b38f3ac07ec7f4b4905af5f72c67bf50', NULL, '{"to": "executing", "from": "approved", "reason": null, "source": "executor", "correlation_id": "c2378c39-4f8c-4dac-ad15-3bc54cce38e5"}', '8a8e54bb636e3d486c8c97232bfbd135e359e7b6e588baaca2e59b8159fb756c', '724255a8df279de7d1fec6eee7f7a17f6dfcae3f9032eb5bb49361f119cf65f2', '2026-12-30 20:05:17.859+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (45, 'a092693c-5f68-4c80-b5e5-256f8f6594da', 'execution_claimed', 'legacy-agent', 'create_pull_request', '28e95f8abd9d77c33b54e8d5f8e30483b38f3ac07ec7f4b4905af5f72c67bf50', NULL, '{"claimed_at": "2026-12-30T20:05:17.861058Z", "authorisation": "approval", "correlation_id": "c2378c39-4f8c-4dac-ad15-3bc54cce38e5", "authorised_by_seq": 14}', '724255a8df279de7d1fec6eee7f7a17f6dfcae3f9032eb5bb49361f119cf65f2', 'ac5741db4e3273558c662358c5c482489aebc94eb65d05a3e1aa8f2272eff3ad', '2026-12-30 20:05:17.862+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (46, 'a092693c-5f68-4c80-b5e5-256f8f6594da', 'executed', 'legacy-agent', 'create_pull_request', '28e95f8abd9d77c33b54e8d5f8e30483b38f3ac07ec7f4b4905af5f72c67bf50', NULL, '{"to": "executed", "from": "executing", "reason": null, "source": "executor", "result_hash": "aba8b98ba6718b96fc28833d30005c3ab3ac3b118852214e129153afc4fae64b", "correlation_id": "c2378c39-4f8c-4dac-ad15-3bc54cce38e5"}', 'ac5741db4e3273558c662358c5c482489aebc94eb65d05a3e1aa8f2272eff3ad', 'a7c658e96e33491aad2bfb26ab7a27e5a329eab34b0882dd31071aef64f810a3', '2026-12-30 20:05:17.867+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (47, 'b8218608-db36-4c36-8898-bc50e6f71e53', 'executing', 'legacy-agent', 'create_pull_request', 'eb993eb014ae86a6c87b81a1a2ec472371b4aaa144e89ae257760e16fdcd6b72', NULL, '{"to": "executing", "from": "approved", "reason": null, "source": "executor", "correlation_id": "04cf78b1-8194-4027-a65a-fb0cc6749ac4"}', 'a7c658e96e33491aad2bfb26ab7a27e5a329eab34b0882dd31071aef64f810a3', '1c5ebd810e03c3bd97a6f407b2c641aaf2f8d7948cc68269c6d32707e32c7f97', '2026-12-30 20:05:17.878+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (48, 'b8218608-db36-4c36-8898-bc50e6f71e53', 'execution_claimed', 'legacy-agent', 'create_pull_request', 'eb993eb014ae86a6c87b81a1a2ec472371b4aaa144e89ae257760e16fdcd6b72', NULL, '{"claimed_at": "2026-12-30T20:05:17.880137Z", "authorisation": "approval", "correlation_id": "04cf78b1-8194-4027-a65a-fb0cc6749ac4", "authorised_by_seq": 22}', '1c5ebd810e03c3bd97a6f407b2c641aaf2f8d7948cc68269c6d32707e32c7f97', '5be1c2fc1124c8372e6a1375e86c66022547acc765b337dba6d65ef1700640cd', '2026-12-30 20:05:17.881+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (49, 'b8218608-db36-4c36-8898-bc50e6f71e53', 'failed', 'legacy-agent', 'create_pull_request', 'eb993eb014ae86a6c87b81a1a2ec472371b4aaa144e89ae257760e16fdcd6b72', NULL, '{"to": "failed", "from": "executing", "reason": "EXECUTION_FAILED", "source": "executor", "transient": false, "status_code": 422, "correlation_id": "04cf78b1-8194-4027-a65a-fb0cc6749ac4", "failure_message_mac": "bc9e11410d143f13a9d49ebab2f9b7c4afca15b589b21726a225f126bb590431"}', '5be1c2fc1124c8372e6a1375e86c66022547acc765b337dba6d65ef1700640cd', 'cdd8c1a1a08e164c925a5cc355efc135478eb42f184ab3809c56a8125ec9bb3e', '2026-12-30 20:05:17.887+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (50, 'cc26f92e-3294-4eb3-ae1d-adef41409590', 'executing', 'legacy-agent', 'create_pull_request', '579c850194f34e98fa0286068384aca60a9a2efaccee0bc2758112a059222328', NULL, '{"to": "executing", "from": "approved", "reason": null, "source": "executor", "correlation_id": "055c5999-4fc2-4ab4-9415-8c97310b4609"}', 'cdd8c1a1a08e164c925a5cc355efc135478eb42f184ab3809c56a8125ec9bb3e', 'd00c788d80fb0e0cbc860f6822f6df55cfa1a15dd891a92d0f4c99c57e1b4cc7', '2026-12-30 20:05:17.895+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (51, 'cc26f92e-3294-4eb3-ae1d-adef41409590', 'execution_claimed', 'legacy-agent', 'create_pull_request', '579c850194f34e98fa0286068384aca60a9a2efaccee0bc2758112a059222328', NULL, '{"claimed_at": "2026-12-30T20:05:17.897212Z", "authorisation": "approval", "correlation_id": "055c5999-4fc2-4ab4-9415-8c97310b4609", "authorised_by_seq": 10}', 'd00c788d80fb0e0cbc860f6822f6df55cfa1a15dd891a92d0f4c99c57e1b4cc7', '15a1c1704de4881478ac041bcf3073367a2fdc450c93fe5ac0247e7e5329ea7e', '2026-12-30 20:05:17.898+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (52, 'cc26f92e-3294-4eb3-ae1d-adef41409590', 'executed', 'legacy-agent', 'create_pull_request', '579c850194f34e98fa0286068384aca60a9a2efaccee0bc2758112a059222328', NULL, '{"to": "executed", "from": "executing", "reason": null, "source": "executor", "result_hash": "aba8b98ba6718b96fc28833d30005c3ab3ac3b118852214e129153afc4fae64b", "correlation_id": "055c5999-4fc2-4ab4-9415-8c97310b4609"}', '15a1c1704de4881478ac041bcf3073367a2fdc450c93fe5ac0247e7e5329ea7e', 'd1db310114fca0f8391d49936ed9a4f5b1c7a83bdc0ee20c593b624fc49a8ac6', '2026-12-30 20:05:17.903+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (53, 'f58f8df2-90ab-4dc3-807e-82b71588fbd8', 'executing', 'legacy-agent', 'create_pull_request', '1f411e9f6103fc65de85d84b43deb91ec00be61409444ca5a4beeaa8e2a40fec', NULL, '{"to": "executing", "from": "approved", "reason": null, "source": "executor", "correlation_id": "fa1a0f59-340c-4c84-ab14-0051838a82e8"}', 'd1db310114fca0f8391d49936ed9a4f5b1c7a83bdc0ee20c593b624fc49a8ac6', '13a80d3a921e316812bb8282db353e992ac19b38e3076ea8d7680a310739a6b8', '2026-12-30 20:05:17.914+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (54, 'f58f8df2-90ab-4dc3-807e-82b71588fbd8', 'execution_claimed', 'legacy-agent', 'create_pull_request', '1f411e9f6103fc65de85d84b43deb91ec00be61409444ca5a4beeaa8e2a40fec', NULL, '{"claimed_at": "2026-12-30T20:05:17.918553Z", "authorisation": "approval", "correlation_id": "fa1a0f59-340c-4c84-ab14-0051838a82e8", "authorised_by_seq": 18}', '13a80d3a921e316812bb8282db353e992ac19b38e3076ea8d7680a310739a6b8', '1f49674f900329a5565eed6a15a492cb994f7eb33ac83bd0ed7a7691cf103aa9', '2026-12-30 20:05:17.919+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (55, 'f58f8df2-90ab-4dc3-807e-82b71588fbd8', 'executed', 'legacy-agent', 'create_pull_request', '1f411e9f6103fc65de85d84b43deb91ec00be61409444ca5a4beeaa8e2a40fec', NULL, '{"to": "executed", "from": "executing", "reason": null, "source": "executor", "result_hash": "aba8b98ba6718b96fc28833d30005c3ab3ac3b118852214e129153afc4fae64b", "correlation_id": "fa1a0f59-340c-4c84-ab14-0051838a82e8"}', '1f49674f900329a5565eed6a15a492cb994f7eb33ac83bd0ed7a7691cf103aa9', 'dd0f6d97c834c5eb678d891fc8b9a2b96c1d42743caec2affbb1b9d3a7ec3a79', '2026-12-30 20:05:17.925+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (56, 'c3b86237-dace-4af7-8632-7bc4fba3f851', 'execution_claimed', 'legacy-agent', 'get_issue', 'c1da5f17591d2738f7d2789694402d75ef7df96677d5eb53c1abe8bbddf3894e', NULL, '{"claimed_at": "2026-12-30T20:05:18.438713Z", "authorisation": "auto_allow", "correlation_id": "efdf0c5f-5bc5-4f64-8424-e19d668b9031", "authorised_by_seq": 2}', 'dd0f6d97c834c5eb678d891fc8b9a2b96c1d42743caec2affbb1b9d3a7ec3a79', '53b4e27f464169b633c6e22d2c565aef59b30d26d6583175d23c501cb37d89c8', '2026-12-30 20:05:18.441+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (57, 'c3b86237-dace-4af7-8632-7bc4fba3f851', 'executed', 'legacy-agent', 'get_issue', 'c1da5f17591d2738f7d2789694402d75ef7df96677d5eb53c1abe8bbddf3894e', NULL, '{"to": "executed", "from": "executing", "reason": null, "source": "executor", "result_hash": "4a668232e203edafb11df2dbe5ae0e801cd9a8f7eaa7dcd9e5b1fe710afe5deb", "correlation_id": "efdf0c5f-5bc5-4f64-8424-e19d668b9031"}', '53b4e27f464169b633c6e22d2c565aef59b30d26d6583175d23c501cb37d89c8', '70887b0acdab98d03ef058e50dee2df93d62ac6728c7c21a226d614d68567e9c', '2026-12-30 20:05:18.452+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (59, '30fb317c-5729-46f4-afb3-e2d09272d879', 'executed', 'legacy-agent', 'get_issue', 'c1da5f17591d2738f7d2789694402d75ef7df96677d5eb53c1abe8bbddf3894e', NULL, '{"to": "executed", "from": "executing", "reason": null, "source": "executor", "result_hash": "4a668232e203edafb11df2dbe5ae0e801cd9a8f7eaa7dcd9e5b1fe710afe5deb", "correlation_id": "cc0daf10-3a8f-4868-a2c0-152b950cb64d"}', '5aa0e46a622f59dd3a964b8b679f972a4960209148163f4027737576a5bf3a83', '46ed8c387b8c075a9535ca333f8159039d5bc49655723b1546c83011cdf112b5', '2026-12-30 20:05:18.477+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (60, 'e1ad6305-66f8-4467-a999-fe002ef09182', 'execution_claimed', 'legacy-agent', 'get_issue', 'c7ed0e8d30fe1900102460fd9844d3e4ad5ca00979c095ebe1c591a3cbb4342e', NULL, '{"claimed_at": "2026-12-30T20:05:18.488084Z", "authorisation": "auto_allow", "correlation_id": "e0c5b8fe-0b54-437e-9a11-658897911f25", "authorised_by_seq": 6}', '46ed8c387b8c075a9535ca333f8159039d5bc49655723b1546c83011cdf112b5', 'be583a7f4f326cb81d863819419b2502045f4953d53d178790f9d9e4f22c7f38', '2026-12-30 20:05:18.489+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (61, 'e1ad6305-66f8-4467-a999-fe002ef09182', 'failed', 'legacy-agent', 'get_issue', 'c7ed0e8d30fe1900102460fd9844d3e4ad5ca00979c095ebe1c591a3cbb4342e', NULL, '{"to": "failed", "from": "executing", "reason": "EXECUTION_FAILED", "source": "executor", "transient": false, "status_code": 422, "correlation_id": "e0c5b8fe-0b54-437e-9a11-658897911f25", "failure_message_mac": "bc9e11410d143f13a9d49ebab2f9b7c4afca15b589b21726a225f126bb590431"}', 'be583a7f4f326cb81d863819419b2502045f4953d53d178790f9d9e4f22c7f38', 'de69c756ce9ec73ec4d25281c41ecb831308622b4e7868c89cca7150a92a513b', '2026-12-30 20:05:18.494+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (62, 'c8849040-4d8f-4b67-b47d-ceac2890efd5', 'expired', 'legacy-agent', 'create_pull_request', '9a9663b73cf2602e13496676ef0577c83d8ca2fafabd38162956f1c3f58c4cae', NULL, '{"to": "expired", "from": "pending_approval", "reason": "APPROVAL_EXPIRED", "source": "expiry_sweeper", "correlation_id": "a3f94ddf-8eca-48c5-ad03-f5d269238277"}', 'de69c756ce9ec73ec4d25281c41ecb831308622b4e7868c89cca7150a92a513b', '30fb228860eac012b584c4d7e2d841b2653ffc7d9bc95a58931498f96294d69b', '2026-12-30 20:05:23.867+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (63, '79d12c75-dedf-4e58-bac9-b85245487697', 'expired', 'legacy-agent', 'create_pull_request', 'b5664d44ef88f863469c393485589e89662576b9149909108cd879950cea21b2', NULL, '{"to": "expired", "from": "pending_approval", "reason": "APPROVAL_EXPIRED", "source": "expiry_sweeper", "correlation_id": "e2fddbd5-d3d5-4d69-893b-cc9b3b8fc601"}', '30fb228860eac012b584c4d7e2d841b2653ffc7d9bc95a58931498f96294d69b', '628525bb7864e66aa83ef3ac351d8e84263dcbc67e2cd8ffcaade5404162d5df', '2026-12-30 20:05:23.879+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (64, 'ece9001f-8053-4e98-b672-bcdafff06099', 'proposed', 'legacy-agent', 'create_pull_request', 'e901f341c020cd83f8f0effdf8fe7ae3575b4b0350d9344c5e7135c33b5f8493', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "octo", "title": "hmac:887ed3801578c781"}', '{"risk_tier": 2, "action_class": "write", "correlation_id": "46150663-99c9-4c02-9cf7-ae57519c8bf1", "ttl_expires_at": "2026-12-30T20:05:30.090Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "3867b7f2-3396-42d4-8461-3d3d48999d72", "quorum_threshold": 1}', '628525bb7864e66aa83ef3ac351d8e84263dcbc67e2cd8ffcaade5404162d5df', '6bac7c7c47dac14962c760fa5ae21ede512f30317100227353706a0db3755b6d', '2026-12-30 20:05:24.095+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (65, 'ece9001f-8053-4e98-b672-bcdafff06099', 'escalated', 'legacy-agent', 'create_pull_request', 'e901f341c020cd83f8f0effdf8fe7ae3575b4b0350d9344c5e7135c33b5f8493', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION", "correlation_id": "46150663-99c9-4c02-9cf7-ae57519c8bf1"}', '6bac7c7c47dac14962c760fa5ae21ede512f30317100227353706a0db3755b6d', '27180da7edc9502485f424164ca1ac1c4e0ec6f7a6fad8e76499835599083ad0', '2026-12-30 20:05:24.095+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (66, '748bd176-45fc-4bbd-a668-e4127dae5844', 'proposed', 'legacy-agent', 'create_pull_request', '4d9b7d556225a72c81f9371f22ea95ddddb33842352208435df40349be326927', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "octo", "title": "hmac:b294482c80ed264c"}', '{"risk_tier": 2, "action_class": "write", "correlation_id": "e2360277-c1f1-4562-845c-db537b6576cf", "ttl_expires_at": "2026-12-30T20:05:30.102Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "b513a0a0-2fb6-4448-9455-b5116f46558f", "quorum_threshold": 1}', '27180da7edc9502485f424164ca1ac1c4e0ec6f7a6fad8e76499835599083ad0', '11df116da02218cac0018b990837f1529d27d1a8ec3fb01c02d39cf4a800aaa5', '2026-12-30 20:05:24.107+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (67, '748bd176-45fc-4bbd-a668-e4127dae5844', 'blocked', 'legacy-agent', 'create_pull_request', '4d9b7d556225a72c81f9371f22ea95ddddb33842352208435df40349be326927', NULL, '{"to": "blocked", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "reason": "BLOCKED_ESCALATION_CAP", "outcome": "block"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "BLOCKED_ESCALATION_CAP", "correlation_id": "e2360277-c1f1-4562-845c-db537b6576cf"}', '11df116da02218cac0018b990837f1529d27d1a8ec3fb01c02d39cf4a800aaa5', '80158658931f8bb7a80b84a8a90962615c7d3670c663637d3e4a9a5a17f44b1e', '2026-12-30 20:05:24.107+00', 'k1', 1);


--
-- Data for Name: circuit_breaker; Type: TABLE DATA; Schema: public; Owner: -
--



--
-- Data for Name: identities; Type: TABLE DATA; Schema: public; Owner: -
--



--
-- Data for Name: quorum_votes; Type: TABLE DATA; Schema: public; Owner: -
--



--
-- Data for Name: rate_cap; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.rate_cap VALUES ('legacy-agent', 'get_issue', '2026-12-30 20:05:00+00', 3);


--
-- Data for Name: retention_policy; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.retention_policy VALUES (1, 30);


--
-- Data for Name: tool_catalogs; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.tool_catalogs VALUES ('331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', '{"tools": [{"name": "get_issue", "schema": {"type": "object", "required": ["owner", "repo", "number"], "properties": {"repo": {"type": "string", "pattern": "^[A-Za-z0-9._-]+$", "maxLength": 100}, "owner": {"type": "string", "pattern": "^[A-Za-z0-9._-]+$", "maxLength": 39}, "number": {"type": "integer", "maximum": 2147483647, "minimum": 1}}, "maxProperties": 3, "additionalProperties": false}, "riskTier": 1, "actionClass": "read", "resourceKey": "{owner}/{repo}", "auditPlainFields": ["owner", "repo", "number"], "resourceAllowlist": ["octo/ok", "octo/bad"]}, {"name": "create_pull_request", "schema": {"type": "object", "required": ["owner", "repo", "title", "head", "base"], "properties": {"base": {"type": "string", "maxLength": 255}, "body": {"type": "string", "maxLength": 65536}, "head": {"type": "string", "maxLength": 255}, "repo": {"type": "string", "pattern": "^[A-Za-z0-9._-]+$", "maxLength": 100}, "owner": {"type": "string", "pattern": "^[A-Za-z0-9._-]+$", "maxLength": 39}, "title": {"type": "string", "maxLength": 256}}, "maxProperties": 6, "additionalProperties": false}, "riskTier": 2, "actionClass": "write", "resourceKey": "{owner}/{repo}", "auditPlainFields": ["owner", "repo"], "resourceAllowlist": ["octo/ok", "octo/bad"]}, {"name": "close_issue", "schema": {"type": "object", "required": ["owner", "repo", "number"], "properties": {"repo": {"type": "string", "pattern": "^[A-Za-z0-9._-]+$", "maxLength": 100}, "owner": {"type": "string", "pattern": "^[A-Za-z0-9._-]+$", "maxLength": 39}, "number": {"type": "integer", "maximum": 2147483647, "minimum": 1}}, "maxProperties": 3, "additionalProperties": false}, "riskTier": 3, "actionClass": "destructive", "resourceKey": "{owner}/{repo}", "auditPlainFields": ["owner", "repo", "number"], "resourceAllowlist": ["octo/ok", "octo/bad"]}]}', '2026-12-30 20:05:17.293532+00');


--
-- Name: approval_receipts_id_seq; Type: SEQUENCE SET; Schema: public; Owner: -
--

SELECT pg_catalog.setval('public.approval_receipts_id_seq', 7, true);


--
-- Name: action_runs action_runs_actor_idempotency_unique; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.action_runs
    ADD CONSTRAINT action_runs_actor_idempotency_unique UNIQUE (actor_id, idempotency_key);


--
-- Name: action_runs action_runs_correlation_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.action_runs
    ADD CONSTRAINT action_runs_correlation_id_key UNIQUE (correlation_id);


--
-- Name: action_runs action_runs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.action_runs
    ADD CONSTRAINT action_runs_pkey PRIMARY KEY (id);


--
-- Name: approval_receipts approval_receipts_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.approval_receipts
    ADD CONSTRAINT approval_receipts_pkey PRIMARY KEY (id);


--
-- Name: audit_binding_cutoff audit_binding_cutoff_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_binding_cutoff
    ADD CONSTRAINT audit_binding_cutoff_pkey PRIMARY KEY (id);


--
-- Name: audit_chain_head audit_chain_head_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_chain_head
    ADD CONSTRAINT audit_chain_head_pkey PRIMARY KEY (id);


--
-- Name: audit_events audit_events_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.audit_events
    ADD CONSTRAINT audit_events_pkey PRIMARY KEY (seq_no);


--
-- Name: audit_events chk_audit_events_seq_range; Type: CHECK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE public.audit_events
    ADD CONSTRAINT chk_audit_events_seq_range CHECK (((seq_no >= 1) AND (seq_no <= '9007199254740991'::bigint))) NOT VALID;


--
-- Name: audit_events chk_audit_run_correlation; Type: CHECK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE public.audit_events
    ADD CONSTRAINT chk_audit_run_correlation CHECK (((action_run_id IS NULL) OR COALESCE((jsonb_typeof((metadata -> 'correlation_id'::text)) = 'string'::text), false))) NOT VALID;


--
-- Name: identities chk_identities_finite; Type: CHECK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE public.identities
    ADD CONSTRAINT chk_identities_finite CHECK ((isfinite(created_at) AND ((disabled_at IS NULL) OR isfinite(disabled_at)))) NOT VALID;


--
-- Name: circuit_breaker circuit_breaker_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.circuit_breaker
    ADD CONSTRAINT circuit_breaker_pkey PRIMARY KEY (tool_name);


--
-- Name: identities pk_identities; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.identities
    ADD CONSTRAINT pk_identities PRIMARY KEY (id);


--
-- Name: quorum_votes quorum_votes_action_run_id_approver_id_key; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.quorum_votes
    ADD CONSTRAINT quorum_votes_action_run_id_approver_id_key UNIQUE (action_run_id, approver_id);


--
-- Name: quorum_votes quorum_votes_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.quorum_votes
    ADD CONSTRAINT quorum_votes_pkey PRIMARY KEY (id);


--
-- Name: rate_cap rate_cap_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.rate_cap
    ADD CONSTRAINT rate_cap_pkey PRIMARY KEY (actor_id, tool_name, window_start);


--
-- Name: retention_policy retention_policy_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.retention_policy
    ADD CONSTRAINT retention_policy_pkey PRIMARY KEY (id);


--
-- Name: tool_catalogs tool_catalogs_pkey; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.tool_catalogs
    ADD CONSTRAINT tool_catalogs_pkey PRIMARY KEY (version);


--
-- Name: identities uq_identities_token_hash; Type: CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.identities
    ADD CONSTRAINT uq_identities_token_hash UNIQUE (token_hash);


--
-- Name: action_runs_executor_approved_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX action_runs_executor_approved_idx ON public.action_runs USING btree (current_state, id) WHERE ((current_state)::text = 'approved'::text);


--
-- Name: action_runs_executor_executing_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX action_runs_executor_executing_idx ON public.action_runs USING btree (current_state, execution_claimed_at) WHERE (((current_state)::text = 'executing'::text) AND (execution_claimed_at IS NULL));


--
-- Name: action_runs_result_expiry_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX action_runs_result_expiry_idx ON public.action_runs USING btree (result_expires_at) WHERE (result_encrypted IS NOT NULL);


--
-- Name: approval_receipts_by_correlation; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX approval_receipts_by_correlation ON public.approval_receipts USING btree (correlation_id);


--
-- Name: approval_receipts_by_decision; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX approval_receipts_by_decision ON public.approval_receipts USING btree (decision_seq_no, id);


--
-- Name: audit_events_correlation_idx; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX audit_events_correlation_idx ON public.audit_events USING btree (((metadata ->> 'correlation_id'::text))) WHERE (metadata ? 'correlation_id'::text);


--
-- Name: audit_events_one_execution_claim; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX audit_events_one_execution_claim ON public.audit_events USING btree (action_run_id) WHERE ((event_type)::text = 'execution_claimed'::text);


--
-- Name: idx_action_runs_actor_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_action_runs_actor_created ON public.action_runs USING btree (actor_id, created_at);


--
-- Name: idx_action_runs_pending_approval; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_action_runs_pending_approval ON public.action_runs USING btree (ttl_expires_at) WHERE ((current_state)::text = 'pending_approval'::text);


--
-- Name: idx_action_runs_stale_executing; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_action_runs_stale_executing ON public.action_runs USING btree (updated_at) WHERE ((current_state)::text = 'executing'::text);


--
-- Name: idx_action_runs_ttl; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_action_runs_ttl ON public.action_runs USING btree (ttl_expires_at) WHERE ((current_state)::text = 'pending_approval'::text);


--
-- Name: idx_audit_events_actor_type_created; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_audit_events_actor_type_created ON public.audit_events USING btree (actor_id, event_type, created_at);


--
-- Name: idx_audit_events_run_seq; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_audit_events_run_seq ON public.audit_events USING btree (action_run_id, seq_no);


--
-- Name: idx_identities_token_hash; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_identities_token_hash ON public.identities USING btree (token_hash);


--
-- Name: idx_quorum_votes_run_id; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_quorum_votes_run_id ON public.quorum_votes USING btree (action_run_id);


--
-- Name: idx_rate_cap_window_start; Type: INDEX; Schema: public; Owner: -
--

CREATE INDEX idx_rate_cap_window_start ON public.rate_cap USING btree (window_start);


--
-- Name: uq_identities_token_next; Type: INDEX; Schema: public; Owner: -
--

CREATE UNIQUE INDEX uq_identities_token_next ON public.identities USING btree (token_next_hash) WHERE (token_next_hash IS NOT NULL);


--
-- Name: approval_receipts approval_receipts_insert_check; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER approval_receipts_insert_check BEFORE INSERT ON public.approval_receipts FOR EACH ROW EXECUTE FUNCTION public.chk_approval_receipts_insert();


--
-- Name: approval_receipts approval_receipts_no_mutate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER approval_receipts_no_mutate BEFORE DELETE OR UPDATE ON public.approval_receipts FOR EACH ROW EXECUTE FUNCTION public.approval_receipts_immutable();


--
-- Name: audit_events audit_events_append; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER audit_events_append AFTER INSERT ON public.audit_events FOR EACH ROW EXECUTE FUNCTION public.audit_events_append();


--
-- Name: audit_events audit_events_append_lock; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER audit_events_append_lock BEFORE INSERT ON public.audit_events FOR EACH STATEMENT EXECUTE FUNCTION public.audit_events_append();


--
-- Name: audit_events audit_events_insert_check; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER audit_events_insert_check BEFORE INSERT ON public.audit_events FOR EACH ROW EXECUTE FUNCTION public.chk_audit_events_insert();


--
-- Name: audit_events audit_events_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON public.audit_events FOR EACH STATEMENT EXECUTE FUNCTION public.prevent_audit_mutation();


--
-- Name: audit_events audit_events_no_update_delete; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER audit_events_no_update_delete BEFORE DELETE OR UPDATE ON public.audit_events FOR EACH ROW EXECUTE FUNCTION public.prevent_audit_mutation();


--
-- Name: quorum_votes quorum_votes_insert_check; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER quorum_votes_insert_check BEFORE INSERT ON public.quorum_votes FOR EACH ROW EXECUTE FUNCTION public.chk_quorum_votes_insert();


--
-- Name: identities trg_identity_hash_xref; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_identity_hash_xref BEFORE INSERT OR UPDATE ON public.identities FOR EACH ROW EXECUTE FUNCTION public.chk_identity_hash_xref();


--
-- Name: identities trg_identity_nodelete; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_identity_nodelete BEFORE DELETE ON public.identities FOR EACH ROW EXECUTE FUNCTION public.chk_identity_delete();


--
-- Name: identities trg_identity_update; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_identity_update BEFORE UPDATE ON public.identities FOR EACH ROW EXECUTE FUNCTION public.chk_identity_update();


--
-- Name: tool_catalogs trg_tool_catalogs_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_tool_catalogs_no_truncate BEFORE TRUNCATE ON public.tool_catalogs FOR EACH STATEMENT EXECUTE FUNCTION public.tool_catalogs_no_mutate();


--
-- Name: tool_catalogs trg_tool_catalogs_no_update; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trg_tool_catalogs_no_update BEFORE DELETE OR UPDATE ON public.tool_catalogs FOR EACH STATEMENT EXECUTE FUNCTION public.tool_catalogs_no_mutate();


--
-- Name: action_runs trig_action_runs_delete; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trig_action_runs_delete BEFORE DELETE ON public.action_runs FOR EACH ROW EXECUTE FUNCTION public.chk_action_runs_delete();


--
-- Name: action_runs trig_action_runs_finite_times; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trig_action_runs_finite_times BEFORE INSERT OR UPDATE ON public.action_runs FOR EACH ROW EXECUTE FUNCTION public.chk_action_runs_finite_times();


--
-- Name: action_runs trig_action_runs_insert; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trig_action_runs_insert BEFORE INSERT ON public.action_runs FOR EACH ROW EXECUTE FUNCTION public.chk_action_runs_insert();


--
-- Name: action_runs trig_action_runs_update; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER trig_action_runs_update BEFORE UPDATE ON public.action_runs FOR EACH ROW EXECUTE FUNCTION public.chk_action_runs_update();


--
-- Name: quorum_votes quorum_votes_action_run_id_fkey; Type: FK CONSTRAINT; Schema: public; Owner: -
--

ALTER TABLE ONLY public.quorum_votes
    ADD CONSTRAINT quorum_votes_action_run_id_fkey FOREIGN KEY (action_run_id) REFERENCES public.action_runs(id) ON DELETE CASCADE;


--
-- Name: SCHEMA public; Type: ACL; Schema: -; Owner: -
--

REVOKE USAGE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO gateway_role;
GRANT USAGE ON SCHEMA public TO agentgate_verifier;


--
-- Name: FUNCTION audit_events_append(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.audit_events_append() FROM PUBLIC;


--
-- Name: FUNCTION audit_lock_head(); Type: ACL; Schema: public; Owner: -
--

REVOKE ALL ON FUNCTION public.audit_lock_head() FROM PUBLIC;
GRANT ALL ON FUNCTION public.audit_lock_head() TO gateway_role;


--
-- Name: TABLE action_runs; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE public.action_runs TO gateway_role;


--
-- Name: COLUMN action_runs.id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(id) ON TABLE public.action_runs TO agentgate_verifier;


--
-- Name: COLUMN action_runs.correlation_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(correlation_id) ON TABLE public.action_runs TO agentgate_verifier;


--
-- Name: COLUMN action_runs.tool_name; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(tool_name) ON TABLE public.action_runs TO agentgate_verifier;


--
-- Name: COLUMN action_runs.actor_id; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(actor_id) ON TABLE public.action_runs TO agentgate_verifier;


--
-- Name: COLUMN action_runs.current_state; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(current_state) ON TABLE public.action_runs TO agentgate_verifier;


--
-- Name: COLUMN action_runs.ttl_expires_at; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(ttl_expires_at) ON TABLE public.action_runs TO agentgate_verifier;


--
-- Name: COLUMN action_runs.approved_by; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(approved_by) ON TABLE public.action_runs TO agentgate_verifier;


--
-- Name: COLUMN action_runs.created_at; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(created_at) ON TABLE public.action_runs TO agentgate_verifier;


--
-- Name: COLUMN action_runs.updated_at; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(updated_at) ON TABLE public.action_runs TO agentgate_verifier;


--
-- Name: COLUMN action_runs.catalog_version; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT(catalog_version) ON TABLE public.action_runs TO agentgate_verifier;


--
-- Name: TABLE approval_receipts; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT,INSERT ON TABLE public.approval_receipts TO agentgate_app;
GRANT SELECT ON TABLE public.approval_receipts TO agentgate_verifier;


--
-- Name: TABLE audit_binding_cutoff; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.audit_binding_cutoff TO gateway_role;
GRANT SELECT ON TABLE public.audit_binding_cutoff TO agentgate_verifier;


--
-- Name: TABLE audit_chain_head; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.audit_chain_head TO gateway_role;
GRANT SELECT ON TABLE public.audit_chain_head TO agentgate_verifier;


--
-- Name: TABLE audit_events; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT,INSERT ON TABLE public.audit_events TO gateway_role;
GRANT SELECT ON TABLE public.audit_events TO agentgate_verifier;


--
-- Name: TABLE circuit_breaker; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE public.circuit_breaker TO gateway_role;


--
-- Name: TABLE identities; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.identities TO gateway_role;


--
-- Name: TABLE quorum_votes; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT,INSERT ON TABLE public.quorum_votes TO gateway_role;


--
-- Name: TABLE rate_cap; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE public.rate_cap TO gateway_role;


--
-- Name: TABLE retention_policy; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT ON TABLE public.retention_policy TO gateway_role;
GRANT SELECT ON TABLE public.retention_policy TO agentgate_verifier;


--
-- Name: TABLE tool_catalogs; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT,INSERT ON TABLE public.tool_catalogs TO gateway_role;


--
-- PostgreSQL database dump complete
--


