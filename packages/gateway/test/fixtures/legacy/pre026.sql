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
    AS $$
BEGIN
  RAISE EXCEPTION 'approval_receipts: rows are immutable';
  RETURN NULL;
END;
$$;


--
-- Name: chk_action_runs_delete(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.chk_action_runs_delete() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  -- outcome_unknown is NEVER deletable by any role.
  IF OLD.current_state = 'outcome_unknown' THEN
    RAISE EXCEPTION
      'action_runs: run % in state outcome_unknown may not be deleted',
      OLD.id
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  -- Only the five fully-terminal states are eligible for deletion,
  -- and only once their retention window has closed.
  IF OLD.current_state NOT IN ('executed', 'failed', 'blocked', 'rejected', 'expired')
     OR OLD.retention_delete_at IS NULL
     OR OLD.retention_delete_at > clock_timestamp()
  THEN
    RAISE EXCEPTION
      'action_runs: illegal delete of run % in state % (retention_delete_at=%)',
      OLD.id, OLD.current_state, OLD.retention_delete_at
      USING ERRCODE = 'integrity_constraint_violation';
  END IF;

  RETURN OLD;
END;
$$;


--
-- Name: chk_action_runs_update(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.chk_action_runs_update() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
  -- ---- Immutable columns: once written at INSERT they must never change ----
  IF NEW.payload_hash       IS DISTINCT FROM OLD.payload_hash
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
  -- This prevents an attacker from pre-setting approved_by without a real approval.
  -- The message includes "no_self_approval" so the existing DB-level constraint
  -- test assertion continues to match (the trigger fires before the CHECK constraint).
  IF NEW.approved_by IS DISTINCT FROM OLD.approved_by THEN
    IF NOT (OLD.current_state = 'pending_approval' AND NEW.current_state = 'approved') THEN
      RAISE EXCEPTION
        'action_runs: approved_by violates no_self_approval or immutability on run %', OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
  END IF;

  -- ---- retention_delete_at: settable once, only in a terminal transition,
  --      and only to a future timestamp ----
  IF NEW.retention_delete_at IS DISTINCT FROM OLD.retention_delete_at THEN
    -- Already set: immutable
    IF OLD.retention_delete_at IS NOT NULL THEN
      RAISE EXCEPTION
        'action_runs: retention_delete_at is immutable once set (run %)', OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    -- Backdated value rejected (prevents shortening the retention window)
    IF NEW.retention_delete_at <= clock_timestamp() THEN
      RAISE EXCEPTION
        'action_runs: retention_delete_at must be in the future (run %)', OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    -- Must be part of a terminal state transition
    IF NEW.current_state IS NOT DISTINCT FROM OLD.current_state
       OR NEW.current_state NOT IN ('executed', 'failed', 'blocked', 'rejected', 'expired')
    THEN
      RAISE EXCEPTION
        'action_runs: retention_delete_at may only be set in a terminal state transition (run %)', OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;
  END IF;

  -- ---- State must follow the legal transition table ----
  IF NEW.current_state IS DISTINCT FROM OLD.current_state THEN
    -- outcome_unknown is special: pre-terminal but accepts late execution results.
    IF OLD.current_state = 'outcome_unknown' THEN
      IF NEW.current_state NOT IN ('executed', 'failed') THEN
        RAISE EXCEPTION
          'action_runs: illegal transition outcome_unknown -> % on run %',
          NEW.current_state, OLD.id
          USING ERRCODE = 'integrity_constraint_violation';
      END IF;
      RETURN NEW;
    END IF;

    -- Fully-terminal states: no transitions out at all.
    IF OLD.current_state IN ('executed', 'failed', 'blocked', 'rejected', 'expired') THEN
      RAISE EXCEPTION
        'action_runs: attempted transition from terminal state % on run %',
        OLD.current_state, OLD.id
        USING ERRCODE = 'integrity_constraint_violation';
    END IF;

    -- Legal transition table (must match machine.ts exactly).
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
-- Name: chk_identity_delete(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.chk_identity_delete() RETURNS trigger
    LANGUAGE plpgsql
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
-- Name: prevent_audit_mutation(); Type: FUNCTION; Schema: public; Owner: -
--

CREATE FUNCTION public.prevent_audit_mutation() RETURNS trigger
    LANGUAGE plpgsql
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
    CONSTRAINT approval_receipts_decision_check CHECK ((decision = ANY (ARRAY['approved'::text, 'rejected'::text])))
);


--
-- Name: audit_chain_head; Type: TABLE; Schema: public; Owner: -
--

CREATE TABLE public.audit_chain_head (
    id integer NOT NULL,
    seq_no bigint NOT NULL,
    event_hash character(64) NOT NULL,
    CONSTRAINT audit_chain_head_id_check CHECK ((id = 1)),
    CONSTRAINT chk_audit_chain_head_event_hash CHECK ((event_hash ~ '^[0-9a-f]{64}$'::text))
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
    CONSTRAINT chk_audit_events_event_type CHECK (((event_type)::text = ANY ((ARRAY['approval_hash_mismatch'::character varying, 'approved'::character varying, 'blocked'::character varying, 'detail_viewed'::character varying, 'escalated'::character varying, 'evidence_exported'::character varying, 'executed'::character varying, 'executing'::character varying, 'expired'::character varying, 'failed'::character varying, 'idempotency_mismatch'::character varying, 'idempotency_mismatch_capped'::character varying, 'identity_committed'::character varying, 'identity_created'::character varying, 'identity_disabled'::character varying, 'identity_rotated'::character varying, 'outcome_unknown'::character varying, 'proposed'::character varying, 'quorum_vote'::character varying, 'receipt_write_failed'::character varying, 'rejected'::character varying])::text[]))),
    CONSTRAINT chk_audit_events_payload_hash CHECK ((payload_hash ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT chk_audit_events_prev_event_hash CHECK ((prev_event_hash ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT chk_audit_run_id_null CHECK (((action_run_id IS NOT NULL) OR ((event_type)::text = ANY ((ARRAY['identity_created'::character varying, 'identity_rotated'::character varying, 'identity_committed'::character varying, 'identity_disabled'::character varying])::text[]))))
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

INSERT INTO public.action_runs VALUES ('59c8c3c9-bd1d-44a4-b6b7-917bc099f335', '4e8e752d-0dce-4f71-8533-c1cbeeaf5871', '60099c8a-8bbf-42af-961a-ad2a5f577045', 'get_issue', 'read', 'legacy-agent', 'c1da5f17591d2738f7d2789694402d75ef7df96677d5eb53c1abe8bbddf3894e', NULL, 'executed', 1, '2026-12-30 20:05:04.243837+00', NULL, '2026-12-30 20:04:58.238956+00', '2026-12-30 20:04:58.390614+00', '2027-01-29 20:04:58.390614+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', '2026-12-30 20:04:58.344661+00', '{"number": 1, "hmac:708f2fc6578e2092": "hmac:7e0c47d9c5b0091f", "hmac:7f92aa42ed1e6bdb": "hmac:34e28f7ca58948b4"}', 1, '\x87d352585765637657bacee60c387f815b0bc7aafb47bc522028c474119dd0fb0e26be1d95621e617ba93f5d08fbadc0deba3799547e92b3164a1adbb4930c32740e01661827dc426c09599c1f6b653abca9d65912ad37746e990f5382dc564edc2b4e0552d8f60d9f48a5d65e07a21b0470b4c4173312c73000e92d71881d6f55e0aa72a0a0ee6e4e2bdd', 'k1', '2026-12-31 20:04:58.397215+00', false, NULL, NULL);
INSERT INTO public.action_runs VALUES ('63e6036a-bd6f-480d-bd1b-e9b0bfc0bc64', 'dd44ae8b-3676-4c4a-aa8e-dd64615eb658', 'f30fe28f-8904-46ac-8594-d7d0df7dbde4', 'get_issue', 'read', 'legacy-agent', 'c7ed0e8d30fe1900102460fd9844d3e4ad5ca00979c095ebe1c591a3cbb4342e', NULL, 'failed', 1, '2026-12-30 20:05:04.387217+00', NULL, '2026-12-30 20:04:58.354972+00', '2026-12-30 20:04:58.429716+00', '2027-01-29 20:04:58.429716+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', '2026-12-30 20:04:58.423255+00', NULL, 1, NULL, NULL, NULL, false, 422, 'Validation failed for fetch-stub-canary using Bearer ghp_legacy_fixture_not_a_token');
INSERT INTO public.action_runs VALUES ('9db06d15-bdb2-4c47-a1dc-49d759501c69', 'e9c435ff-a619-468f-ae53-56872212a093', 'e9b79142-862b-4e89-bb1b-73c667bb3803', 'get_issue', 'read', 'legacy-agent', 'c1da5f17591d2738f7d2789694402d75ef7df96677d5eb53c1abe8bbddf3894e', NULL, 'executed', 1, '2026-12-30 20:05:04.330867+00', NULL, '2026-12-30 20:04:58.33002+00', '2026-12-30 20:04:58.411641+00', '2027-01-29 20:04:58.411642+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', '2026-12-30 20:04:58.401118+00', '{"number": 1, "hmac:708f2fc6578e2092": "hmac:7e0c47d9c5b0091f", "hmac:7f92aa42ed1e6bdb": "hmac:34e28f7ca58948b4"}', 1, '\xc340a0f7d5806ca32f13b1316085e8b22c4d389ecff74669c8b014dae426a11f2da7cef26b4212745692e3a75d67d626f03bcf45ed618a2d8846c400bd8da09f89b5f4c4f65f792cfee58226f48a4115a3ede53f663f6d0a579b1b8570f7ece1f77c08d18f8b46bd0ded50038d49725ed34aad8844c36d4f361d081b9363e0357791e98c32e6f0141eebf3', 'k1', '2026-12-31 20:04:58.41596+00', false, NULL, NULL);
INSERT INTO public.action_runs VALUES ('623f9967-3852-4de1-86b2-82efd44008bf', '891b8ab8-58fa-49e6-b1a0-5450d69ef062', 'af5b8e40-decd-4953-b64c-f1d33d152335', 'create_pull_request', 'write', 'legacy-agent', '45036e1dd268edae93475b11c5b4bfc2542e0b0feaa261af4ee1998029898e9d', NULL, 'rejected', 2, '2026-12-30 20:05:04.546472+00', NULL, '2026-12-30 20:04:58.545883+00', '2026-12-30 20:04:58.563076+00', '2027-01-29 20:04:58.563076+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', NULL, NULL, 1, NULL, NULL, NULL, false, NULL, NULL);
INSERT INTO public.action_runs VALUES ('5a900332-1fb6-4030-9a25-c5df3a1fc576', '4680e33a-cb3d-4c51-98a6-f1cbc0cd8766', '6d25076b-32db-4085-b9e7-8846cc20bc76', 'create_pull_request', 'write', 'legacy-agent', '1c13090d6759d193ab9d6c229f31167cc45176b30a7d034c3c135c098f3413aa', NULL, 'rejected', 2, '2026-12-30 20:05:04.569491+00', NULL, '2026-12-30 20:04:58.568921+00', '2026-12-30 20:04:58.58523+00', '2027-01-29 20:04:58.58523+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', NULL, NULL, 1, NULL, NULL, NULL, false, NULL, NULL);
INSERT INTO public.action_runs VALUES ('e7f44e34-66c5-46f7-b484-f38afcdc9971', '9d3650af-bdd4-4359-860b-9bb3aa678d39', '965a9b87-cf55-4f54-92a6-1edc38f9e6e2', 'create_pull_request', 'write', 'legacy-agent', '28a0fafeabad0cc8a38b06d817d2d18b4f045dbf1014c1ad60789f7340b970bb', NULL, 'blocked', 2, '2026-12-30 20:05:04.613723+00', NULL, '2026-12-30 20:04:58.613303+00', '2026-12-30 20:04:58.616334+00', '2027-01-29 20:04:58.616334+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', NULL, NULL, 1, NULL, NULL, NULL, false, NULL, NULL);
INSERT INTO public.action_runs VALUES ('02b1604d-0e71-43ea-8584-0a57bcc3fbf4', '11cf97d4-bce3-4b87-a159-a31ba26ed31e', '130ddfc9-7cfe-4d8a-bf83-7fce83ee0ca5', 'create_pull_request', 'write', 'legacy-agent', '4fa631d883f7cc6353834fe30797aa139958058148f14b7816300162c26539cc', NULL, 'failed', 2, '2026-12-30 20:05:04.499237+00', 'legacy-approver', '2026-12-30 20:04:58.498637+00', '2026-12-30 20:04:58.947872+00', '2027-01-29 20:04:58.947873+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', '2026-12-30 20:04:58.944952+00', NULL, 1, NULL, NULL, NULL, false, 422, 'Validation failed for fetch-stub-canary using Bearer ghp_legacy_fixture_not_a_token');
INSERT INTO public.action_runs VALUES ('3226ad63-6c8b-4fdd-87da-db0a440e4f60', 'a759a189-1239-48b0-9018-a9449e63f8d1', '902caa6b-008d-454f-8a01-8b46f02faae1', 'create_pull_request', 'write', 'legacy-agent', '84ad6edeecc91e3f457e037db85b8e22d64a6d379423dad837516575f98383d6', NULL, 'executed', 2, '2026-12-30 20:05:04.409296+00', 'legacy-approver', '2026-12-30 20:04:58.408528+00', '2026-12-30 20:04:58.958581+00', '2027-01-29 20:04:58.958581+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', '2026-12-30 20:04:58.954726+00', '{"body": "hmac:34e28f7ca58948b4", "title": "hmac:7e0c47d9c5b0091f", "hmac:a1aee91375640cef": "hmac:46e2ad34cc395232"}', 1, '\xd2a0944c9cdce1a2a8453e432d6cc610ba853cb8b939e884b3501d26144f22168cdb0647c221f4847e2d5aec12521bd380b1893b548ee8db80bf7a8cdcbcb96972fee7e3a568f052767569ab22826bb166711e87a3c461ddadc25dcd53d92dac42a4ec75cab1abb4ab8efd318d88ba14c311995c5d72e82cb08a14a1a807bda712e7e5b80691019e178ba0', 'k1', '2026-12-31 20:04:58.961639+00', false, NULL, NULL);
INSERT INTO public.action_runs VALUES ('7bb1e89d-a945-404d-bbbd-4e5c1ac0f39e', 'fd068179-7495-4792-8bdf-ae2c9ffb25fa', '326e8b09-b997-4f28-acd5-81499fb120c1', 'create_pull_request', 'write', 'legacy-agent', 'b100fa46718e65ec89b483df27418f84379dce89dd12b01b3f63e306be134f77', NULL, 'failed', 2, '2026-12-30 20:05:04.522772+00', 'legacy-approver', '2026-12-30 20:04:58.521878+00', '2026-12-30 20:04:58.981236+00', '2027-01-29 20:04:58.981236+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', '2026-12-30 20:04:58.978499+00', NULL, 1, NULL, NULL, NULL, false, 422, 'Validation failed for fetch-stub-canary using Bearer ghp_legacy_fixture_not_a_token');
INSERT INTO public.action_runs VALUES ('fcf74224-2165-4082-bc01-9c39a2ed83a5', '4b468d3c-3e40-4eb9-b183-1610fdc40330', '1a708c25-12de-49fd-ad29-7272bba408b0', 'create_pull_request', 'write', 'legacy-agent', '77ec07a31823a2afffaa6504e6ac9db74b9cce40f29b850abbf739b9461dffb0', NULL, 'expired', 2, '2026-12-30 20:05:04.593013+00', NULL, '2026-12-30 20:04:58.592483+00', '2026-12-30 20:05:05.490651+00', '2027-01-29 20:05:05.490651+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', NULL, NULL, 1, NULL, NULL, NULL, false, NULL, NULL);
INSERT INTO public.action_runs VALUES ('a24363b5-5a9c-44fe-8033-6f35449eeca8', 'eafe60e4-a752-4ae5-894b-525ab2ee9643', '48045c52-4128-47eb-b420-0ea3c591ce7b', 'create_pull_request', 'write', 'legacy-agent', '3ace0f3468f936c0aa9e45e5d223b497b1a0cf654f6f13ae52dd65ad622aa9df', NULL, 'executed', 2, '2026-12-30 20:05:04.474912+00', 'legacy-approver', '2026-12-30 20:04:58.474362+00', '2026-12-30 20:04:58.991795+00', '2027-01-29 20:04:58.991795+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', '2026-12-30 20:04:58.988575+00', '{"body": "hmac:34e28f7ca58948b4", "title": "hmac:7e0c47d9c5b0091f", "hmac:a1aee91375640cef": "hmac:46e2ad34cc395232"}', 1, '\x9c79acbfee5b02b11d7939d3fe2e74a953cd00307642e89580b1bb98468c27cc57915cc5fbc166c186f97601c63bf8e6e5819915454a04b036322f4a39241e5132fbc82ecf5942afb6f0ff2777cb8ec2cbcd06ec9965fe94a2e7ce2ffd952586721817fb289304c9a342e40a794b450e080780c3aaf7a6845ea4a3f608456fe8bc1761abc7a6719ebf22f8', 'k1', '2026-12-31 20:04:58.994771+00', false, NULL, NULL);
INSERT INTO public.action_runs VALUES ('5d27294d-2a75-4eda-ae5b-fab4183d0668', 'e0bfbed7-ba05-47c3-8841-41d82ffda7d0', 'e690e2f3-5a7f-4dcf-b702-15da99c50b36', 'create_pull_request', 'write', 'legacy-agent', '0f6fbd7e87088f331174401b823608439fab5982a122cf29b492ef1a2e3af6d2', NULL, 'expired', 2, '2026-12-30 20:05:04.60267+00', NULL, '2026-12-30 20:04:58.602096+00', '2026-12-30 20:05:05.503615+00', '2027-01-29 20:05:05.503615+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', NULL, NULL, 1, NULL, NULL, NULL, false, NULL, NULL);
INSERT INTO public.action_runs VALUES ('56e596bc-7cf8-401a-ac5c-75b4060730ad', '0f06369d-c5f9-42ab-b2ae-391ca220987a', '1c1b2b89-b16a-4155-8f24-e8c9bcf6df98', 'create_pull_request', 'write', 'legacy-agent', '033ccde1ab5b252b888dd2519229ce71650853ef7f911f7fadc8e0d2728390a6', NULL, 'executed', 2, '2026-12-30 20:05:04.446356+00', 'legacy-approver', '2026-12-30 20:04:58.445772+00', '2026-12-30 20:04:58.970298+00', '2027-01-29 20:04:58.970298+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', '2026-12-30 20:04:58.966927+00', '{"body": "hmac:34e28f7ca58948b4", "title": "hmac:7e0c47d9c5b0091f", "hmac:a1aee91375640cef": "hmac:46e2ad34cc395232"}', 1, '\x7e4eaab2d0edc03eab6383514df5c4ab3e5bd0df58610f7cccee70cfdc572a1c9230fa0172c60a5e08076f78dab6b337a40f2d289fbc29041faf956f84768d3f32acd96a6853a23c4cd4f3a8531339a2d368a172a66fd7b4d65f1e5fb4251e424fc3bb18e6931a3ac64f374e60de52e83e3fa1d43f35caaebff0518fa3ed3a75d545b33b0a4527a1233a9a', 'k1', '2026-12-31 20:04:58.973895+00', false, NULL, NULL);
INSERT INTO public.action_runs VALUES ('eb355853-cb10-4e1b-be25-a942a461a41b', '6971a8b8-9dfb-495f-8367-a2801eb430d7', 'd7849463-f885-4dcb-a8ee-9fddbc30bda0', 'create_pull_request', 'write', 'legacy-agent', 'b3fb371bac3c9f6c93455e1ee6bcf7f9977a0f32732bf6d7f14486cdf34e7e68', '\x8d6ac36b4b42b9030e44c74cf36b3e82ca7c36a7ae33584658d43da02d466e8b2ac8a79638f001c1a8035bb1f75c462d7993d0f697cbbbf7119cdaebac9597f73b79e4ac369ae9cb693345936da49250efcc51a9d855fe13e6ea0a4e66202bb922a86589320be4549ac52399d2a4d392a3794a7fa4a425ba88fc6182d5c13ef29f5692bf96290fab9dcf03e254285a1c34ed1660ed77f22b', 'pending_approval', 2, '2026-12-30 20:05:11.59598+00', NULL, '2026-12-30 20:05:05.594978+00', '2026-12-30 20:05:05.601501+00', NULL, '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', NULL, NULL, 1, NULL, NULL, NULL, false, NULL, NULL);
INSERT INTO public.action_runs VALUES ('e2be5867-7b82-4fe0-9046-520b320b5c73', 'd47e9485-6a2d-4b71-9303-748a86a4ba6a', '0c53a0ae-b9b4-4627-a512-37362e6a183f', 'create_pull_request', 'write', 'legacy-agent', 'f38ebf43401da2e324595dd543c1463b7df86118720955f68a95ae00a96c1c6d', NULL, 'blocked', 2, '2026-12-30 20:05:11.611694+00', NULL, '2026-12-30 20:05:05.610999+00', '2026-12-30 20:05:05.615285+00', '2027-01-29 20:05:05.615285+00', '331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', 'k1', NULL, NULL, 1, NULL, NULL, NULL, false, NULL, NULL);


--
-- Data for Name: approval_receipts; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.approval_receipts VALUES ('902caa6b-008d-454f-8a01-8b46f02faae1', 'approved', '{"v": 1, "key_id": "rk1", "decision": "approved", "tool_name": "create_pull_request", "decided_at": "2026-12-30T20:04:58.439Z", "approver_id": "legacy-approver", "audit_seq_no": 13, "binding_hash": "84ad6edeecc91e3f457e037db85b8e22d64a6d379423dad837516575f98383d6", "hash_version": 1, "correlation_id": "902caa6b-008d-454f-8a01-8b46f02faae1", "ttl_expires_at": "2026-12-30T20:05:04.409Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "audit_event_hash": "eb1c0829458de93996bf673deb964bef1dcc5ee3e935d7d299d79d85f2c7e51d"}', 'jclGJF9FuBIBGTikNs5LGi27JAsgQNhtDI6EVBBbCMIOfBaU94YqidXvnbvnvMH5qyWbLe5ROoTq705mfiNkDQ', 'rk1', '2026-12-30 20:04:58.443635+00');
INSERT INTO public.approval_receipts VALUES ('1c1b2b89-b16a-4155-8f24-e8c9bcf6df98', 'approved', '{"v": 1, "key_id": "rk1", "decision": "approved", "tool_name": "create_pull_request", "decided_at": "2026-12-30T20:04:58.466Z", "approver_id": "legacy-approver", "audit_seq_no": 17, "binding_hash": "033ccde1ab5b252b888dd2519229ce71650853ef7f911f7fadc8e0d2728390a6", "hash_version": 1, "correlation_id": "1c1b2b89-b16a-4155-8f24-e8c9bcf6df98", "ttl_expires_at": "2026-12-30T20:05:04.446Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "audit_event_hash": "7d4f305d5b6be8d6ccce29b57cf757c19b13d6d5d540154cc3d03368c8a03707"}', 'cBmDda-QXvhgipxTY8i3m0LenEca6gRNOpawl_649XcDMwEfuZKrPfnbqzYbn8guY91BwR56Cz5wqAKZjU5KBg', 'rk1', '2026-12-30 20:04:58.471102+00');
INSERT INTO public.approval_receipts VALUES ('48045c52-4128-47eb-b420-0ea3c591ce7b', 'approved', '{"v": 1, "key_id": "rk1", "decision": "approved", "tool_name": "create_pull_request", "decided_at": "2026-12-30T20:04:58.493Z", "approver_id": "legacy-approver", "audit_seq_no": 21, "binding_hash": "3ace0f3468f936c0aa9e45e5d223b497b1a0cf654f6f13ae52dd65ad622aa9df", "hash_version": 1, "correlation_id": "48045c52-4128-47eb-b420-0ea3c591ce7b", "ttl_expires_at": "2026-12-30T20:05:04.474Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "audit_event_hash": "9c20a65e66d8777e8224d6051fa8c52f639ea0cf48870f4288aa41dd4b531f37"}', 'b1jbZ_RibR0jwXb-VO8dBSFQHnY5BE6etg_kpC9IwFLgBoZvzMtw0DgSIyiTaQbFEdKwt70t9xcflp86450sBg', 'rk1', '2026-12-30 20:04:58.496199+00');
INSERT INTO public.approval_receipts VALUES ('130ddfc9-7cfe-4d8a-bf83-7fce83ee0ca5', 'approved', '{"v": 1, "key_id": "rk1", "decision": "approved", "tool_name": "create_pull_request", "decided_at": "2026-12-30T20:04:58.516Z", "approver_id": "legacy-approver", "audit_seq_no": 25, "binding_hash": "4fa631d883f7cc6353834fe30797aa139958058148f14b7816300162c26539cc", "hash_version": 1, "correlation_id": "130ddfc9-7cfe-4d8a-bf83-7fce83ee0ca5", "ttl_expires_at": "2026-12-30T20:05:04.499Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "audit_event_hash": "f392421453dfb76d390d1562212d746ce060fb81f3b73c9a355cec57003bb9d3"}', 'n_EXb9FUOqoPzQXf0GELlOrY18YbW0PLMgVjZUotniPS4Nx8rFvWjvV_8SUbtJrbY5O5MGIUxT2nKFzG08neCg', 'rk1', '2026-12-30 20:04:58.519528+00');
INSERT INTO public.approval_receipts VALUES ('326e8b09-b997-4f28-acd5-81499fb120c1', 'approved', '{"v": 1, "key_id": "rk1", "decision": "approved", "tool_name": "create_pull_request", "decided_at": "2026-12-30T20:04:58.540Z", "approver_id": "legacy-approver", "audit_seq_no": 29, "binding_hash": "b100fa46718e65ec89b483df27418f84379dce89dd12b01b3f63e306be134f77", "hash_version": 1, "correlation_id": "326e8b09-b997-4f28-acd5-81499fb120c1", "ttl_expires_at": "2026-12-30T20:05:04.522Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "audit_event_hash": "61cd92626c5acf9005d8a23a300fc23ab8b6cfd0c557eef37976f18ebcbf461c"}', 'b5iqpRqmO_I5WHQ8XWo-wQkj2cuzi2aZ45_wSpilFDcgg2vfnSItHWAjPJ6RZ-tvSiwXaelHWAaQoTHAGbL4Dg', 'rk1', '2026-12-30 20:04:58.543833+00');
INSERT INTO public.approval_receipts VALUES ('af5b8e40-decd-4953-b64c-f1d33d152335', 'rejected', '{"v": 1, "key_id": "rk1", "decision": "rejected", "tool_name": "create_pull_request", "decided_at": "2026-12-30T20:04:58.563Z", "approver_id": "legacy-approver", "audit_seq_no": 33, "binding_hash": "45036e1dd268edae93475b11c5b4bfc2542e0b0feaa261af4ee1998029898e9d", "hash_version": 1, "correlation_id": "af5b8e40-decd-4953-b64c-f1d33d152335", "ttl_expires_at": "2026-12-30T20:05:04.546Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "audit_event_hash": "acc80a074d039a6faf8402dd3cea5f7ae495a2001f597c804acf315a9a444672"}', 'F7IuoXtHN9LvllV7QMY_lQPcJ7onxfNV5aEiFmeMA0hXCZXjgXcRWfwujGuamnL3qUAnhauzvL4LJ-CCeiBLCg', 'rk1', '2026-12-30 20:04:58.566712+00');
INSERT INTO public.approval_receipts VALUES ('6d25076b-32db-4085-b9e7-8846cc20bc76', 'rejected', '{"v": 1, "key_id": "rk1", "decision": "rejected", "tool_name": "create_pull_request", "decided_at": "2026-12-30T20:04:58.586Z", "approver_id": "legacy-approver", "audit_seq_no": 37, "binding_hash": "1c13090d6759d193ab9d6c229f31167cc45176b30a7d034c3c135c098f3413aa", "hash_version": 1, "correlation_id": "6d25076b-32db-4085-b9e7-8846cc20bc76", "ttl_expires_at": "2026-12-30T20:05:04.569Z", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "audit_event_hash": "a844b25be7cf8e8de550019e1c66fa909acc636cf33c2709875548f7cc8ab9b2"}', 'p0rVK2eUh-cVGV8FRLkPY891-Pw6L6iUigfBAV5JKOVHipBTjzPskRjzXRdRxHZrqsyDI5dZ4J8SJEMkYduCCQ', 'rk1', '2026-12-30 20:04:58.58977+00');


--
-- Data for Name: audit_chain_head; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.audit_chain_head VALUES (1, 59, '8e2d2759d30db89094deb6c23289c36ab685fd158a8602c57969c37c0e1c607a');


--
-- Data for Name: audit_events; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.audit_events VALUES (1, '59c8c3c9-bd1d-44a4-b6b7-917bc099f335', 'proposed', 'legacy-agent', 'get_issue', 'c1da5f17591d2738f7d2789694402d75ef7df96677d5eb53c1abe8bbddf3894e', '{"repo": "ok", "owner": "octo", "number": 1}', '{"risk_tier": 1, "action_class": "read", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "4e8e752d-0dce-4f71-8533-c1cbeeaf5871"}', '0000000000000000000000000000000000000000000000000000000000000000', 'e43711bd75175a8537a8214400df2c6b802be22c44527d88305608849c550bcf', '2026-12-30 20:04:58.299+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (2, '59c8c3c9-bd1d-44a4-b6b7-917bc099f335', 'executing', 'legacy-agent', 'get_issue', 'c1da5f17591d2738f7d2789694402d75ef7df96677d5eb53c1abe8bbddf3894e', NULL, '{"to": "executing", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "outcome": "allow"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": null}', 'e43711bd75175a8537a8214400df2c6b802be22c44527d88305608849c550bcf', 'e4164a126f3e1015a644e0bbfe4f5e21c963b10e61372d0177fe1433271099b0', '2026-12-30 20:04:58.299+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (3, '9db06d15-bdb2-4c47-a1dc-49d759501c69', 'proposed', 'legacy-agent', 'get_issue', 'c1da5f17591d2738f7d2789694402d75ef7df96677d5eb53c1abe8bbddf3894e', '{"repo": "ok", "owner": "octo", "number": 1}', '{"risk_tier": 1, "action_class": "read", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "e9c435ff-a619-468f-ae53-56872212a093"}', 'e4164a126f3e1015a644e0bbfe4f5e21c963b10e61372d0177fe1433271099b0', 'e0119c5160b58556860a15ffbcd877cdcc67a858a809d0ebf222058c0fa92e2a', '2026-12-30 20:04:58.342+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (4, '9db06d15-bdb2-4c47-a1dc-49d759501c69', 'executing', 'legacy-agent', 'get_issue', 'c1da5f17591d2738f7d2789694402d75ef7df96677d5eb53c1abe8bbddf3894e', NULL, '{"to": "executing", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "outcome": "allow"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": null}', 'e0119c5160b58556860a15ffbcd877cdcc67a858a809d0ebf222058c0fa92e2a', 'bc1d68d564882349fdbd45d102da267069e37dc50a317860ca4e9e64e85b6f28', '2026-12-30 20:04:58.342+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (5, '59c8c3c9-bd1d-44a4-b6b7-917bc099f335', 'executed', 'legacy-agent', 'get_issue', 'c1da5f17591d2738f7d2789694402d75ef7df96677d5eb53c1abe8bbddf3894e', NULL, '{"to": "executed", "from": "executing", "reason": null, "source": "executor"}', 'bc1d68d564882349fdbd45d102da267069e37dc50a317860ca4e9e64e85b6f28', '6c550d146b1b29106e005b2d628d37147b250e758d037865ea43ba8238fe4db2', '2026-12-30 20:04:58.393+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (6, '63e6036a-bd6f-480d-bd1b-e9b0bfc0bc64', 'proposed', 'legacy-agent', 'get_issue', 'c7ed0e8d30fe1900102460fd9844d3e4ad5ca00979c095ebe1c591a3cbb4342e', '{"repo": "bad", "owner": "octo", "number": 1}', '{"risk_tier": 1, "action_class": "read", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "dd44ae8b-3676-4c4a-aa8e-dd64615eb658"}', '6c550d146b1b29106e005b2d628d37147b250e758d037865ea43ba8238fe4db2', '1c5ba903c15967602b4401f7db7878a570a2031494bf7610d4e24451fef313c4', '2026-12-30 20:04:58.398+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (7, '63e6036a-bd6f-480d-bd1b-e9b0bfc0bc64', 'executing', 'legacy-agent', 'get_issue', 'c7ed0e8d30fe1900102460fd9844d3e4ad5ca00979c095ebe1c591a3cbb4342e', NULL, '{"to": "executing", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "outcome": "allow"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": null}', '1c5ba903c15967602b4401f7db7878a570a2031494bf7610d4e24451fef313c4', 'c4fd4d48a5279b56a93d42943b890f5be4744006affe4a79f1de507a3312b243', '2026-12-30 20:04:58.398+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (8, '9db06d15-bdb2-4c47-a1dc-49d759501c69', 'executed', 'legacy-agent', 'get_issue', 'c1da5f17591d2738f7d2789694402d75ef7df96677d5eb53c1abe8bbddf3894e', NULL, '{"to": "executed", "from": "executing", "reason": null, "source": "executor"}', 'c4fd4d48a5279b56a93d42943b890f5be4744006affe4a79f1de507a3312b243', '68e699349d2421fa5e089993d0a472f4670279a3161dbb553bc75fb3e052d769', '2026-12-30 20:04:58.412+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (9, '3226ad63-6c8b-4fdd-87da-db0a440e4f60', 'proposed', 'legacy-agent', 'create_pull_request', '84ad6edeecc91e3f457e037db85b8e22d64a6d379423dad837516575f98383d6', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "octo", "title": "hmac:6eb7cb3827fdc36a"}', '{"risk_tier": 2, "action_class": "write", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "a759a189-1239-48b0-9018-a9449e63f8d1"}', '68e699349d2421fa5e089993d0a472f4670279a3161dbb553bc75fb3e052d769', '758db1965e2f83b4adec34b9ed7230296460e44ad34e3939aed538057db242b8', '2026-12-30 20:04:58.416+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (10, '3226ad63-6c8b-4fdd-87da-db0a440e4f60', 'escalated', 'legacy-agent', 'create_pull_request', '84ad6edeecc91e3f457e037db85b8e22d64a6d379423dad837516575f98383d6', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION"}', '758db1965e2f83b4adec34b9ed7230296460e44ad34e3939aed538057db242b8', '3d6c866e59d92efc981d107f89de682cf433e28ea2fd94bdc4bdcabbebaf0bbd', '2026-12-30 20:04:58.416+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (11, '3226ad63-6c8b-4fdd-87da-db0a440e4f60', 'detail_viewed', 'legacy-approver', 'create_pull_request', '0000000000000000000000000000000000000000000000000000000000000000', NULL, '{"approver_id": "legacy-approver"}', '3d6c866e59d92efc981d107f89de682cf433e28ea2fd94bdc4bdcabbebaf0bbd', 'de9574d68e732773d677b0963669db80cb5c5a142e2248d3e8d0ad37aa3eafa7', '2026-12-30 20:04:58.427+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (12, '63e6036a-bd6f-480d-bd1b-e9b0bfc0bc64', 'failed', 'legacy-agent', 'get_issue', 'c7ed0e8d30fe1900102460fd9844d3e4ad5ca00979c095ebe1c591a3cbb4342e', NULL, '{"to": "failed", "from": "executing", "reason": "EXECUTION_FAILED", "source": "executor", "transient": false, "status_code": 422}', 'de9574d68e732773d677b0963669db80cb5c5a142e2248d3e8d0ad37aa3eafa7', 'b6d787b1357f43d832ae8a52fddc6b24ad333901ed7424da08b1b87878450d47', '2026-12-30 20:04:58.43+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (13, '3226ad63-6c8b-4fdd-87da-db0a440e4f60', 'approved', 'legacy-approver', 'create_pull_request', '84ad6edeecc91e3f457e037db85b8e22d64a6d379423dad837516575f98383d6', NULL, '{"to": "approved", "from": "pending_approval", "reason": null, "receipt": {"key_id": "rk1", "ttl_expires_at": "2026-12-30T20:05:04.409Z", "quorum_threshold": 1}}', 'b6d787b1357f43d832ae8a52fddc6b24ad333901ed7424da08b1b87878450d47', 'eb1c0829458de93996bf673deb964bef1dcc5ee3e935d7d299d79d85f2c7e51d', '2026-12-30 20:04:58.439+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (14, '56e596bc-7cf8-401a-ac5c-75b4060730ad', 'proposed', 'legacy-agent', 'create_pull_request', '033ccde1ab5b252b888dd2519229ce71650853ef7f911f7fadc8e0d2728390a6', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "octo", "title": "hmac:ac8e44ecce6bb1f6"}', '{"risk_tier": 2, "action_class": "write", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "0f06369d-c5f9-42ab-b2ae-391ca220987a"}', 'eb1c0829458de93996bf673deb964bef1dcc5ee3e935d7d299d79d85f2c7e51d', '71f5b9f64a39a5154786075e1bf1642c1786b25a9a85be10ea3c24e59a10ec81', '2026-12-30 20:04:58.45+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (15, '56e596bc-7cf8-401a-ac5c-75b4060730ad', 'escalated', 'legacy-agent', 'create_pull_request', '033ccde1ab5b252b888dd2519229ce71650853ef7f911f7fadc8e0d2728390a6', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION"}', '71f5b9f64a39a5154786075e1bf1642c1786b25a9a85be10ea3c24e59a10ec81', 'd902bdc8459753c942c8c6e31175872f9b4bc694d20516f65074ebba278904b5', '2026-12-30 20:04:58.45+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (16, '56e596bc-7cf8-401a-ac5c-75b4060730ad', 'detail_viewed', 'legacy-approver', 'create_pull_request', '0000000000000000000000000000000000000000000000000000000000000000', NULL, '{"approver_id": "legacy-approver"}', 'd902bdc8459753c942c8c6e31175872f9b4bc694d20516f65074ebba278904b5', 'e7f277e2a6ce1716d221d0faef9cd83e868b8f2590e644ed96709b96258ad276', '2026-12-30 20:04:58.457+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (17, '56e596bc-7cf8-401a-ac5c-75b4060730ad', 'approved', 'legacy-approver', 'create_pull_request', '033ccde1ab5b252b888dd2519229ce71650853ef7f911f7fadc8e0d2728390a6', NULL, '{"to": "approved", "from": "pending_approval", "reason": null, "receipt": {"key_id": "rk1", "ttl_expires_at": "2026-12-30T20:05:04.446Z", "quorum_threshold": 1}}', 'e7f277e2a6ce1716d221d0faef9cd83e868b8f2590e644ed96709b96258ad276', '7d4f305d5b6be8d6ccce29b57cf757c19b13d6d5d540154cc3d03368c8a03707', '2026-12-30 20:04:58.466+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (18, 'a24363b5-5a9c-44fe-8033-6f35449eeca8', 'proposed', 'legacy-agent', 'create_pull_request', '3ace0f3468f936c0aa9e45e5d223b497b1a0cf654f6f13ae52dd65ad622aa9df', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "octo", "title": "hmac:082df9e6c1165145"}', '{"risk_tier": 2, "action_class": "write", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "eafe60e4-a752-4ae5-894b-525ab2ee9643"}', '7d4f305d5b6be8d6ccce29b57cf757c19b13d6d5d540154cc3d03368c8a03707', '7f75971ad04b60a387be0c33e0a068706123532267756d40d02b14145061adfc', '2026-12-30 20:04:58.478+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (19, 'a24363b5-5a9c-44fe-8033-6f35449eeca8', 'escalated', 'legacy-agent', 'create_pull_request', '3ace0f3468f936c0aa9e45e5d223b497b1a0cf654f6f13ae52dd65ad622aa9df', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION"}', '7f75971ad04b60a387be0c33e0a068706123532267756d40d02b14145061adfc', '536bc1c362da62168c8c2a51d42969aec2d09af5fba479bd8c15a862b22c01d1', '2026-12-30 20:04:58.478+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (20, 'a24363b5-5a9c-44fe-8033-6f35449eeca8', 'detail_viewed', 'legacy-approver', 'create_pull_request', '0000000000000000000000000000000000000000000000000000000000000000', NULL, '{"approver_id": "legacy-approver"}', '536bc1c362da62168c8c2a51d42969aec2d09af5fba479bd8c15a862b22c01d1', '695dd863126991fadf86a6371af8fde915767678c10b480594985e08ceed7968', '2026-12-30 20:04:58.484+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (21, 'a24363b5-5a9c-44fe-8033-6f35449eeca8', 'approved', 'legacy-approver', 'create_pull_request', '3ace0f3468f936c0aa9e45e5d223b497b1a0cf654f6f13ae52dd65ad622aa9df', NULL, '{"to": "approved", "from": "pending_approval", "reason": null, "receipt": {"key_id": "rk1", "ttl_expires_at": "2026-12-30T20:05:04.474Z", "quorum_threshold": 1}}', '695dd863126991fadf86a6371af8fde915767678c10b480594985e08ceed7968', '9c20a65e66d8777e8224d6051fa8c52f639ea0cf48870f4288aa41dd4b531f37', '2026-12-30 20:04:58.493+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (22, '02b1604d-0e71-43ea-8584-0a57bcc3fbf4', 'proposed', 'legacy-agent', 'create_pull_request', '4fa631d883f7cc6353834fe30797aa139958058148f14b7816300162c26539cc', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "bad", "owner": "octo", "title": "hmac:50520640e40630e0"}', '{"risk_tier": 2, "action_class": "write", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "11cf97d4-bce3-4b87-a159-a31ba26ed31e"}', '9c20a65e66d8777e8224d6051fa8c52f639ea0cf48870f4288aa41dd4b531f37', 'ab45065d04f6365239ef20ad0e3c056287579ac8bf7d208d9eaa7c0a480531d6', '2026-12-30 20:04:58.503+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (23, '02b1604d-0e71-43ea-8584-0a57bcc3fbf4', 'escalated', 'legacy-agent', 'create_pull_request', '4fa631d883f7cc6353834fe30797aa139958058148f14b7816300162c26539cc', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION"}', 'ab45065d04f6365239ef20ad0e3c056287579ac8bf7d208d9eaa7c0a480531d6', '371229fae0d1d59ca0d04becb3e9d6dc098dff72b042e0cb865d7bcd4142642d', '2026-12-30 20:04:58.503+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (24, '02b1604d-0e71-43ea-8584-0a57bcc3fbf4', 'detail_viewed', 'legacy-approver', 'create_pull_request', '0000000000000000000000000000000000000000000000000000000000000000', NULL, '{"approver_id": "legacy-approver"}', '371229fae0d1d59ca0d04becb3e9d6dc098dff72b042e0cb865d7bcd4142642d', '850355a235154399d956d0dc0639a3d4d264e1572958796ddc47f642fc2f8167', '2026-12-30 20:04:58.51+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (25, '02b1604d-0e71-43ea-8584-0a57bcc3fbf4', 'approved', 'legacy-approver', 'create_pull_request', '4fa631d883f7cc6353834fe30797aa139958058148f14b7816300162c26539cc', NULL, '{"to": "approved", "from": "pending_approval", "reason": null, "receipt": {"key_id": "rk1", "ttl_expires_at": "2026-12-30T20:05:04.499Z", "quorum_threshold": 1}}', '850355a235154399d956d0dc0639a3d4d264e1572958796ddc47f642fc2f8167', 'f392421453dfb76d390d1562212d746ce060fb81f3b73c9a355cec57003bb9d3', '2026-12-30 20:04:58.516+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (26, '7bb1e89d-a945-404d-bbbd-4e5c1ac0f39e', 'proposed', 'legacy-agent', 'create_pull_request', 'b100fa46718e65ec89b483df27418f84379dce89dd12b01b3f63e306be134f77', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "bad", "owner": "octo", "title": "hmac:406cfebfd588c9ee"}', '{"risk_tier": 2, "action_class": "write", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "fd068179-7495-4792-8bdf-ae2c9ffb25fa"}', 'f392421453dfb76d390d1562212d746ce060fb81f3b73c9a355cec57003bb9d3', 'ac193e705978be28b3e8a8a84379599bc19d8ec07cb2bf63676c10d233e51abe', '2026-12-30 20:04:58.526+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (27, '7bb1e89d-a945-404d-bbbd-4e5c1ac0f39e', 'escalated', 'legacy-agent', 'create_pull_request', 'b100fa46718e65ec89b483df27418f84379dce89dd12b01b3f63e306be134f77', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION"}', 'ac193e705978be28b3e8a8a84379599bc19d8ec07cb2bf63676c10d233e51abe', '161f44842cb4bd2a9d2df70c16b6bc933069e0de8e7e462b238c7cd7a27cf810', '2026-12-30 20:04:58.526+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (28, '7bb1e89d-a945-404d-bbbd-4e5c1ac0f39e', 'detail_viewed', 'legacy-approver', 'create_pull_request', '0000000000000000000000000000000000000000000000000000000000000000', NULL, '{"approver_id": "legacy-approver"}', '161f44842cb4bd2a9d2df70c16b6bc933069e0de8e7e462b238c7cd7a27cf810', 'c88d6a2b0627f98f7e4da3b3d7ede2f7cb9a54c2e63a53dab6a4f1d1d96e5351', '2026-12-30 20:04:58.531+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (29, '7bb1e89d-a945-404d-bbbd-4e5c1ac0f39e', 'approved', 'legacy-approver', 'create_pull_request', 'b100fa46718e65ec89b483df27418f84379dce89dd12b01b3f63e306be134f77', NULL, '{"to": "approved", "from": "pending_approval", "reason": null, "receipt": {"key_id": "rk1", "ttl_expires_at": "2026-12-30T20:05:04.522Z", "quorum_threshold": 1}}', 'c88d6a2b0627f98f7e4da3b3d7ede2f7cb9a54c2e63a53dab6a4f1d1d96e5351', '61cd92626c5acf9005d8a23a300fc23ab8b6cfd0c557eef37976f18ebcbf461c', '2026-12-30 20:04:58.54+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (34, '5a900332-1fb6-4030-9a25-c5df3a1fc576', 'proposed', 'legacy-agent', 'create_pull_request', '1c13090d6759d193ab9d6c229f31167cc45176b30a7d034c3c135c098f3413aa', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "octo", "title": "hmac:dde1498a6444551e"}', '{"risk_tier": 2, "action_class": "write", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "4680e33a-cb3d-4c51-98a6-f1cbc0cd8766"}', 'acc80a074d039a6faf8402dd3cea5f7ae495a2001f597c804acf315a9a444672', '9f2d0cd88cff9dfcb7fff8d4144e994dbdf072e65d6d32a9737c7c629220dae9', '2026-12-30 20:04:58.574+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (35, '5a900332-1fb6-4030-9a25-c5df3a1fc576', 'escalated', 'legacy-agent', 'create_pull_request', '1c13090d6759d193ab9d6c229f31167cc45176b30a7d034c3c135c098f3413aa', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION"}', '9f2d0cd88cff9dfcb7fff8d4144e994dbdf072e65d6d32a9737c7c629220dae9', '6b40947d3cffba9070f9a91aa29da98c17c5cfe64f0bef80383441183ae5ddf8', '2026-12-30 20:04:58.574+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (36, '5a900332-1fb6-4030-9a25-c5df3a1fc576', 'detail_viewed', 'legacy-approver', 'create_pull_request', '0000000000000000000000000000000000000000000000000000000000000000', NULL, '{"approver_id": "legacy-approver"}', '6b40947d3cffba9070f9a91aa29da98c17c5cfe64f0bef80383441183ae5ddf8', '234e970a0cb05af34c1f7373b1905363cf0392ca432643c8e240e118473ac545', '2026-12-30 20:04:58.579+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (37, '5a900332-1fb6-4030-9a25-c5df3a1fc576', 'rejected', 'legacy-approver', 'create_pull_request', '1c13090d6759d193ab9d6c229f31167cc45176b30a7d034c3c135c098f3413aa', NULL, '{"to": "rejected", "from": "pending_approval", "reason": "REJECTED_BY_APPROVER", "receipt": {"key_id": "rk1", "ttl_expires_at": "2026-12-30T20:05:04.569Z", "quorum_threshold": 1}, "rejection_note": "legacy fixture"}', '234e970a0cb05af34c1f7373b1905363cf0392ca432643c8e240e118473ac545', 'a844b25be7cf8e8de550019e1c66fa909acc636cf33c2709875548f7cc8ab9b2', '2026-12-30 20:04:58.586+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (38, 'fcf74224-2165-4082-bc01-9c39a2ed83a5', 'proposed', 'legacy-agent', 'create_pull_request', '77ec07a31823a2afffaa6504e6ac9db74b9cce40f29b850abbf739b9461dffb0', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "octo", "title": "hmac:19aab1990460d4e1"}', '{"risk_tier": 2, "action_class": "write", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "4b468d3c-3e40-4eb9-b183-1610fdc40330"}', 'a844b25be7cf8e8de550019e1c66fa909acc636cf33c2709875548f7cc8ab9b2', '0aa1146dd9b8f76628a333aa8438e53a4842ba13a70c3a1c19a4c42c03253861', '2026-12-30 20:04:58.596+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (39, 'fcf74224-2165-4082-bc01-9c39a2ed83a5', 'escalated', 'legacy-agent', 'create_pull_request', '77ec07a31823a2afffaa6504e6ac9db74b9cce40f29b850abbf739b9461dffb0', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION"}', '0aa1146dd9b8f76628a333aa8438e53a4842ba13a70c3a1c19a4c42c03253861', '0c2809a7971b1906a29c156870ddcbca14576568b2f8bb8a840d3fb94929b3fe', '2026-12-30 20:04:58.596+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (40, '5d27294d-2a75-4eda-ae5b-fab4183d0668', 'proposed', 'legacy-agent', 'create_pull_request', '0f6fbd7e87088f331174401b823608439fab5982a122cf29b492ef1a2e3af6d2', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "octo", "title": "hmac:b893868b41996b30"}', '{"risk_tier": 2, "action_class": "write", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "e0bfbed7-ba05-47c3-8841-41d82ffda7d0"}', '0c2809a7971b1906a29c156870ddcbca14576568b2f8bb8a840d3fb94929b3fe', 'b5e4a9036292685eacebdb05988b4264c621416e7a941f7dc0d4c0e416fa6d0a', '2026-12-30 20:04:58.608+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (56, 'eb355853-cb10-4e1b-be25-a942a461a41b', 'proposed', 'legacy-agent', 'create_pull_request', 'b3fb371bac3c9f6c93455e1ee6bcf7f9977a0f32732bf6d7f14486cdf34e7e68', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "octo", "title": "hmac:ac75786e58a7ac5e"}', '{"risk_tier": 2, "action_class": "write", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "6971a8b8-9dfb-495f-8367-a2801eb430d7"}', '22a6d784dc2eec725c72144a43a8560b383332fa493a3f211f4fa54f6ddc9a64', 'ef6994a63df057bb0fd846315f069893cb7cf6cb12fa4b36038d2c10ad52a440', '2026-12-30 20:05:05.602+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (30, '623f9967-3852-4de1-86b2-82efd44008bf', 'proposed', 'legacy-agent', 'create_pull_request', '45036e1dd268edae93475b11c5b4bfc2542e0b0feaa261af4ee1998029898e9d', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "octo", "title": "hmac:9444d1b2cdd6f49a"}', '{"risk_tier": 2, "action_class": "write", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "891b8ab8-58fa-49e6-b1a0-5450d69ef062"}', '61cd92626c5acf9005d8a23a300fc23ab8b6cfd0c557eef37976f18ebcbf461c', 'af8577522c195ec6f769979318e20ba6aa89fcb3c6252e6b0ddd42d13a94198a', '2026-12-30 20:04:58.55+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (31, '623f9967-3852-4de1-86b2-82efd44008bf', 'escalated', 'legacy-agent', 'create_pull_request', '45036e1dd268edae93475b11c5b4bfc2542e0b0feaa261af4ee1998029898e9d', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION"}', 'af8577522c195ec6f769979318e20ba6aa89fcb3c6252e6b0ddd42d13a94198a', '9c724be3cca4bb252f98c9f52f653fbf5d1b08fa04fcabecaccf949141218889', '2026-12-30 20:04:58.55+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (32, '623f9967-3852-4de1-86b2-82efd44008bf', 'detail_viewed', 'legacy-approver', 'create_pull_request', '0000000000000000000000000000000000000000000000000000000000000000', NULL, '{"approver_id": "legacy-approver"}', '9c724be3cca4bb252f98c9f52f653fbf5d1b08fa04fcabecaccf949141218889', '98cab7f9ef7226c614c2d18770d4373ce5ac97f7789a522c1e1b40c448d9b016', '2026-12-30 20:04:58.556+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (33, '623f9967-3852-4de1-86b2-82efd44008bf', 'rejected', 'legacy-approver', 'create_pull_request', '45036e1dd268edae93475b11c5b4bfc2542e0b0feaa261af4ee1998029898e9d', NULL, '{"to": "rejected", "from": "pending_approval", "reason": "REJECTED_BY_APPROVER", "receipt": {"key_id": "rk1", "ttl_expires_at": "2026-12-30T20:05:04.546Z", "quorum_threshold": 1}, "rejection_note": "legacy fixture"}', '98cab7f9ef7226c614c2d18770d4373ce5ac97f7789a522c1e1b40c448d9b016', 'acc80a074d039a6faf8402dd3cea5f7ae495a2001f597c804acf315a9a444672', '2026-12-30 20:04:58.563+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (41, '5d27294d-2a75-4eda-ae5b-fab4183d0668', 'escalated', 'legacy-agent', 'create_pull_request', '0f6fbd7e87088f331174401b823608439fab5982a122cf29b492ef1a2e3af6d2', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION"}', 'b5e4a9036292685eacebdb05988b4264c621416e7a941f7dc0d4c0e416fa6d0a', 'f74945a615f96a4582b11fb70e2166f3d56e229e7f771bc630e54da6340a26c2', '2026-12-30 20:04:58.608+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (42, 'e7f44e34-66c5-46f7-b484-f38afcdc9971', 'proposed', 'legacy-agent', 'create_pull_request', '28a0fafeabad0cc8a38b06d817d2d18b4f045dbf1014c1ad60789f7340b970bb', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "evil", "title": "hmac:941917c56985fe55"}', '{"risk_tier": 2, "action_class": "write", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "9d3650af-bdd4-4359-860b-9bb3aa678d39"}', 'f74945a615f96a4582b11fb70e2166f3d56e229e7f771bc630e54da6340a26c2', 'bef46ca7f07dab61105d12f2c89b9b720cb583545f762257d281b02d2b08b3f7', '2026-12-30 20:04:58.616+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (43, 'e7f44e34-66c5-46f7-b484-f38afcdc9971', 'blocked', 'legacy-agent', 'create_pull_request', '28a0fafeabad0cc8a38b06d817d2d18b4f045dbf1014c1ad60789f7340b970bb', NULL, '{"to": "blocked", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "reason": "BLOCKED_RESOURCE_NOT_ALLOWED", "outcome": "block"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "BLOCKED_RESOURCE_NOT_ALLOWED"}', 'bef46ca7f07dab61105d12f2c89b9b720cb583545f762257d281b02d2b08b3f7', '5d0063355d38f6f4ead88d6306832b41e6cc793e52f8a6486407a9bcf44e5b26', '2026-12-30 20:04:58.616+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (44, '02b1604d-0e71-43ea-8584-0a57bcc3fbf4', 'executing', 'legacy-agent', 'create_pull_request', '4fa631d883f7cc6353834fe30797aa139958058148f14b7816300162c26539cc', NULL, '{"to": "executing", "from": "approved", "reason": null, "source": "executor"}', '5d0063355d38f6f4ead88d6306832b41e6cc793e52f8a6486407a9bcf44e5b26', '51e607dc29a07041d7c71c5fec241d55aee5e2a0dc5ad5b969daaf3f7fa93e05', '2026-12-30 20:04:58.943+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (45, '02b1604d-0e71-43ea-8584-0a57bcc3fbf4', 'failed', 'legacy-agent', 'create_pull_request', '4fa631d883f7cc6353834fe30797aa139958058148f14b7816300162c26539cc', NULL, '{"to": "failed", "from": "executing", "reason": "EXECUTION_FAILED", "source": "executor", "transient": false, "status_code": 422}', '51e607dc29a07041d7c71c5fec241d55aee5e2a0dc5ad5b969daaf3f7fa93e05', 'acea2f126d478497551d6ca8a539a4de923c8beb0cdef78e985c3359c965441f', '2026-12-30 20:04:58.948+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (46, '3226ad63-6c8b-4fdd-87da-db0a440e4f60', 'executing', 'legacy-agent', 'create_pull_request', '84ad6edeecc91e3f457e037db85b8e22d64a6d379423dad837516575f98383d6', NULL, '{"to": "executing", "from": "approved", "reason": null, "source": "executor"}', 'acea2f126d478497551d6ca8a539a4de923c8beb0cdef78e985c3359c965441f', '39ddefcffb37a1440ea47dba46723f5ef96d34f505a6a5127e35ea0f42c4d4c2', '2026-12-30 20:04:58.953+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (47, '3226ad63-6c8b-4fdd-87da-db0a440e4f60', 'executed', 'legacy-agent', 'create_pull_request', '84ad6edeecc91e3f457e037db85b8e22d64a6d379423dad837516575f98383d6', NULL, '{"to": "executed", "from": "executing", "reason": null, "source": "executor"}', '39ddefcffb37a1440ea47dba46723f5ef96d34f505a6a5127e35ea0f42c4d4c2', '52f999d90a5c5d6f829ef6d94c9397a4b807cc53261e8b3659b1915554e60dc0', '2026-12-30 20:04:58.959+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (48, '56e596bc-7cf8-401a-ac5c-75b4060730ad', 'executing', 'legacy-agent', 'create_pull_request', '033ccde1ab5b252b888dd2519229ce71650853ef7f911f7fadc8e0d2728390a6', NULL, '{"to": "executing", "from": "approved", "reason": null, "source": "executor"}', '52f999d90a5c5d6f829ef6d94c9397a4b807cc53261e8b3659b1915554e60dc0', '85f2a55ec687b3c44e081980ec420a8799b701de53c550f77a84b3a144e8b1bf', '2026-12-30 20:04:58.965+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (49, '56e596bc-7cf8-401a-ac5c-75b4060730ad', 'executed', 'legacy-agent', 'create_pull_request', '033ccde1ab5b252b888dd2519229ce71650853ef7f911f7fadc8e0d2728390a6', NULL, '{"to": "executed", "from": "executing", "reason": null, "source": "executor"}', '85f2a55ec687b3c44e081980ec420a8799b701de53c550f77a84b3a144e8b1bf', '1e5c4c55662262dfe5926d05286286d24f2e86dd783cd93727e234e1fcbbefa8', '2026-12-30 20:04:58.971+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (50, '7bb1e89d-a945-404d-bbbd-4e5c1ac0f39e', 'executing', 'legacy-agent', 'create_pull_request', 'b100fa46718e65ec89b483df27418f84379dce89dd12b01b3f63e306be134f77', NULL, '{"to": "executing", "from": "approved", "reason": null, "source": "executor"}', '1e5c4c55662262dfe5926d05286286d24f2e86dd783cd93727e234e1fcbbefa8', '9b8603b21ae9dc76ffe30d0d44b9f9a9818eff631d92c2ee6c177aea5825417f', '2026-12-30 20:04:58.977+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (51, '7bb1e89d-a945-404d-bbbd-4e5c1ac0f39e', 'failed', 'legacy-agent', 'create_pull_request', 'b100fa46718e65ec89b483df27418f84379dce89dd12b01b3f63e306be134f77', NULL, '{"to": "failed", "from": "executing", "reason": "EXECUTION_FAILED", "source": "executor", "transient": false, "status_code": 422}', '9b8603b21ae9dc76ffe30d0d44b9f9a9818eff631d92c2ee6c177aea5825417f', '4453bb83bf3d7431a6cedc2d0a60a89e1ea5e8a72d6f42aee761dd5cf06439f3', '2026-12-30 20:04:58.981+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (52, 'a24363b5-5a9c-44fe-8033-6f35449eeca8', 'executing', 'legacy-agent', 'create_pull_request', '3ace0f3468f936c0aa9e45e5d223b497b1a0cf654f6f13ae52dd65ad622aa9df', NULL, '{"to": "executing", "from": "approved", "reason": null, "source": "executor"}', '4453bb83bf3d7431a6cedc2d0a60a89e1ea5e8a72d6f42aee761dd5cf06439f3', 'f0439f044434f5feb5421c363b0bb20eac2197c2d281b2f52c6004ece45fd3ca', '2026-12-30 20:04:58.986+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (53, 'a24363b5-5a9c-44fe-8033-6f35449eeca8', 'executed', 'legacy-agent', 'create_pull_request', '3ace0f3468f936c0aa9e45e5d223b497b1a0cf654f6f13ae52dd65ad622aa9df', NULL, '{"to": "executed", "from": "executing", "reason": null, "source": "executor"}', 'f0439f044434f5feb5421c363b0bb20eac2197c2d281b2f52c6004ece45fd3ca', '75327ee28516e1c505059fb2a9dd7914b3930f31f33e9eae8469118847a68f96', '2026-12-30 20:04:58.992+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (54, 'fcf74224-2165-4082-bc01-9c39a2ed83a5', 'expired', 'legacy-agent', 'create_pull_request', '77ec07a31823a2afffaa6504e6ac9db74b9cce40f29b850abbf739b9461dffb0', NULL, '{"to": "expired", "from": "pending_approval", "reason": "APPROVAL_EXPIRED", "source": "expiry_sweeper"}', '75327ee28516e1c505059fb2a9dd7914b3930f31f33e9eae8469118847a68f96', '69b61a56f6799ee2d8521017cb008f62ac13652aa5a73a8a30dd7f1a0c1e841f', '2026-12-30 20:05:05.494+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (55, '5d27294d-2a75-4eda-ae5b-fab4183d0668', 'expired', 'legacy-agent', 'create_pull_request', '0f6fbd7e87088f331174401b823608439fab5982a122cf29b492ef1a2e3af6d2', NULL, '{"to": "expired", "from": "pending_approval", "reason": "APPROVAL_EXPIRED", "source": "expiry_sweeper"}', '69b61a56f6799ee2d8521017cb008f62ac13652aa5a73a8a30dd7f1a0c1e841f', '22a6d784dc2eec725c72144a43a8560b383332fa493a3f211f4fa54f6ddc9a64', '2026-12-30 20:05:05.505+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (57, 'eb355853-cb10-4e1b-be25-a942a461a41b', 'escalated', 'legacy-agent', 'create_pull_request', 'b3fb371bac3c9f6c93455e1ee6bcf7f9977a0f32732bf6d7f14486cdf34e7e68', NULL, '{"to": "pending_approval", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "outcome": "allow"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "ESCALATED_WRITE_ACTION"}', 'ef6994a63df057bb0fd846315f069893cb7cf6cb12fa4b36038d2c10ad52a440', '9670169961ad470e74facd7346d0680190a3c9b2aea8b22bbc10fa16cea19662', '2026-12-30 20:05:05.602+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (58, 'e2be5867-7b82-4fe0-9046-520b320b5c73', 'proposed', 'legacy-agent', 'create_pull_request', 'f38ebf43401da2e324595dd543c1463b7df86118720955f68a95ae00a96c1c6d', '{"base": "hmac:a7018810d355a717", "body": "hmac:4f5774d6f5eec222", "head": "hmac:b324f137e56d7b53", "repo": "ok", "owner": "octo", "title": "hmac:b70bb0b4391a8e1e"}', '{"risk_tier": 2, "action_class": "write", "catalog_version": "331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88", "idempotency_key": "d47e9485-6a2d-4b71-9303-748a86a4ba6a"}', '9670169961ad470e74facd7346d0680190a3c9b2aea8b22bbc10fa16cea19662', '2ab48a246c06e47bd098e9b7276fa8957e531a9e7bd31c1940d7499ff53921ce', '2026-12-30 20:05:05.616+00', 'k1', 1);
INSERT INTO public.audit_events VALUES (59, 'e2be5867-7b82-4fe0-9046-520b320b5c73', 'blocked', 'legacy-agent', 'create_pull_request', 'f38ebf43401da2e324595dd543c1463b7df86118720955f68a95ae00a96c1c6d', NULL, '{"to": "blocked", "from": "proposed", "policy": [{"rule": "circuitBreaker", "outcome": "allow"}, {"rule": "actionClass", "reason": "ESCALATED_WRITE_ACTION", "outcome": "escalate"}, {"rule": "parameterSchema", "outcome": "allow"}, {"rule": "resourceAllowlist", "outcome": "allow"}, {"rule": "escalationCap", "reason": "BLOCKED_ESCALATION_CAP", "outcome": "block"}, {"rule": "grindCap", "outcome": "allow"}, {"rule": "rateCap", "outcome": "allow"}, {"rule": "piiFieldCheck", "outcome": "allow"}, {"rule": "advisorySignal", "outcome": "allow"}], "reason": "BLOCKED_ESCALATION_CAP"}', '2ab48a246c06e47bd098e9b7276fa8957e531a9e7bd31c1940d7499ff53921ce', '8e2d2759d30db89094deb6c23289c36ab685fd158a8602c57969c37c0e1c607a', '2026-12-30 20:05:05.616+00', 'k1', 1);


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

INSERT INTO public.rate_cap VALUES ('legacy-agent', 'get_issue', '2026-12-30 20:04:00+00', 3);


--
-- Data for Name: tool_catalogs; Type: TABLE DATA; Schema: public; Owner: -
--

INSERT INTO public.tool_catalogs VALUES ('331b2d65ff1309e1bce75953b49167850127c25ed5fcede23a4ed7736814ac88', '{"tools": [{"name": "get_issue", "schema": {"type": "object", "required": ["owner", "repo", "number"], "properties": {"repo": {"type": "string", "pattern": "^[A-Za-z0-9._-]+$", "maxLength": 100}, "owner": {"type": "string", "pattern": "^[A-Za-z0-9._-]+$", "maxLength": 39}, "number": {"type": "integer", "maximum": 2147483647, "minimum": 1}}, "maxProperties": 3, "additionalProperties": false}, "riskTier": 1, "actionClass": "read", "resourceKey": "{owner}/{repo}", "auditPlainFields": ["owner", "repo", "number"], "resourceAllowlist": ["octo/ok", "octo/bad"]}, {"name": "create_pull_request", "schema": {"type": "object", "required": ["owner", "repo", "title", "head", "base"], "properties": {"base": {"type": "string", "maxLength": 255}, "body": {"type": "string", "maxLength": 65536}, "head": {"type": "string", "maxLength": 255}, "repo": {"type": "string", "pattern": "^[A-Za-z0-9._-]+$", "maxLength": 100}, "owner": {"type": "string", "pattern": "^[A-Za-z0-9._-]+$", "maxLength": 39}, "title": {"type": "string", "maxLength": 256}}, "maxProperties": 6, "additionalProperties": false}, "riskTier": 2, "actionClass": "write", "resourceKey": "{owner}/{repo}", "auditPlainFields": ["owner", "repo"], "resourceAllowlist": ["octo/ok", "octo/bad"]}, {"name": "close_issue", "schema": {"type": "object", "required": ["owner", "repo", "number"], "properties": {"repo": {"type": "string", "pattern": "^[A-Za-z0-9._-]+$", "maxLength": 100}, "owner": {"type": "string", "pattern": "^[A-Za-z0-9._-]+$", "maxLength": 39}, "number": {"type": "integer", "maximum": 2147483647, "minimum": 1}}, "maxProperties": 3, "additionalProperties": false}, "riskTier": 3, "actionClass": "destructive", "resourceKey": "{owner}/{repo}", "auditPlainFields": ["owner", "repo", "number"], "resourceAllowlist": ["octo/ok", "octo/bad"]}]}', '2026-12-30 20:04:57.803048+00');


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
    ADD CONSTRAINT approval_receipts_pkey PRIMARY KEY (correlation_id);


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
-- Name: approval_receipts approval_receipts_no_mutate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER approval_receipts_no_mutate BEFORE DELETE OR UPDATE ON public.approval_receipts FOR EACH ROW EXECUTE FUNCTION public.approval_receipts_immutable();


--
-- Name: audit_events audit_events_no_truncate; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON public.audit_events FOR EACH STATEMENT EXECUTE FUNCTION public.prevent_audit_mutation();


--
-- Name: audit_events audit_events_no_update_delete; Type: TRIGGER; Schema: public; Owner: -
--

CREATE TRIGGER audit_events_no_update_delete BEFORE DELETE OR UPDATE ON public.audit_events FOR EACH ROW EXECUTE FUNCTION public.prevent_audit_mutation();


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
-- Name: TABLE audit_chain_head; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT,UPDATE ON TABLE public.audit_chain_head TO gateway_role;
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
-- Name: TABLE tool_catalogs; Type: ACL; Schema: public; Owner: -
--

GRANT SELECT,INSERT ON TABLE public.tool_catalogs TO gateway_role;


--
-- PostgreSQL database dump complete
--


