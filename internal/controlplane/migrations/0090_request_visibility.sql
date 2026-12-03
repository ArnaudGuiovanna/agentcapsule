-- The visibility of requests between agents (ADR 026). A request may carry
-- a brief, stored inside its encrypted content; request_briefs only records
-- that it does, and whether its requester shared it. A requester may also
-- share the briefs of every request an invocation's mandate sends. The
-- recipient's VM reports the steps of its run and the journal of its
-- workspace: tool names, phases, durations and paths, never content. All of
-- it goes with the request's (or the invocation's) record.
CREATE TABLE request_briefs (
  request_id text PRIMARY KEY REFERENCES agent_requests(id) ON DELETE CASCADE,
  shared_by text,
  shared_at timestamptz,
  CHECK ((shared_by IS NULL) = (shared_at IS NULL))
);

CREATE TABLE invocation_brief_shares (
  operation_id text PRIMARY KEY REFERENCES platform_operations(id) ON DELETE CASCADE,
  shared_by text NOT NULL,
  shared_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE request_activity (
  request_id text PRIMARY KEY REFERENCES agent_requests(id) ON DELETE CASCADE,
  steps integer NOT NULL DEFAULT 0 CHECK (steps BETWEEN 0 AND 1000),
  -- Steps were refused past the bound.
  truncated boolean NOT NULL DEFAULT false,
  last_step_at timestamptz,
  journal jsonb CHECK (journal IS NULL OR octet_length(journal::text) <= 131072),
  journal_run integer CHECK (journal_run BETWEEN 1 AND 1000),
  journal_at timestamptz,
  CHECK ((journal IS NULL) = (journal_at IS NULL) AND (journal IS NULL) = (journal_run IS NULL))
);

CREATE TABLE request_activity_steps (
  request_id text NOT NULL REFERENCES request_activity(request_id) ON DELETE CASCADE,
  seq integer NOT NULL CHECK (seq BETWEEN 1 AND 1000),
  run integer NOT NULL CHECK (run BETWEEN 1 AND 1000),
  run_seq integer NOT NULL CHECK (run_seq BETWEEN 1 AND 100000),
  call integer NOT NULL CHECK (call BETWEEN 1 AND 100000),
  tool text NOT NULL CHECK (tool IN ('read','write','edit','bash','grep','find','ls','agent_discover','agent_ask','agent_request_status','other')),
  phase text NOT NULL CHECK (phase IN ('start','end')),
  status text CHECK (status IN ('ok','error')),
  duration_ms bigint CHECK (duration_ms BETWEEN 0 AND 86400000),
  path text CHECK (path IS NULL OR (octet_length(path) BETWEEN 1 AND 256 AND tool IN ('read','write','edit'))),
  at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (request_id, seq),
  UNIQUE (request_id, run, run_seq),
  CHECK ((phase = 'end') = (status IS NOT NULL) AND (phase = 'end') = (duration_ms IS NOT NULL))
);

-- The requests an agent received, newest first.
CREATE INDEX agent_requests_received ON agent_requests(recipient_agent_id, created_at, id);

-- Sharing is audited: a request's brief with the request, an invocation's
-- briefs with the invocation (a reference only: the event outlives the
-- invocation's record).
ALTER TABLE tenant_agent_audit ADD COLUMN operation_id text;
ALTER TABLE tenant_agent_audit DROP CONSTRAINT tenant_agent_audit_request;
ALTER TABLE tenant_agent_audit ADD CONSTRAINT tenant_agent_audit_request
  CHECK ((action IN ('agent.request_accepted','agent.request_declined','agent.request_brief_shared')) = (request_id IS NOT NULL));
ALTER TABLE tenant_agent_audit ADD CONSTRAINT tenant_agent_audit_operation
  CHECK ((action = 'agent.request_briefs_shared') = (operation_id IS NOT NULL));
ALTER TABLE tenant_agent_audit DROP CONSTRAINT tenant_agent_audit_action_check;
ALTER TABLE tenant_agent_audit ADD CONSTRAINT tenant_agent_audit_action_check CHECK (action IN (
 'agent.created','agent.wake_requested','agent.sleep_requested','agent.delete_requested',
 'agent.idle_policy_set','agent.idle_sleep_requested','agent.release_changed','agent.directory_changed',
 'agent.inbound_changed','agent.request_accepted','agent.request_declined','agent.corpora_changed',
 'agent.request_brief_shared','agent.request_briefs_shared',
 'attachment.uploaded','attachment.deleted','assignment.created','assignment.revoked'));

-- The worker records briefs and stores the activity; the API shares.
ALTER FUNCTION agentcapsule_service_privileges() RENAME TO agentcapsule_service_privileges_before_request_visibility;

CREATE FUNCTION agentcapsule_service_privileges() RETURNS TABLE(role text, tbl text, privileges text)
LANGUAGE sql IMMUTABLE SET search_path FROM CURRENT AS $$
    SELECT p.role, p.tbl, p.privileges FROM agentcapsule_service_privileges_before_request_visibility() p
    UNION ALL
    SELECT * FROM (VALUES
        ('agentcapsule_api','request_briefs','UPDATE'),
        ('agentcapsule_worker','request_briefs','INSERT'),
        ('agentcapsule_api','invocation_brief_shares','INSERT'),
        ('agentcapsule_worker','invocation_brief_shares',''),
        ('agentcapsule_api','request_activity',''),
        ('agentcapsule_worker','request_activity','INSERT,UPDATE'),
        ('agentcapsule_api','request_activity_steps',''),
        ('agentcapsule_worker','request_activity_steps','INSERT')
    ) AS g(role, tbl, privileges)
$$;

SELECT agentcapsule_service_grants();
