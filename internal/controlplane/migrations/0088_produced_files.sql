-- Files an agent returns with an invocation's answer (ADR 025). The agent's
-- adapter declares each file, then sends it in segments, in order, while the
-- invocation works; the completion names the files it returns. Each segment
-- is sealed with a transit key, bound to its file, position and requester.
-- A file is readable only by its invocation's requester, under the result's
-- rule, until it expires or its result is purged.
CREATE TABLE produced_files (
  id text PRIMARY KEY CHECK (id ~ '^file_[0-9a-f]{32}$'),
  tenant_id text NOT NULL REFERENCES organizations(id),
  agent_id text NOT NULL,
  operation_id text NOT NULL REFERENCES platform_operations(id),
  attempt integer NOT NULL CHECK (attempt >= 1),
  position integer NOT NULL CHECK (position BETWEEN 0 AND 19),
  requester_principal_id text NOT NULL,
  name text NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 200),
  media_type text NOT NULL CHECK (length(media_type) BETWEEN 3 AND 127),
  size_bytes bigint NOT NULL CHECK (size_bytes BETWEEN 1 AND 1073741824),
  sha256 bytea NOT NULL CHECK (octet_length(sha256) = 32),
  key_id text NOT NULL REFERENCES transit_keys(id),
  segments integer NOT NULL CHECK (segments BETWEEN 1 AND 2048),
  received integer NOT NULL DEFAULT 0 CHECK (received BETWEEN 0 AND segments),
  -- The SHA-256 state of the stored bytes while the file is sent.
  hash_state bytea,
  status text NOT NULL DEFAULT 'uploading' CHECK (status IN ('uploading','stored','ready','purged')),
  -- Its segments are deleted (a purged file only).
  erased boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  stored_at timestamptz,
  ready_at timestamptz,
  expires_at timestamptz,
  purged_at timestamptz,
  UNIQUE (operation_id, attempt, position),
  CHECK ((status = 'uploading') = (hash_state IS NOT NULL)),
  CHECK (status <> 'uploading' OR received < segments),
  CHECK (status NOT IN ('stored','ready') OR (received = segments AND stored_at IS NOT NULL)),
  CHECK (status <> 'ready' OR (ready_at IS NOT NULL AND expires_at IS NOT NULL)),
  CHECK ((status = 'purged') = (purged_at IS NOT NULL)),
  CHECK (NOT erased OR status = 'purged'),
  FOREIGN KEY (tenant_id,agent_id) REFERENCES agents(tenant_id,id),
  FOREIGN KEY (tenant_id,requester_principal_id) REFERENCES principals(tenant_id,id)
);
CREATE INDEX produced_files_tenant_live ON produced_files(tenant_id) WHERE status <> 'purged';
CREATE INDEX produced_files_operation ON produced_files(operation_id);
CREATE INDEX produced_files_agent_live ON produced_files(agent_id) WHERE status <> 'purged';
CREATE INDEX produced_files_ready_expiry ON produced_files(expires_at) WHERE status = 'ready';
CREATE INDEX produced_files_unerased ON produced_files(purged_at) WHERE status = 'purged' AND NOT erased;

CREATE TABLE produced_file_segments (
  file_id text NOT NULL REFERENCES produced_files(id),
  idx integer NOT NULL CHECK (idx BETWEEN 0 AND 2047),
  ciphertext bytea NOT NULL,
  PRIMARY KEY (file_id, idx)
);
-- Ciphertext does not compress: stored out of line without trying.
ALTER TABLE produced_file_segments ALTER COLUMN ciphertext SET STORAGE EXTERNAL;

-- Bytes of produced files an organization may hold at once (default 10 GiB).
ALTER TABLE queue_limits
  ADD COLUMN max_produced_file_bytes bigint NOT NULL DEFAULT 10737418240
    CHECK (max_produced_file_bytes BETWEEN 1048576 AND 1099511627776);

-- The worker declares, stores, binds, purges and deletes the files; the API
-- marks an agent's files purged when it deletes the agent.
ALTER FUNCTION agentcapsule_service_privileges() RENAME TO agentcapsule_service_privileges_before_produced_files;

CREATE FUNCTION agentcapsule_service_privileges() RETURNS TABLE(role text, tbl text, privileges text)
LANGUAGE sql IMMUTABLE SET search_path FROM CURRENT AS $$
    SELECT p.role, p.tbl, p.privileges FROM agentcapsule_service_privileges_before_produced_files() p
    UNION ALL
    SELECT * FROM (VALUES
        ('agentcapsule_api','produced_files','UPDATE'),
        ('agentcapsule_worker','produced_files','INSERT,UPDATE,DELETE'),
        ('agentcapsule_api','produced_file_segments',''),
        ('agentcapsule_worker','produced_file_segments','INSERT,DELETE')
    ) AS g(role, tbl, privileges)
$$;

SELECT agentcapsule_service_grants();
