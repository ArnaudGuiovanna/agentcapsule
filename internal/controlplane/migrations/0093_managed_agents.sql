-- Agents managers create from an application (ADR 028 §7, §8, §12).
--
-- An approval lets the managers of one application create agents from one
-- pinned template revision, at most max_agents at once when set (null: the
-- organization's quotas only). It is revoked, never deleted: the agents
-- created from it keep their frame. One approval not revoked per
-- application and revision.
CREATE TABLE app_template_approvals (
  id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES organizations(id),
  app_id text NOT NULL,
  template_name text NOT NULL,
  revision integer NOT NULL,
  max_agents integer CHECK (max_agents BETWEEN 1 AND 100000),
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revoked_at timestamptz,
  revoked_by text,
  CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)),
  UNIQUE (tenant_id,id),
  FOREIGN KEY (tenant_id,app_id) REFERENCES applications(tenant_id,id),
  FOREIGN KEY (tenant_id,template_name,revision) REFERENCES agent_template_revisions(tenant_id,name,revision)
);
CREATE UNIQUE INDEX app_template_approvals_active ON app_template_approvals(tenant_id,app_id,template_name,revision)
  WHERE revoked_at IS NULL;
CREATE INDEX app_template_approvals_application ON app_template_approvals(tenant_id,app_id,id);

-- The frame of an agent a manager created: its application, its team, the
-- approval it came from, who created it and when. It outlives the
-- approval's revocation and its creator's departure, and goes with the
-- agent's record.
CREATE TABLE managed_agent_frames (
  agent_id text PRIMARY KEY,
  tenant_id text NOT NULL,
  app_id text NOT NULL,
  team_id text NOT NULL,
  approval_id text NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  FOREIGN KEY (tenant_id,agent_id) REFERENCES agents(tenant_id,id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id,app_id) REFERENCES applications(tenant_id,id),
  FOREIGN KEY (tenant_id,team_id) REFERENCES teams(tenant_id,id),
  FOREIGN KEY (tenant_id,approval_id) REFERENCES app_template_approvals(tenant_id,id)
);
CREATE INDEX managed_agent_frames_team ON managed_agent_frames(tenant_id,app_id,team_id);
CREATE INDEX managed_agent_frames_approval ON managed_agent_frames(approval_id);

-- The API approves, revokes and frames; the worker writes neither.
ALTER FUNCTION agentcapsule_service_privileges() RENAME TO agentcapsule_service_privileges_before_managed_agents;

CREATE FUNCTION agentcapsule_service_privileges() RETURNS TABLE(role text, tbl text, privileges text)
LANGUAGE sql IMMUTABLE SET search_path FROM CURRENT AS $$
    SELECT p.role, p.tbl, p.privileges FROM agentcapsule_service_privileges_before_managed_agents() p
    UNION ALL
    SELECT * FROM (VALUES
        ('agentcapsule_api','app_template_approvals','INSERT,UPDATE'),
        ('agentcapsule_worker','app_template_approvals',''),
        ('agentcapsule_api','managed_agent_frames','INSERT'),
        ('agentcapsule_worker','managed_agent_frames','')
    ) AS g(role, tbl, privileges)
$$;

SELECT agentcapsule_service_grants();
