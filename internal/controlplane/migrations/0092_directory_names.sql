-- The organization's directory and names (ADR 028 §1, §3, §12).
--
-- A member activated through an application takes their real name from
-- their access token; display_name_iat is when the token that set it was
-- issued, so that an older token, still valid, never sets an older name
-- back. Null until a token sets the name.
ALTER TABLE principals ADD COLUMN display_name_iat timestamptz;

-- An agent's rename and a change of its visibility are audited in its
-- trail; a member's new name in the members' trail, without the name.
ALTER TABLE tenant_agent_audit DROP CONSTRAINT tenant_agent_audit_action_check;
ALTER TABLE tenant_agent_audit ADD CONSTRAINT tenant_agent_audit_action_check CHECK (action IN (
 'agent.created','agent.wake_requested','agent.sleep_requested','agent.delete_requested',
 'agent.idle_policy_set','agent.idle_sleep_requested','agent.release_changed','agent.directory_changed',
 'agent.inbound_changed','agent.request_accepted','agent.request_declined','agent.corpora_changed',
 'agent.request_brief_shared','agent.request_briefs_shared','agent.renamed','agent.visibility_changed',
 'attachment.uploaded','attachment.deleted','assignment.created','assignment.revoked'));

ALTER TABLE tenant_member_audit DROP CONSTRAINT tenant_member_audit_action_check;
ALTER TABLE tenant_member_audit ADD CONSTRAINT tenant_member_audit_action_check
  CHECK (action IN ('member.created','member.role_changed','member.revoked','member.renamed'));

-- Visible by default (decision 1): every agent of kind agent of an
-- organization, not deleted, becomes visible in the directory, unless an
-- administrator configured it: an agent with an agent_directory row (every
-- PUT /v1/agents/{id}/directory writes one, hidden or shown) or an
-- agent.directory_changed event keeps its flag. The new agents of every
-- creation path are visible; the column's default stays false, and corpus
-- builders and enrichers stay hidden under their CHECK constraints.
UPDATE agents a SET discoverable = true
 WHERE a.tenant_id IS NOT NULL AND a.kind = 'agent' AND a.phase IN ('PROVISIONING','LIVE') AND NOT a.discoverable
   AND NOT EXISTS (SELECT 1 FROM agent_directory d WHERE d.agent_id = a.id)
   AND NOT EXISTS (SELECT 1 FROM tenant_agent_audit e WHERE e.agent_id = a.id AND e.action = 'agent.directory_changed');
