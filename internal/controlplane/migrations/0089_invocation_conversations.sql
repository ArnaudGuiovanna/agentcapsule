-- An invocation's conversation label (v0.1.22): an identifier its requester
-- chooses to group invocations into conversations, listed by agent and
-- requester. It is metadata, not content: 1 to 64 letters, digits, _ or -.
-- The column is on the operation, beside the agent, the requester and the
-- order (seq) that the lists read. Adding it rewrites no row; its check and
-- index read the table once while the migration runs offline, the API and
-- the workers stopped (docs/cli-host.md).
ALTER TABLE platform_operations ADD COLUMN conversation_id text
  CHECK (conversation_id IS NULL OR (kind = 'instruction' AND conversation_id ~ '^[A-Za-z0-9_-]{1,64}$'));
CREATE INDEX platform_operations_conversations ON platform_operations(agent_id, requested_by_principal_id, conversation_id, seq)
  WHERE conversation_id IS NOT NULL;
