-- Review R3 #1 and #5 of the visibility of requests between agents (ADR
-- 026). The worker deletes a finished request's steps and journal past the
-- finished-record retention, even while an audit event keeps the request's
-- record. The host bounds what a guest reports: journal_writes counts the
-- writes of the current run's journal, and call_tat is when the request's
-- activity calls would have caught up with their rate (one every 500 ms,
-- bursts of 20).
ALTER TABLE request_activity
  ADD COLUMN journal_writes integer NOT NULL DEFAULT 0 CHECK (journal_writes BETWEEN 0 AND 4),
  ADD COLUMN call_tat timestamptz;

ALTER FUNCTION agentcapsule_service_privileges() RENAME TO agentcapsule_service_privileges_before_request_activity_bounds;

CREATE FUNCTION agentcapsule_service_privileges() RETURNS TABLE(role text, tbl text, privileges text)
LANGUAGE sql IMMUTABLE SET search_path FROM CURRENT AS $$
    SELECT p.role, p.tbl, CASE
        WHEN p.role = 'agentcapsule_worker' AND p.tbl = 'request_activity' THEN 'INSERT,UPDATE,DELETE'
        ELSE p.privileges
    END
    FROM agentcapsule_service_privileges_before_request_activity_bounds() p
$$;

SELECT agentcapsule_service_grants();
