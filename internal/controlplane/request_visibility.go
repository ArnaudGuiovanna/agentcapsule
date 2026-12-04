package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/authorization"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol/wire"
	"github.com/jackc/pgx/v5"
)

// The visibility of requests between agents (ADR 026). A request's content
// (its text, its reply, its brief) belongs to the person whose invocation
// granted the sender's mandate (D-02). That person may share the brief with
// the recipient's owner: whoever holds read_content on the recipient now.
// The recipient's owner also sees the steps of the recipient's run and the
// journal of its workspace; the requester sees the steps without paths.

// Brief statuses: a request without a brief, with one its requester has not
// shared, and with one shared.
const (
	BriefNone    = "none"
	BriefPrivate = "private"
	BriefShared  = "shared"
)

// Bounds of the activity a request keeps, and of a page of its steps.
const (
	MaxRequestSteps    = 1000
	MaxRequestStepPage = 1000
)

// The host's bounds on what a guest reports (review R3 #5): one journal per
// run, written at most maxJournalWrites times (a retried call, a snapshot
// taken again); and the activity calls of one request at the rate of
// activityCallRate, in bursts of up to 20 (activityCallTolerance). The
// adapter sends at most one call a second; a call past the rate is refused,
// before the agent's lock, and the adapter calls again later.
const (
	maxJournalWrites      = 4
	activityCallRate      = "500 milliseconds"
	activityCallTolerance = "9500 milliseconds"
)

// briefStatusSQL is a request's brief status; it reads r (agent_requests)
// and b (request_briefs, left-joined).
const briefStatusSQL = `CASE WHEN b.request_id IS NULL THEN 'none'
        WHEN b.shared_at IS NOT NULL OR EXISTS(SELECT 1 FROM owner_instructions si JOIN invocation_brief_shares s ON s.operation_id=si.operation_id
            WHERE si.mandate_id=r.mandate_id) THEN 'shared' ELSE 'private' END`

// recordBrief notes, in the submission's transaction, that a request carries
// a brief in its content.
func recordBrief(ctx context.Context, tx pgx.Tx, requestID string) error {
	_, err := tx.Exec(ctx, `INSERT INTO request_briefs(request_id) VALUES($1)`, requestID)
	return err
}

// ReceivedRequest is a request an agent received, as its owner sees it.
type ReceivedRequest struct {
	ID            string `json:"id"`
	SenderAgentID string `json:"sender_agent_id"`
	// SenderName is the sending agent's current name, hidden or visible
	// (ADR 028 §5).
	SenderName       string     `json:"sender_name,omitempty"`
	RequestedBy      string     `json:"requested_by,omitempty"`
	State            string     `json:"state"`
	CreatedAt        time.Time  `json:"created_at"`
	ExpiresAt        time.Time  `json:"expires_at"`
	DecidedAt        *time.Time `json:"decided_at,omitempty"`
	BriefStatus      string     `json:"brief_status"`
	Brief            string     `json:"brief,omitempty"`
	Steps            int        `json:"steps"`
	LastStepAt       *time.Time `json:"last_step_at,omitempty"`
	JournalAvailable bool       `json:"journal_available"`
}

// SentRequest is a request an agent sent on its requester's behalf, as that
// requester sees it. Brief, Reply and ReplyReason are given by the single
// read only.
type SentRequest struct {
	ID            string `json:"id"`
	SenderAgentID string `json:"sender_agent_id"`
	// SenderName and RecipientName are the agents' current names, hidden
	// or visible (ADR 028 §5).
	SenderName       string            `json:"sender_name,omitempty"`
	RecipientAgentID string            `json:"recipient_agent_id"`
	RecipientName    string            `json:"recipient_name,omitempty"`
	InvocationID     string            `json:"invocation_id"`
	State            string            `json:"state"`
	CreatedAt        time.Time         `json:"created_at"`
	ExpiresAt        time.Time         `json:"expires_at"`
	DecidedAt        *time.Time        `json:"decided_at,omitempty"`
	BriefStatus      string            `json:"brief_status"`
	Brief            string            `json:"brief,omitempty"`
	Steps            int               `json:"steps"`
	LastStepAt       *time.Time        `json:"last_step_at,omitempty"`
	Reply            *wire.PeerPayload `json:"reply,omitempty"`
	ReplyReason      string            `json:"reply_reason,omitempty"`
}

// RequestStep is one stored step of the recipient's work on a request. Seq
// numbers the request's steps in arrival order, from 1.
type RequestStep struct {
	Seq        int       `json:"seq"`
	Run        int       `json:"run"`
	Call       int       `json:"call"`
	Tool       string    `json:"tool"`
	Phase      string    `json:"phase"`
	Status     string    `json:"status,omitempty"`
	DurationMS *int64    `json:"duration_ms,omitempty"`
	Path       string    `json:"path,omitempty"`
	At         time.Time `json:"at"`
}

// RequestJournal is the journal of the recipient's workspace, with when the
// platform received it.
type RequestJournal struct {
	wire.WorkJournal
	At time.Time `json:"at"`
}

// RequestActivity is a page of a request's steps, and its journal on the
// recipient's side.
type RequestActivity struct {
	RequestID      string          `json:"request_id"`
	State          string          `json:"state"`
	Steps          []RequestStep   `json:"steps"`
	StepsTruncated bool            `json:"steps_truncated"`
	Journal        *RequestJournal `json:"journal,omitempty"`
}

// BriefShare answers a share of a request's brief.
type BriefShare struct {
	RequestID   string `json:"request_id"`
	BriefStatus string `json:"brief_status"`
}

// InvocationBriefShare answers a share of an invocation's briefs.
type InvocationBriefShare struct {
	InvocationID       string `json:"invocation_id"`
	ShareRequestBriefs bool   `json:"share_request_briefs"`
}

// ReportRequestActivityFromVM stores a batch of steps, or the journal, of
// the request the calling VM's agent works on. Only the request's recipient
// reports, while the request is delivered to it, being processed or just
// replied, and not closing. A step stored before (same run and number in its
// run) is not stored again; past MaxRequestSteps, new steps are refused and
// the activity says so. A journal replaces one of an earlier run, and one of
// the same run up to maxJournalWrites writes; a journal past them changes
// nothing. A call past the request's rate is ErrRateLimited.
func (s *Store) ReportRequestActivityFromVM(ctx context.Context, caller VMCaller, requestID string, in wire.RequestActivity) error {
	if !validOrganizationText(requestID, 100) || in.Validate() != nil {
		return ErrInput
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer rollback(tx)
	// A call past the rate waits for nothing: not the agent's lock, which
	// submissions and deliveries to the agent take.
	var limited bool
	if err = tx.QueryRow(ctx, `SELECT coalesce(x.call_tat>clock_timestamp()+$3::interval,false) FROM request_activity x
        JOIN agent_requests r ON r.id=x.request_id WHERE x.request_id=$1 AND r.recipient_agent_id=$2`,
		requestID, caller.AgentID, activityCallTolerance).Scan(&limited); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if limited {
		return ErrRateLimited
	}
	agents, err := lockAgents(ctx, tx, caller.AgentID)
	if err != nil {
		return err
	}
	if err = authorizeVM(ctx, tx, &caller, agents); err != nil {
		return err
	}
	var state string
	var closing bool
	err = tx.QueryRow(ctx, `SELECT state,EXISTS(SELECT 1 FROM request_closures c WHERE c.request_id=r.id)
        FROM agent_requests r WHERE id=$1 AND recipient_agent_id=$2`, requestID, caller.AgentID).Scan(&state, &closing)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if closing || !slices.Contains([]string{"DELIVERING", "PROCESSING", "REPLIED"}, state) {
		return ErrTransition
	}
	if _, err = tx.Exec(ctx, `INSERT INTO request_activity(request_id) VALUES($1) ON CONFLICT (request_id) DO NOTHING`, requestID); err != nil {
		return err
	}
	var stored int
	err = tx.QueryRow(ctx, `UPDATE request_activity SET call_tat=greatest(coalesce(call_tat,clock_timestamp()),clock_timestamp())+$2::interval
        WHERE request_id=$1 AND coalesce(call_tat,'-infinity'::timestamptz)<=clock_timestamp()+$3::interval RETURNING steps`,
		requestID, activityCallRate, activityCallTolerance).Scan(&stored)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrRateLimited
	}
	if err != nil {
		return err
	}
	if in.Journal != nil {
		journal, err := json.Marshal(in.Journal)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE request_activity SET journal=$2,journal_run=$3,journal_at=clock_timestamp(),
                journal_writes=CASE WHEN journal_run=$3 THEN journal_writes+1 ELSE 1 END
            WHERE request_id=$1 AND (journal_run IS NULL OR journal_run<$3 OR journal_run=$3 AND journal_writes<$4)`,
			requestID, journal, in.Journal.Run, maxJournalWrites)
		if err != nil {
			return err
		}
		return commit(ctx, tx)
	}
	added, truncated := 0, false
	for _, step := range in.Steps {
		if stored+added >= MaxRequestSteps {
			// A step stored before, from a retried batch, is no truncation
			// (review R3 #11).
			var known bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM request_activity_steps WHERE request_id=$1 AND run=$2 AND run_seq=$3)`,
				requestID, step.Run, step.Seq).Scan(&known); err != nil {
				return err
			}
			if known {
				continue
			}
			truncated = true
			break
		}
		var duration *int64
		var status, path *string
		if step.Phase == "end" {
			duration, status = &step.DurationMS, &step.Status
		}
		if step.Path != "" {
			path = &step.Path
		}
		tag, err := tx.Exec(ctx, `INSERT INTO request_activity_steps(request_id,seq,run,run_seq,call,tool,phase,status,duration_ms,path)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT (request_id,run,run_seq) DO NOTHING`,
			requestID, stored+added+1, step.Run, step.Seq, step.Call, step.Tool, step.Phase, status, duration, path)
		if err != nil {
			return err
		}
		added += int(tag.RowsAffected())
	}
	if added > 0 || truncated {
		if _, err = tx.Exec(ctx, `UPDATE request_activity SET steps=steps+$2,truncated=truncated OR $3,
            last_step_at=CASE WHEN $2>0 THEN clock_timestamp() ELSE last_step_at END WHERE request_id=$1`, requestID, added, truncated); err != nil {
			return err
		}
	}
	return commit(ctx, tx)
}

// canReadContent reports whether p, authorized with agent:content:read,
// holds read_content on agentID now.
func canReadContent(ctx context.Context, tx pgx.Tx, p Principal, agentID string) (bool, error) {
	if !slices.Contains(tenantScopes(p), authorization.ScopeAgentContentRead) {
		return false, nil
	}
	perms, err := effectiveAgentPermissions(ctx, tx, p.TenantID, p.ID, agentID)
	if err != nil {
		return false, err
	}
	return authorization.CanAccessAssignedAgent(tenantAccess(p), authorization.ReadAgentContent, toPermissions(perms)), nil
}

// authorizeRecipientOwner admits the recipient's owner: read_content on the
// live agent agentID now, with agent:content:read. A caller that cannot see
// the agent gets ErrNotFound; one that sees it without the right,
// ErrForbidden.
func authorizeRecipientOwner(ctx context.Context, tx pgx.Tx, p Principal, agentID string) error {
	if p.Kind != "tenant" || !tenantBound(p) {
		return ErrForbidden
	}
	current, err := authorizeTenant(ctx, tx, p, authorization.ScopeAgentContentRead)
	if err != nil {
		return err
	}
	var found bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM agents WHERE id=$1 AND tenant_id=$2 AND phase='LIVE')", agentID, p.TenantID).Scan(&found); err != nil {
		return err
	}
	if !found {
		return ErrNotFound
	}
	perms, err := effectiveAgentPermissions(ctx, tx, p.TenantID, p.ID, agentID)
	if err != nil {
		return err
	}
	if authorization.CanAccessAssignedAgent(tenantAccess(p), authorization.ReadAgentContent, toPermissions(perms)) {
		return nil
	}
	if canSeeTenantAgent(p, current.Role, perms) {
		return ErrForbidden
	}
	return ErrNotFound
}

// requestForRead reads a request without locking it, and its two agents
// without their locks: the content read that follows locks the content, and
// the deletion of a party purges that content in the transaction that ends
// its LIVE phase (as Transit.senderReply).
func requestForRead(ctx context.Context, tx pgx.Tx, id string) (requestRow, map[string]agent, error) {
	r := requestRow{ID: id}
	err := tx.QueryRow(ctx, `SELECT sender_agent_id,recipient_agent_id,state,payload_ref,expires_at,reply_ref,payload_hash,reply_hash,via_auto
        FROM agent_requests WHERE id=$1`, id).Scan(&r.Sender, &r.Recipient, &r.State, &r.Payload, &r.Deadline, &r.ReplyPayload, &r.PayloadHash, &r.ReplyHash, &r.ViaAuto)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, nil, ErrNotFound
	}
	if err != nil {
		return r, nil, err
	}
	rows, err := tx.Query(ctx, `SELECT id,coalesce(owner_user_id,''),phase,inbound_mode,discoverable,coalesce(tenant_id,''),kind FROM agents WHERE id=ANY($1)`,
		[]string{r.Sender, r.Recipient})
	if err != nil {
		return r, nil, err
	}
	agents := map[string]agent{}
	for rows.Next() {
		var a agent
		if err = rows.Scan(&a.ID, &a.Owner, &a.Phase, &a.Mode, &a.Visible, &a.Tenant, &a.Kind); err != nil {
			rows.Close()
			return r, nil, err
		}
		agents[a.ID] = a
	}
	rows.Close()
	return r, agents, rows.Err()
}

// readBrief returns a request's brief while its content is kept, or "". It
// locks no row of the content (review R3 #4): the lists read up to 100
// briefs, in their own orders, and must neither wait for a delivery nor
// deadlock with each other.
func (c *AgentCatalog) readBrief(ctx context.Context, tx pgx.Tx, requestID string) (string, error) {
	if c.transit == nil {
		return "", nil
	}
	r, agents, err := requestForRead(ctx, tx, requestID)
	if err != nil {
		return "", err
	}
	content, err := c.transit.peerContent(ctx, tx, r, agents, "request", false)
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrTransitPayload) {
		return "", nil // purged, revoked, or a party no longer live
	}
	if err != nil {
		return "", err
	}
	return content.Brief, nil
}

// addBriefs gives the held requests of recipient their brief status, and the
// shared briefs' text to a caller who holds read_content on the recipient.
func (c *AgentCatalog) addBriefs(ctx context.Context, tx pgx.Tx, p Principal, recipient string, items []HeldRequest) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]string, len(items))
	for i, h := range items {
		ids[i] = h.ID
	}
	rows, err := tx.Query(ctx, `SELECT r.id,`+briefStatusSQL+` FROM agent_requests r LEFT JOIN request_briefs b ON b.request_id=r.id WHERE r.id=ANY($1)`, ids)
	if err != nil {
		return err
	}
	status := map[string]string{}
	for rows.Next() {
		var id, s string
		if err = rows.Scan(&id, &s); err != nil {
			rows.Close()
			return err
		}
		status[id] = s
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	reads, err := canReadContent(ctx, tx, p, recipient)
	if err != nil {
		return err
	}
	for i := range items {
		items[i].BriefStatus = status[items[i].ID]
		if reads && items[i].BriefStatus == BriefShared {
			if items[i].Brief, err = c.readBrief(ctx, tx, items[i].ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// ReceivedRequests lists the requests agentID received, the newest first, to
// its owner: who sent them, on whose behalf, their state, their brief once
// shared, and how far the agent's work went.
func (c *AgentCatalog) ReceivedRequests(ctx context.Context, p Principal, agentID, after string, limit int) ([]ReceivedRequest, error) {
	if p.Kind != "tenant" || !validOrganizationText(agentID, 100) || len(after) > 100 || limit < 1 || limit > 100 {
		return nil, ErrInput
	}
	tx, err := c.accounts.store.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	if err = authorizeRecipientOwner(ctx, tx, p, agentID); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT r.id,r.sender_agent_id,coalesce(sx.name,''),coalesce(o.requested_by_principal_id,''),r.state,r.created_at,r.expires_at,r.decided_at,
            `+briefStatusSQL+`,coalesce(x.steps,0),x.last_step_at,coalesce(x.journal IS NOT NULL,false)
        FROM agent_requests r
        LEFT JOIN agent_specs sx ON sx.agent_id=r.sender_agent_id
        LEFT JOIN request_briefs b ON b.request_id=r.id
        LEFT JOIN request_activity x ON x.request_id=r.id
        LEFT JOIN owner_instructions i ON i.mandate_id=r.mandate_id
        LEFT JOIN platform_operations o ON o.id=i.operation_id
        WHERE r.recipient_agent_id=$1
          AND ($2='' OR (r.created_at,r.id)<(SELECT created_at,id FROM agent_requests WHERE id=$2 AND recipient_agent_id=$1))
        ORDER BY r.created_at DESC,r.id DESC LIMIT $3`, agentID, after, limit)
	if err != nil {
		return nil, err
	}
	items := []ReceivedRequest{}
	for rows.Next() {
		var v ReceivedRequest
		if err = rows.Scan(&v.ID, &v.SenderAgentID, &v.SenderName, &v.RequestedBy, &v.State, &v.CreatedAt, &v.ExpiresAt, &v.DecidedAt,
			&v.BriefStatus, &v.Steps, &v.LastStepAt, &v.JournalAvailable); err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, v)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].BriefStatus == BriefShared {
			if items[i].Brief, err = c.readBrief(ctx, tx, items[i].ID); err != nil {
				return nil, err
			}
		}
	}
	return items, commit(ctx, tx)
}

// ReceivedRequestActivity gives the recipient's owner the steps of the
// agent's work on one request it received, after the step numbered after,
// with their paths, and the journal of its workspace.
func (c *AgentCatalog) ReceivedRequestActivity(ctx context.Context, p Principal, agentID, requestID string, after, limit int) (RequestActivity, error) {
	if p.Kind != "tenant" || !validOrganizationText(agentID, 100) || !validOrganizationText(requestID, 100) || after < 0 || limit < 1 || limit > MaxRequestStepPage {
		return RequestActivity{}, ErrInput
	}
	tx, err := c.accounts.store.begin(ctx)
	if err != nil {
		return RequestActivity{}, err
	}
	defer rollback(tx)
	if err = authorizeRecipientOwner(ctx, tx, p, agentID); err != nil {
		return RequestActivity{}, err
	}
	v := RequestActivity{RequestID: requestID}
	if err = tx.QueryRow(ctx, `SELECT state FROM agent_requests WHERE id=$1 AND recipient_agent_id=$2`, requestID, agentID).Scan(&v.State); errors.Is(err, pgx.ErrNoRows) {
		return RequestActivity{}, ErrNotFound
	} else if err != nil {
		return RequestActivity{}, err
	}
	if err = readRequestActivity(ctx, tx, &v, after, limit, true); err != nil {
		return RequestActivity{}, err
	}
	return v, commit(ctx, tx)
}

// readActivity reads a page of a request's steps and, on the recipient's
// side, its journal; the requester's side gets no path.
func readRequestActivity(ctx context.Context, tx pgx.Tx, v *RequestActivity, after, limit int, recipient bool) error {
	var journal []byte
	var at *time.Time
	err := tx.QueryRow(ctx, `SELECT truncated,journal,journal_at FROM request_activity WHERE request_id=$1`, v.RequestID).Scan(&v.StepsTruncated, &journal, &at)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if recipient && journal != nil && at != nil {
		v.Journal = &RequestJournal{At: *at}
		if err = json.Unmarshal(journal, &v.Journal.WorkJournal); err != nil {
			return err
		}
		if v.Journal.Changes == nil {
			v.Journal.Changes = []wire.JournalChange{}
		}
	}
	rows, err := tx.Query(ctx, `SELECT seq,run,call,tool,phase,coalesce(status,''),duration_ms,coalesce(path,''),at
        FROM request_activity_steps WHERE request_id=$1 AND seq>$2 ORDER BY seq LIMIT $3`, v.RequestID, after, limit)
	if err != nil {
		return err
	}
	v.Steps, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (RequestStep, error) {
		var s RequestStep
		err := row.Scan(&s.Seq, &s.Run, &s.Call, &s.Tool, &s.Phase, &s.Status, &s.DurationMS, &s.Path, &s.At)
		if !recipient {
			s.Path = ""
		}
		return s, err
	})
	if err == nil && v.Steps == nil {
		v.Steps = []RequestStep{}
	}
	return err
}

// sentRequestSelect reads the requests whose mandate an invocation of $2
// granted, in organization $1. Their steps count only while the recipient
// agent is live (ADR 026 §5, review R3 #3).
const sentRequestSelect = `SELECT r.id,r.sender_agent_id,coalesce(sx.name,''),r.recipient_agent_id,coalesce(rx.name,''),o.id,r.state,r.created_at,r.expires_at,r.decided_at,
        ` + briefStatusSQL + `,CASE WHEN ra.phase='LIVE' THEN coalesce(x.steps,0) ELSE 0 END,CASE WHEN ra.phase='LIVE' THEN x.last_step_at END
    FROM agent_requests r
    JOIN owner_instructions i ON i.mandate_id=r.mandate_id
    JOIN platform_operations o ON o.id=i.operation_id
    JOIN agents a ON a.id=r.sender_agent_id
    LEFT JOIN agents ra ON ra.id=r.recipient_agent_id
    LEFT JOIN agent_specs sx ON sx.agent_id=r.sender_agent_id
    LEFT JOIN agent_specs rx ON rx.agent_id=r.recipient_agent_id
    LEFT JOIN request_briefs b ON b.request_id=r.id
    LEFT JOIN request_activity x ON x.request_id=r.id
    WHERE a.tenant_id=$1 AND o.requested_by_principal_id=$2 AND o.kind='instruction' `

func scanSent(row pgx.Row) (SentRequest, error) {
	var v SentRequest
	err := row.Scan(&v.ID, &v.SenderAgentID, &v.SenderName, &v.RecipientAgentID, &v.RecipientName, &v.InvocationID, &v.State, &v.CreatedAt, &v.ExpiresAt, &v.DecidedAt,
		&v.BriefStatus, &v.Steps, &v.LastStepAt)
	return v, err
}

// SentRequests lists, the newest first, the requests the caller's
// invocations sent, on the agents the caller still sees (optionally one of
// them): metadata only.
func (c *AgentCatalog) SentRequests(ctx context.Context, p Principal, agentID, after string, limit int) ([]SentRequest, error) {
	if p.Kind != "tenant" || agentID != "" && !validOrganizationText(agentID, 100) || len(after) > 100 || limit < 1 || limit > 100 {
		return nil, ErrInput
	}
	tx, err := c.accounts.store.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	current, err := authorizeTenant(ctx, tx, p, authorization.ScopeAgentRead)
	if err != nil {
		return nil, err
	}
	// The agents the caller's invocations sent from, that it still sees.
	rows, err := tx.Query(ctx, `SELECT DISTINCT o.agent_id FROM platform_operations o JOIN owner_instructions i ON i.operation_id=o.id
        JOIN agents a ON a.id=o.agent_id
        WHERE a.tenant_id=$1 AND o.requested_by_principal_id=$2 AND o.kind='instruction' AND ($3='' OR o.agent_id=$3)
          AND EXISTS(SELECT 1 FROM agent_requests r WHERE r.mandate_id=i.mandate_id)`, p.TenantID, p.ID, agentID)
	if err != nil {
		return nil, err
	}
	senders, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	visible := []string{}
	for _, sender := range senders {
		seen, err := stillSeesAgent(ctx, tx, p, current.Role, sender)
		if err != nil {
			return nil, err
		}
		if seen {
			visible = append(visible, sender)
		}
	}
	if agentID != "" && len(visible) == 0 {
		// An agent the caller does not see is not found; one it sees, but
		// from which it sent nothing, lists nothing.
		var exists bool
		if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM agents WHERE id=$1 AND tenant_id=$2)", agentID, p.TenantID).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			return nil, ErrNotFound
		}
		if err = hideUnlessStillSeen(ctx, tx, p, current.Role, agentID); err != nil {
			return nil, err
		}
	}
	// The cursor is one of the caller's listed requests: another gives an
	// empty page, and nothing of its place (review R3 #10).
	rows, err = tx.Query(ctx, sentRequestSelect+`AND r.sender_agent_id=ANY($3)
        AND ($4='' OR (r.created_at,r.id)<(SELECT c.created_at,c.id FROM agent_requests c JOIN owner_instructions ci ON ci.mandate_id=c.mandate_id
            JOIN platform_operations co ON co.id=ci.operation_id WHERE c.id=$4 AND c.sender_agent_id=ANY($3) AND co.requested_by_principal_id=$2))
        ORDER BY r.created_at DESC,r.id DESC LIMIT $5`, p.TenantID, p.ID, visible, after, limit)
	if err != nil {
		return nil, err
	}
	items, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (SentRequest, error) { return scanSent(row) })
	if err != nil {
		return nil, err
	}
	if items == nil {
		items = []SentRequest{}
	}
	return items, commit(ctx, tx)
}

// sentForContent reads one request the caller's invocation sent, for a
// caller who holds read_content on the sending agent now; any other request,
// or a caller without that right, is ErrNotFound, as a result is (D-02).
func sentForContent(ctx context.Context, tx pgx.Tx, p Principal, requestID string) (SentRequest, error) {
	if p.Kind != "tenant" || !validOrganizationText(requestID, 100) {
		return SentRequest{}, ErrNotFound
	}
	if _, err := authorizeTenant(ctx, tx, p, authorization.ScopeAgentContentRead); err != nil {
		return SentRequest{}, err
	}
	v, err := scanSent(tx.QueryRow(ctx, sentRequestSelect+`AND r.id=$3`, p.TenantID, p.ID, requestID))
	if errors.Is(err, pgx.ErrNoRows) {
		return SentRequest{}, ErrNotFound
	}
	if err != nil {
		return SentRequest{}, err
	}
	reads, err := canReadContent(ctx, tx, p, v.SenderAgentID)
	if err != nil {
		return SentRequest{}, err
	}
	if !reads {
		return SentRequest{}, ErrNotFound
	}
	return v, nil
}

// SentRequest gives the requester one request their invocation sent, with
// its brief and its reply (or why the reply is gone).
func (c *AgentCatalog) SentRequest(ctx context.Context, p Principal, requestID string) (SentRequest, error) {
	if c.transit == nil {
		return SentRequest{}, ErrTransitKey
	}
	tx, err := c.accounts.store.begin(ctx)
	if err != nil {
		return SentRequest{}, err
	}
	defer rollback(tx)
	v, err := sentForContent(ctx, tx, p, requestID)
	if err != nil {
		return SentRequest{}, err
	}
	if v.BriefStatus != BriefNone {
		if v.Brief, err = c.readBrief(ctx, tx, requestID); err != nil {
			return SentRequest{}, err
		}
	}
	if v.State == "REPLIED" {
		r, agents, err := requestForRead(ctx, tx, requestID)
		if err != nil {
			return SentRequest{}, err
		}
		if r.ReplyPayload != "" {
			if v.Reply, v.ReplyReason, err = c.transit.senderReply(ctx, tx, r, agents[r.Sender]); err != nil {
				return SentRequest{}, err
			}
		}
	}
	return v, commit(ctx, tx)
}

// SentRequestActivity gives the requester the steps of the recipient's work
// on a request their invocation sent, without paths and without the journal.
func (c *AgentCatalog) SentRequestActivity(ctx context.Context, p Principal, requestID string, after, limit int) (RequestActivity, error) {
	if after < 0 || limit < 1 || limit > MaxRequestStepPage {
		return RequestActivity{}, ErrInput
	}
	tx, err := c.accounts.store.begin(ctx)
	if err != nil {
		return RequestActivity{}, err
	}
	defer rollback(tx)
	sent, err := sentForContent(ctx, tx, p, requestID)
	if err != nil {
		return RequestActivity{}, err
	}
	v := RequestActivity{RequestID: requestID, State: sent.State, Steps: []RequestStep{}}
	// The steps are readable only while the recipient agent is live (ADR 026
	// §5, review R3 #3).
	var live bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM agents WHERE id=$1 AND phase='LIVE')", sent.RecipientAgentID).Scan(&live); err != nil {
		return RequestActivity{}, err
	}
	if !live {
		return v, commit(ctx, tx)
	}
	if err = readRequestActivity(ctx, tx, &v, after, limit, false); err != nil {
		return RequestActivity{}, err
	}
	return v, commit(ctx, tx)
}

// ShareRequestBrief shares a request's brief with the recipient's owner, on
// the requester's explicit decision. It cannot be withdrawn. A request
// without a brief has nothing to share (ErrTransition).
func (c *AgentCatalog) ShareRequestBrief(ctx context.Context, p Principal, requestID, key string) (APIReceipt, error) {
	tx, err := c.accounts.store.begin(ctx)
	if err != nil {
		return APIReceipt{}, err
	}
	defer rollback(tx)
	v, err := sentForContent(ctx, tx, p, requestID)
	if err != nil {
		return APIReceipt{}, err
	}
	result, err := c.accounts.withTenantReceipt(ctx, tx, p, "agent.request_brief/"+requestID, key, struct{}{}, func() (int, any, error) {
		tag, err := tx.Exec(ctx, `UPDATE request_briefs SET shared_by=$2,shared_at=clock_timestamp() WHERE request_id=$1 AND shared_at IS NULL`, requestID, p.ID)
		if err != nil {
			return 0, nil, err
		}
		if tag.RowsAffected() == 1 {
			if _, err = tx.Exec(ctx, `INSERT INTO tenant_agent_audit(id,tenant_id,actor_principal_id,agent_id,action,request_id)
                VALUES($1,$2,$3,$4,'agent.request_brief_shared',$5)`, newID("audit"), p.TenantID, p.ID, v.SenderAgentID, requestID); err != nil {
				return 0, nil, err
			}
		} else if v.BriefStatus == BriefNone {
			return 0, nil, ErrTransition
		}
		return 200, BriefShare{RequestID: requestID, BriefStatus: BriefShared}, nil
	})
	if err != nil {
		return APIReceipt{}, err
	}
	return result, commit(ctx, tx)
}

// shareInvocationBriefs records p's share of the briefs of the requests the
// invocation's mandate sends, and audits it once.
func shareInvocationBriefs(ctx context.Context, tx pgx.Tx, p Principal, agentID, invocationID string) error {
	tag, err := tx.Exec(ctx, `INSERT INTO invocation_brief_shares(operation_id,shared_by) VALUES($1,$2) ON CONFLICT (operation_id) DO NOTHING`, invocationID, p.ID)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO tenant_agent_audit(id,tenant_id,actor_principal_id,agent_id,action,operation_id)
        VALUES($1,$2,$3,$4,'agent.request_briefs_shared',$5)`, newID("audit"), p.TenantID, p.ID, agentID, invocationID)
	return err
}

// ShareInvocationBriefs shares, on the requester's explicit decision, the
// briefs of every request the invocation's mandate sends, already sent or
// later. It cannot be withdrawn.
func (c *AgentCatalog) ShareInvocationBriefs(ctx context.Context, p Principal, invocationID, key string) (APIReceipt, error) {
	if p.Kind != "tenant" || !validOrganizationText(invocationID, 100) {
		return APIReceipt{}, ErrNotFound
	}
	tx, err := c.accounts.store.begin(ctx)
	if err != nil {
		return APIReceipt{}, err
	}
	defer rollback(tx)
	if _, err = authorizeTenant(ctx, tx, p, authorization.ScopeAgentContentRead); err != nil {
		return APIReceipt{}, err
	}
	var agentID string
	err = tx.QueryRow(ctx, `SELECT o.agent_id FROM platform_operations o JOIN owner_instructions i ON i.operation_id=o.id JOIN agents a ON a.id=o.agent_id
        WHERE o.id=$1 AND a.tenant_id=$2 AND o.requested_by_principal_id=$3 AND o.kind='instruction'`, invocationID, p.TenantID, p.ID).Scan(&agentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return APIReceipt{}, ErrNotFound
	}
	if err != nil {
		return APIReceipt{}, err
	}
	if reads, err := canReadContent(ctx, tx, p, agentID); err != nil {
		return APIReceipt{}, err
	} else if !reads {
		return APIReceipt{}, ErrNotFound
	}
	result, err := c.accounts.withTenantReceipt(ctx, tx, p, "invocation.request_briefs/"+invocationID, key, struct{}{}, func() (int, any, error) {
		if err := shareInvocationBriefs(ctx, tx, p, agentID, invocationID); err != nil {
			return 0, nil, err
		}
		return 200, InvocationBriefShare{InvocationID: invocationID, ShareRequestBriefs: true}, nil
	})
	if err != nil {
		return APIReceipt{}, err
	}
	return result, commit(ctx, tx)
}
