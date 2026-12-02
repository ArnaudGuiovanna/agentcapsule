package controlplane

import (
	"context"
	"encoding/base64"
	"strconv"
	"strings"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/authorization"
)

// Conversation summarizes the caller's own invocations of one agent that
// carry the same conversation label. It is metadata: no content and no
// title. Finished invocations leave with their retention, and a conversation
// whose invocations have all left is no longer listed.
type Conversation struct {
	ConversationID    string    `json:"conversation_id"`
	AgentID           string    `json:"agent_id"`
	InvocationCount   int       `json:"invocation_count"`
	FirstInvocationID string    `json:"first_invocation_id"`
	FirstInvocationAt time.Time `json:"first_invocation_at"`
	LastInvocationID  string    `json:"last_invocation_id"`
	LastInvocationAt  time.Time `json:"last_invocation_at"`
	// LastState is the state of the last invocation, as GetInvocation shows it.
	LastState string `json:"last_state"`
	// Cursor is the position after this conversation in the list, for the
	// next page's after: opaque, and stable when the conversation gets new
	// activity (review R2 #8).
	Cursor string `json:"cursor"`
}

// conversationCursorPrefix starts every cursor: a label cannot hold a dot,
// so after tells a cursor from a label.
const conversationCursorPrefix = "c."

// conversationCursor is the position after a conversation: its last
// activity, to the microsecond, and its label.
func conversationCursor(at time.Time, label string) string {
	return conversationCursorPrefix + base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(at.UnixMicro(), 10)+":"+label))
}

// parseConversationCursor reads a cursor conversationCursor made.
func parseConversationCursor(s string) (time.Time, string, bool) {
	raw, ok := strings.CutPrefix(s, conversationCursorPrefix)
	if !ok || len(s) > 200 {
		return time.Time{}, "", false
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return time.Time{}, "", false
	}
	micros, label, ok := strings.Cut(string(b), ":")
	if !ok || !validConversationID(label) {
		return time.Time{}, "", false
	}
	us, err := strconv.ParseInt(micros, 10, 64)
	if err != nil || us < 0 || strconv.FormatInt(us, 10) != micros {
		return time.Time{}, "", false
	}
	return time.UnixMicro(us), label, true
}

// ListConversations lists the caller's own conversations with an agent, the
// most recently active first. Its rights are those of listing one's own
// invocations: a member while it still sees the agent, a role that reads the
// agent's metadata; either way only the caller's own invocations count, so
// no one lists another person's conversations (D-02). after is the cursor of
// the previous page's last conversation: the next page holds those last
// active before that position. A label is still accepted as after, for the
// position of that conversation's current last invocation: a page after a
// conversation that got new activity since then repeats conversations.
func (c *AgentCatalog) ListConversations(ctx context.Context, p Principal, agentID, after string, limit int) ([]Conversation, error) {
	if p.Kind != "tenant" || !validOrganizationText(agentID, 100) || limit < 1 || limit > 200 {
		return nil, ErrInput
	}
	var afterAt *time.Time
	var afterLabel string
	if strings.HasPrefix(after, conversationCursorPrefix) {
		at, label, ok := parseConversationCursor(after)
		if !ok {
			return nil, ErrInput
		}
		afterAt, afterLabel = &at, label
	} else if after != "" && !validConversationID(after) {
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
	var exists bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM agents WHERE id=$1 AND tenant_id=$2)", agentID, p.TenantID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNotFound
	}
	administrative := authorization.CanAdminister(tenantAccess(p), authorization.Role(current.Role), authorization.ReadAgentMetadata)
	if !administrative {
		if err = hideUnlessStillSeen(ctx, tx, p, current.Role, agentID); err != nil {
			return nil, err
		}
	}
	if after != "" && afterAt == nil {
		// A label: the position of its conversation's last invocation now.
		if err = tx.QueryRow(ctx, `SELECT max(created_at) FROM platform_operations
            WHERE agent_id=$1 AND requested_by_principal_id=$2 AND conversation_id=$3 AND kind='instruction'`, agentID, p.ID, after).Scan(&afterAt); err != nil {
			return nil, err
		}
		if afterAt == nil {
			return []Conversation{}, commit(ctx, tx) // a label the caller has not used
		}
		afterLabel = after
	}
	// The index on (agent, requester, label, seq) holds exactly these rows.
	rows, err := tx.Query(ctx, `SELECT o.conversation_id,count(*),(array_agg(o.id ORDER BY o.seq))[1],min(o.created_at),
            (array_agg(o.id ORDER BY o.seq DESC))[1],max(o.created_at)
        FROM platform_operations o
        WHERE o.agent_id=$1 AND o.requested_by_principal_id=$2 AND o.conversation_id IS NOT NULL AND o.kind='instruction'
        GROUP BY o.conversation_id
        HAVING ($3::timestamptz IS NULL OR (max(o.created_at),o.conversation_id)<($3::timestamptz,$4::text))
        ORDER BY max(o.created_at) DESC,o.conversation_id DESC LIMIT $5`, agentID, p.ID, afterAt, afterLabel, limit)
	if err != nil {
		return nil, err
	}
	items := []Conversation{}
	var last []string
	for rows.Next() {
		v := Conversation{AgentID: agentID}
		if err = rows.Scan(&v.ConversationID, &v.InvocationCount, &v.FirstInvocationID, &v.FirstInvocationAt, &v.LastInvocationID, &v.LastInvocationAt); err != nil {
			rows.Close()
			return nil, err
		}
		v.Cursor = conversationCursor(v.LastInvocationAt, v.ConversationID)
		items = append(items, v)
		last = append(last, v.LastInvocationID)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(last) > 0 {
		// The states, as the invocation views compute them (lost, scheduled...).
		rows, err = tx.Query(ctx, invocationSelect+`WHERE o.id=ANY($1) AND o.agent_id=$2`, last, agentID)
		if err != nil {
			return nil, err
		}
		states := map[string]string{}
		for rows.Next() {
			v, err := scanInvocation(rows, false, p.ID)
			if err != nil {
				rows.Close()
				return nil, err
			}
			states[v.ID] = v.State
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return nil, err
		}
		for i := range items {
			items[i].LastState = states[items[i].LastInvocationID]
		}
	}
	return items, commit(ctx, tx)
}
