package controlplane

import (
	"context"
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
}

// ListConversations lists the caller's own conversations with an agent, the
// most recently active first. Its rights are those of listing one's own
// invocations: a member while it still sees the agent, a role that reads the
// agent's metadata; either way only the caller's own invocations count, so
// no one lists another person's conversations (D-02). after is the label of
// the previous page's last conversation; the next page holds those whose
// last invocation came before that conversation's last one.
func (c *AgentCatalog) ListConversations(ctx context.Context, p Principal, agentID, after string, limit int) ([]Conversation, error) {
	if p.Kind != "tenant" || !validOrganizationText(agentID, 100) || after != "" && !validConversationID(after) || limit < 1 || limit > 200 {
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
	// The index on (agent, requester, label, seq) holds exactly these rows.
	rows, err := tx.Query(ctx, `SELECT o.conversation_id,count(*),(array_agg(o.id ORDER BY o.seq))[1],min(o.created_at),
            (array_agg(o.id ORDER BY o.seq DESC))[1],max(o.created_at)
        FROM platform_operations o
        WHERE o.agent_id=$1 AND o.requested_by_principal_id=$2 AND o.conversation_id IS NOT NULL AND o.kind='instruction'
        GROUP BY o.conversation_id
        HAVING ($3='' OR max(o.seq)<(SELECT max(seq) FROM platform_operations
            WHERE agent_id=$1 AND requested_by_principal_id=$2 AND conversation_id=$3))
        ORDER BY max(o.seq) DESC LIMIT $4`, agentID, p.ID, after, limit)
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
