package controlplane

import (
	"context"
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/authorization"
	"github.com/jackc/pgx/v5"
)

// The organization's directory, its agents' visibility, their names and
// the owner's settings (ADR 028 §1 to §4).

// scopeOwnedAgentConfigure lets an agent's owner rename it and set its
// inbound mode (ADR 028 §9). It is no role and opens no organization-wide
// route: each request checks that the caller owns the agent.
const scopeOwnedAgentConfigure = "owned-agent:configure"

// DirectoryListing is an agent of the organization's directory, as every
// member of the organization sees it: its name, its owner's and team's
// names, whether it accepts requests now and its consent. Never its
// harness, state, resources, description, other assignments, or any
// e-mail address.
type DirectoryListing struct {
	AgentID string `json:"agent_id"`
	Name    string `json:"name"`
	// Owner is the person, never a technical account, with the earliest
	// active direct assignment carrying read_content on the agent.
	Owner *DirectoryOwner `json:"owner,omitempty"`
	// Team is the active team with the earliest active assignment carrying
	// read_content on the agent.
	Team *DirectoryTeam `json:"team,omitempty"`
	// AcceptsRequests is true once the agent is live: a request to it is
	// accepted now, delivered at once or held for consent.
	AcceptsRequests bool `json:"accepts_requests"`
	// Consent is its inbound mode, manual or auto.
	Consent string `json:"consent"`
}

type DirectoryOwner struct {
	PrincipalID string `json:"principal_id"`
	DisplayName string `json:"display_name"`
}

type DirectoryTeam struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// AgentVisibility is whether an agent is listed in the organization's
// directory and accepted as a request's recipient: its flag discoverable.
type AgentVisibility struct {
	AgentID string `json:"agent_id"`
	Visible bool   `json:"visible"`
}

// directoryQuery is a search of the directory: 1 to 60 characters of valid
// UTF-8, without control characters.
func directoryQuery(q string) bool {
	return q != "" && utf8.ValidString(q) && utf8.RuneCountInString(q) <= 60 && strings.IndexFunc(q, unicode.IsControl) < 0
}

// directoryListingQuery lists the visible agents of kind agent of
// organization $1, being created or live, after agent $2, whose name,
// owner's name or team's name contains $3 ignoring case (strpos: % and _
// are literal), $4 at most, in agent ID order.
const directoryListingQuery = `SELECT a.id,x.name,a.phase='LIVE',a.inbound_mode,o.id,o.display_name,t.id,t.name
    FROM agents a JOIN agent_specs x ON x.agent_id=a.id
    LEFT JOIN LATERAL (SELECT pr.id,pr.display_name FROM agent_assignments s
        JOIN principals pr ON (pr.tenant_id,pr.id)=(s.tenant_id,s.principal_id)
        JOIN memberships m ON (m.tenant_id,m.principal_id)=(pr.tenant_id,pr.id)
        WHERE s.tenant_id=a.tenant_id AND s.agent_id=a.id AND s.status='active' AND 'read_content'=ANY(s.permissions)
          AND pr.kind='user' AND pr.status='active' AND m.status='active'
        ORDER BY s.created_at,s.id LIMIT 1) o ON true
    LEFT JOIN LATERAL (SELECT tm.id,tm.name FROM agent_assignments s
        JOIN teams tm ON (tm.tenant_id,tm.id)=(s.tenant_id,s.team_id)
        WHERE s.tenant_id=a.tenant_id AND s.agent_id=a.id AND s.status='active' AND 'read_content'=ANY(s.permissions)
          AND tm.status='active'
        ORDER BY s.created_at,s.id LIMIT 1) t ON true
    WHERE a.tenant_id=$1 AND a.kind='agent' AND a.discoverable AND a.phase IN ('PROVISIONING','LIVE') AND a.id>$2
      AND ($3='' OR strpos(lower(x.name),lower($3))>0 OR strpos(lower(coalesce(o.display_name,'')),lower($3))>0
        OR strpos(lower(coalesce(t.name,'')),lower($3))>0)
    ORDER BY a.id LIMIT $4`

// ListDirectoryAgents gives a page of the organization's directory to any
// of its members and technical accounts with agent:read, whatever its role
// or assignments (ADR 028 §2). The flag discoverable is read in this
// transaction: an agent hidden before it is absent.
func (c *AgentCatalog) ListDirectoryAgents(ctx context.Context, p Principal, after, q string, limit int) ([]DirectoryListing, error) {
	if !tenantBound(p) {
		return nil, ErrForbidden
	}
	if limit < 1 || limit > 100 || len(after) > 100 || q != "" && !directoryQuery(q) {
		return nil, ErrInput
	}
	tx, err := c.accounts.store.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	if _, err = authorizeTenant(ctx, tx, p, authorization.ScopeAgentRead); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, directoryListingQuery, p.TenantID, after, q, limit)
	if err != nil {
		return nil, err
	}
	items := []DirectoryListing{}
	for rows.Next() {
		var v DirectoryListing
		var owner, ownerName, team, teamName *string
		if err = rows.Scan(&v.AgentID, &v.Name, &v.AcceptsRequests, &v.Consent, &owner, &ownerName, &team, &teamName); err != nil {
			rows.Close()
			return nil, err
		}
		if owner != nil {
			v.Owner = &DirectoryOwner{PrincipalID: *owner, DisplayName: *ownerName}
		}
		if team != nil {
			v.Team = &DirectoryTeam{ID: *team, Name: *teamName}
		}
		items = append(items, v)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return items, commit(ctx, tx)
}

// SetAgentVisibility shows or hides a live organization agent (ADR 028
// §1): its flag discoverable, which the directory, A2A discovery, Agent
// Cards and Submit each read in their own transaction. Owners,
// administrators and agent operators with agent:manage, as
// SetDirectoryProfile; no description is needed. Who can find an agent is
// not an authorization rule: no policy bump. The Directory's record
// follows through agent_directory_follow_agent. An unchanged value answers
// 200 without an event.
func (c *AgentCatalog) SetAgentVisibility(ctx context.Context, p Principal, id, key string, visible bool) (APIReceipt, error) {
	if p.Kind != "tenant" || !validOrganizationText(id, 100) {
		return APIReceipt{}, ErrInput
	}
	tx, err := c.accounts.store.begin(ctx)
	if err != nil {
		return APIReceipt{}, err
	}
	defer rollback(tx)
	if _, err = authorizeTenantAdminMutation(ctx, tx, p, authorization.ConfigureAgent); err != nil {
		return APIReceipt{}, err
	}
	a, _, err := tenantAgentForUpdate(ctx, tx, p, id)
	if err != nil {
		return APIReceipt{}, err
	}
	body := AgentVisibility{AgentID: id, Visible: visible}
	result, err := c.accounts.withTenantReceipt(ctx, tx, p, "agent.visibility/"+id, key, body, func() (int, any, error) {
		if a.Phase != "LIVE" {
			return 0, nil, ErrUnavailable
		}
		_, err := setAgentVisibility(ctx, tx, p, id, visible)
		return 200, body, err
	})
	if err != nil {
		return APIReceipt{}, err
	}
	return result, commit(ctx, tx)
}

// agentSettingEvent adds an event of an agent's setting to its trail, with
// p as actor. Unlike auditTenantAgent it bumps nothing: a name or a
// visibility grants no right, and the inbound mode bumps the policy version
// itself (setInboundMode).
func agentSettingEvent(ctx context.Context, tx pgx.Tx, p Principal, id, action string) error {
	_, err := tx.Exec(ctx, `INSERT INTO tenant_agent_audit(id,tenant_id,actor_principal_id,agent_id,action) VALUES($1,$2,$3,$4,$5)`,
		newID("audit"), p.TenantID, p.ID, id, action)
	return err
}

// setAgentVisibility sets the flag discoverable of live agent id, locked by
// the caller, and audits a change as agent.visibility_changed with p as
// actor. It reports whether the value changed.
func setAgentVisibility(ctx context.Context, tx pgx.Tx, p Principal, id string, visible bool) (bool, error) {
	tag, err := tx.Exec(ctx, "UPDATE agents SET discoverable=$2 WHERE id=$1 AND discoverable<>$2", id, visible)
	if err != nil || tag.RowsAffected() != 1 {
		return false, err
	}
	return true, agentSettingEvent(ctx, tx, p, id, "agent.visibility_changed")
}

// renameAgentRow sets the name of live agent id, locked by the caller, and
// audits a change as agent.renamed with p as actor. It reports whether the
// name changed.
func renameAgentRow(ctx context.Context, tx pgx.Tx, p Principal, id, name string) (bool, error) {
	tag, err := tx.Exec(ctx, "UPDATE agent_specs SET name=$2 WHERE agent_id=$1 AND name<>$2", id, name)
	if err != nil || tag.RowsAffected() != 1 {
		return false, err
	}
	return true, agentSettingEvent(ctx, tx, p, id, "agent.renamed")
}

// RenameAgent sets a live organization agent's name (ADR 028 §3.1), under
// the name rule; names need not be unique. authorizeAgentSetting decides
// who. A name grants no right: the change is audited (agent.renamed) and
// bumps nothing. The same name answers 200 without a change or an event.
// The answer is the agent as the caller sees it.
func (c *AgentCatalog) RenameAgent(ctx context.Context, p Principal, id, key, name string) (APIReceipt, error) {
	if p.Kind != "tenant" || !validOrganizationText(id, 100) || !validName(name) {
		return APIReceipt{}, ErrInput
	}
	tx, err := c.accounts.store.begin(ctx)
	if err != nil {
		return APIReceipt{}, err
	}
	defer rollback(tx)
	a, err := authorizeAgentSetting(ctx, tx, p, id)
	if err != nil {
		return APIReceipt{}, err
	}
	body := struct {
		AgentID string `json:"agent_id"`
		Name    string `json:"name"`
	}{id, name}
	result, err := c.accounts.withTenantReceipt(ctx, tx, p, "agent.rename/"+id, key, body, func() (int, any, error) {
		if a.Phase != "LIVE" {
			return 0, nil, ErrUnavailable
		}
		if _, err := renameAgentRow(ctx, tx, p, id, name); err != nil {
			return 0, nil, err
		}
		v, _, err := readTenantAgent(ctx, tx, p, id)
		return 200, v, err
	})
	if err != nil {
		return APIReceipt{}, err
	}
	return result, commit(ctx, tx)
}

// authorizeAgentSetting decides who changes one setting of an agent of the
// caller's organization, its name or its inbound mode (ADR 028 §3.1, §4):
// owners, administrators and agent operators with agent:manage, on any
// agent; or the agent's owner (ownedByCaller) with owned-agent:configure,
// from a person's credential, never a technical account's. A token with
// neither scope is refused before any lock. Otherwise the organization's
// row is taken FOR UPDATE first, as authorizeTenantAdminMutation does and
// for the policy version an inbound change bumps, then the agent's: a
// caller who does not see the agent gets ErrNotFound, one who sees it
// without either right ErrForbidden (an auditor; a member who holds it
// through a team; an owner whose token lacks the scope; an owner of an
// agent a team also holds).
func authorizeAgentSetting(ctx context.Context, tx pgx.Tx, p Principal, id string) (agent, error) {
	if !tenantBound(p) {
		return agent{}, ErrForbidden
	}
	scopes := tenantScopes(p)
	manage := slices.Contains(scopes, authorization.ScopeAgentManage)
	owner := slices.Contains(scopes, scopeOwnedAgentConfigure) && p.service == nil
	if !manage && !owner {
		return agent{}, ErrForbidden
	}
	var org string
	err := tx.QueryRow(ctx, `SELECT id FROM organizations WHERE id=$1 FOR UPDATE`, p.TenantID).Scan(&org)
	if errors.Is(err, pgx.ErrNoRows) {
		return agent{}, ErrAuthentication
	}
	if err != nil {
		return agent{}, err
	}
	scope := scopeOwnedAgentConfigure
	if manage {
		scope = authorization.ScopeAgentManage
	}
	current, err := authorizeTenant(ctx, tx, p, scope)
	if err != nil {
		return agent{}, err
	}
	a, _, err := tenantAgentForUpdate(ctx, tx, p, id)
	if err != nil {
		return agent{}, err
	}
	if authorization.CanAdminister(tenantAccess(p), authorization.Role(current.Role), authorization.ConfigureAgent) {
		return a, nil
	}
	if owner {
		var owns bool
		if err = tx.QueryRow(ctx, "SELECT "+ownedByCaller+" FROM agents a WHERE a.tenant_id=$1 AND a.id=$3", p.TenantID, p.ID, id).Scan(&owns); err != nil {
			return agent{}, err
		}
		if owns {
			return a, nil
		}
	}
	perms, err := effectiveAgentPermissions(ctx, tx, p.TenantID, p.ID, id)
	if err != nil {
		return agent{}, err
	}
	if canSeeTenantAgent(p, current.Role, perms) {
		return agent{}, ErrForbidden
	}
	return agent{}, ErrNotFound
}
