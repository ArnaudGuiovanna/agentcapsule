package controlplane

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
)

// The manager area (ADR 027): a person named in an applied policy's
// manager_ids manages that policy's active allowed teams, for the
// application whose token they hold. Three scopes of that token reach the
// views and the two actions below, and nothing else: no existing route
// names them, and every route here refuses any other credential. A fourth,
// managed-agent:manage, reaches the mutations of the agents a manager
// creates and configures (ADR 028 §8, managed_agents.go).
const (
	scopeManagedTeamRead     = "managed-team:read"
	scopeManagedMemberRead   = "managed-member:read"
	scopeManagedMemberManage = "managed-member:manage"
	scopeManagedAgentManage  = "managed-agent:manage"
)

// ManagedTeam is a team the caller manages, and the policies that make
// them its manager.
type ManagedTeam struct {
	Team
	PolicyIDs []string `json:"policy_ids"`
}

// ManagedMember is an activation of the application in a managed team:
// who the member is, never what they asked their agents.
type ManagedMember struct {
	ActivationID string `json:"activation_id"`
	PrincipalID  string `json:"principal_id"`
	DisplayName  string `json:"display_name"`
	// Email is the address of the invitation the member accepted, which
	// the identity provider verified at acceptance; empty for an activation
	// created before invitations were recorded on it.
	Email string `json:"email,omitempty"`
	// Status is the member's membership of the organization.
	Status string `json:"status"`
	// Manager says whether an applied policy of the application names the
	// member in manager_ids: a manager cannot act on them.
	Manager    bool              `json:"manager"`
	PolicyID   string            `json:"policy_id"`
	TeamID     string            `json:"team_id"`
	Version    int64             `json:"version"`
	State      string            `json:"state"`
	Reason     string            `json:"reason,omitempty"`
	RetryAfter int               `json:"retry_after_seconds,omitempty"`
	Agents     map[string]string `json:"agents"`
}

// ManagedAgent is an agent of a managed team or of one of its members, with
// the access the team and those members have to it. Since ADR 028, an agent
// the manager area created for the team is one even without an assignment
// (Framed, with its Template), and its settings show.
type ManagedAgent struct {
	ID     string          `json:"id"`
	Name   string          `json:"name"`
	State  string          `json:"state"`
	Access []ManagedAccess `json:"access"`
	// Framed says that this application's manager area created it for a
	// team the caller manages: a manager may assign, withdraw and delete it.
	Framed   bool   `json:"framed"`
	Template string `json:"template,omitempty"`
	// Visible is its flag discoverable; Consent its inbound mode.
	Visible bool   `json:"visible"`
	Consent string `json:"consent"`
}

// ManagedAccess is one active assignment of a managed agent, to the team or
// to a member of it.
type ManagedAccess struct {
	AssignmentID string   `json:"assignment_id"`
	PrincipalID  string   `json:"principal_id,omitempty"`
	TeamID       string   `json:"team_id,omitempty"`
	Permissions  []string `json:"permissions"`
	PolicyID     string   `json:"policy_id,omitempty"`
}

// ManagedTransfer moves a member to another managed team.
type ManagedTransfer struct {
	Version int64  `json:"version"`
	TeamID  string `json:"team_id"`
}

// ManagedDeparture records a member's departure.
type ManagedDeparture struct {
	Version int64 `json:"version"`
}

// managedTransferAnswer is the answer to a manager's transfer: the
// activation without admitted_work, which a manager sees only at a
// departure (review R2 #7). Its field hides the activation's.
type managedTransferAnswer struct {
	Activation
	AdmittedWork *struct{} `json:"admitted_work,omitempty"`
}

// managerRights is what the caller manages through the application, read
// in the request's transaction: never from the token.
type managerRights struct {
	// teams maps each active managed team to the policies, in ID order,
	// that name the caller in manager_ids and the team in allowed_teams.
	teams map[string][]string
	// managers holds every principal an applied policy of the application
	// names in manager_ids.
	managers map[string]bool
	policies map[string]AssignmentPolicy
}

func (r managerRights) manages(team string) bool { return team != "" && len(r.teams[team]) > 0 }

// authorizeManager admits an application token with scope, for the
// application appID, from a person who manages at least one active team
// through it (ADR 027). Any other credential gets ErrForbidden; another
// application's ID ErrNotFound. With lock, the organization's row is taken
// FOR UPDATE first, as the backend's events take it.
func authorizeManager(ctx context.Context, tx pgx.Tx, p Principal, appID, scope string, lock bool) (managerRights, error) {
	var r managerRights
	if p.app == nil || !tenantBound(p) {
		return r, ErrForbidden
	}
	if lock {
		// A token that never carried the scope, or of another application,
		// cannot succeed: refuse it before the organization's exclusive
		// lock, so that it does not queue there (review R2 #6). The checks
		// after the lock stay the authority.
		if !slices.Contains(tenantScopes(p), scope) {
			return r, ErrForbidden
		}
		if p.app.App != appID {
			return r, ErrNotFound
		}
		var id string
		err := tx.QueryRow(ctx, "SELECT id FROM organizations WHERE id=$1 FOR UPDATE", p.TenantID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return r, ErrAuthentication
		}
		if err != nil {
			return r, err
		}
	}
	if _, err := authorizeTenant(ctx, tx, p, scope); err != nil {
		return r, err
	}
	if p.app.App != appID {
		return r, ErrNotFound
	}
	rows, err := tx.Query(ctx, "SELECT id,spec FROM app_policies WHERE tenant_id=$1 AND app_id=$2 AND applied ORDER BY id", p.TenantID, appID)
	if err != nil {
		return r, err
	}
	r.teams, r.managers, r.policies = map[string][]string{}, map[string]bool{}, map[string]AssignmentPolicy{}
	var named []AssignmentPolicy
	for rows.Next() {
		var v AssignmentPolicy
		if err := rows.Scan(&v.ID, &v.PolicySpec); err != nil {
			rows.Close()
			return r, err
		}
		v.Applied = true
		r.policies[v.ID] = v
		for _, id := range v.ManagerIDs {
			r.managers[id] = true
		}
		if slices.Contains(v.ManagerIDs, p.ID) {
			named = append(named, v)
		}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return r, err
	}
	active := map[string]bool{}
	for _, v := range named {
		for _, team := range v.AllowedTeams {
			ok, seen := active[team]
			if !seen {
				t, err := teamByID(ctx, tx, p.TenantID, team)
				if err != nil && !errors.Is(err, ErrNotFound) {
					return r, err
				}
				ok = err == nil && t.Status == "active"
				active[team] = ok
			}
			if ok && !slices.Contains(r.teams[team], v.ID) {
				r.teams[team] = append(r.teams[team], v.ID)
			}
		}
	}
	if len(r.teams) == 0 {
		return r, ErrForbidden
	}
	return r, nil
}

// ListManagedTeams lists the teams the caller manages through the
// application, in ID order.
func (a *Accounts) ListManagedTeams(ctx context.Context, p Principal, appID string) ([]ManagedTeam, error) {
	tx, err := a.store.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	r, err := authorizeManager(ctx, tx, p, appID, scopeManagedTeamRead, false)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(r.teams))
	for id := range r.teams {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	items := make([]ManagedTeam, 0, len(ids))
	for _, id := range ids {
		t, err := teamByID(ctx, tx, p.TenantID, id)
		if err != nil {
			return nil, err
		}
		items = append(items, ManagedTeam{Team: t, PolicyIDs: r.teams[id]})
	}
	return items, commit(ctx, tx)
}

// managedTeam admits a read of a team the caller manages; any other team
// is ErrNotFound.
func managedTeam(ctx context.Context, tx pgx.Tx, p Principal, appID, team, scope string, after string, limit int) (managerRights, error) {
	if limit < 1 || limit > 100 || len(after) > 100 {
		return managerRights{}, ErrInput
	}
	r, err := authorizeManager(ctx, tx, p, appID, scope, false)
	if err != nil {
		return r, err
	}
	if !r.manages(team) {
		return r, ErrNotFound
	}
	return r, nil
}

// managedMemberSelect reads the activations of an application in a team,
// with who their members are. It names no invocation.
const managedMemberSelect = `SELECT v.id,v.app_id,v.policy_id,v.principal_id,coalesce(v.invitation_id,''),coalesce(v.team_id,''),v.version,
        v.disabled OR m.status<>'active' OR p.status<>'active' OR app.status<>'active',p.display_name,m.status,coalesce(i.email,'')
      FROM app_activations v JOIN memberships m ON m.principal_id=v.principal_id JOIN principals p ON p.id=v.principal_id
      JOIN principals app ON app.id=v.app_id
      LEFT JOIN app_invitations i ON (i.tenant_id,i.app_id,i.id)=(v.tenant_id,v.app_id,v.invitation_id)
      WHERE v.tenant_id=$1 AND v.app_id=$2 AND v.team_id=$3`

// ListManagedMembers lists a page of the application's activations in a
// managed team, in ID order, after the ID after, at most limit (1 to 100).
func (a *Accounts) ListManagedMembers(ctx context.Context, p Principal, appID, team, after string, limit int) ([]ManagedMember, error) {
	tx, err := a.store.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	r, err := managedTeam(ctx, tx, p, appID, team, scopeManagedMemberRead, after, limit)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, managedMemberSelect+` AND v.id>$4 ORDER BY v.id LIMIT $5`, p.TenantID, appID, team, after, limit)
	if err != nil {
		return nil, err
	}
	var activations []Activation
	items := []ManagedMember{}
	for rows.Next() {
		var v Activation
		var m ManagedMember
		if err := rows.Scan(&v.ID, &v.ApplicationID, &v.PolicyID, &v.PrincipalID, &v.InvitationID, &v.TeamID, &v.Version, &v.Disabled, &m.DisplayName, &m.Status, &m.Email); err != nil {
			rows.Close()
			return nil, err
		}
		activations, items = append(activations, v), append(items, m)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for i, v := range activations {
		pol, ok := r.policies[v.PolicyID]
		if !ok {
			if pol, err = readPolicy(ctx, tx, p.TenantID, v.PolicyID); err != nil {
				return nil, err
			}
		}
		if err = activationState(ctx, tx, p.TenantID, &v, pol); err != nil {
			return nil, err
		}
		m := &items[i]
		m.ActivationID, m.PrincipalID, m.PolicyID, m.TeamID, m.Version = v.ID, v.PrincipalID, v.PolicyID, v.TeamID, v.Version
		m.State, m.Reason, m.RetryAfter, m.Agents = v.State, v.Reason, v.RetryAfter, v.Agents
		m.Manager = r.managers[v.PrincipalID]
	}
	return items, commit(ctx, tx)
}

// teamPrincipals are the members of the application's activations in team.
func teamPrincipals(ctx context.Context, tx pgx.Tx, tenant, appID, team string) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT principal_id FROM app_activations WHERE tenant_id=$1 AND app_id=$2 AND team_id=$3 ORDER BY principal_id`, tenant, appID, team)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ListManagedAgents lists a page of the agents of a managed team and of its
// members, in ID order, with the access the team and those members have:
// an assignment to anyone else is not shown.
func (a *Accounts) ListManagedAgents(ctx context.Context, p Principal, appID, team, after string, limit int) ([]ManagedAgent, error) {
	tx, err := a.store.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	r, err := managedTeam(ctx, tx, p, appID, team, scopeManagedTeamRead, after, limit)
	if err != nil {
		return nil, err
	}
	members, err := teamPrincipals(ctx, tx, p.TenantID, appID, team)
	if err != nil {
		return nil, err
	}
	const granted = `s.tenant_id=$1 AND s.status='active' AND (s.team_id=$2 OR s.principal_id=ANY($3))`
	rows, err := tx.Query(ctx, "SELECT "+tenantAgentColumns+", '{}'::text[]"+agentViewFrom+
		`WHERE a.tenant_id=$1 AND a.kind='agent' AND a.phase<>'DELETED' AND a.id>$4 AND (EXISTS(
          SELECT 1 FROM agent_assignments s WHERE s.agent_id=a.id AND `+granted+`) OR EXISTS(
          SELECT 1 FROM managed_agent_frames f WHERE f.agent_id=a.id AND f.tenant_id=$1 AND f.app_id=$6 AND f.team_id=$2)) ORDER BY a.id LIMIT $5`,
		p.TenantID, team, members, after, limit, appID)
	if err != nil {
		return nil, err
	}
	items := []ManagedAgent{}
	index := map[string]int{}
	var ids []string
	for rows.Next() {
		v, err := scanTenantAgent(rows, nil)
		if err != nil {
			rows.Close()
			return nil, err
		}
		index[v.ID] = len(items)
		ids = append(ids, v.ID)
		items = append(items, ManagedAgent{ID: v.ID, Name: v.Name, State: v.State, Access: []ManagedAccess{}})
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	// Each agent's settings, and its frame when this application's manager
	// area created it for a team the caller manages.
	rows, err = tx.Query(ctx, `SELECT a.id,a.discoverable,a.inbound_mode,coalesce(f.team_id,''),coalesce(t.template_name||'@'||t.revision,'')
      FROM agents a LEFT JOIN managed_agent_frames f ON f.agent_id=a.id AND f.app_id=$2 LEFT JOIN app_template_approvals t ON t.id=f.approval_id
      WHERE a.tenant_id=$1 AND a.id=ANY($3)`, p.TenantID, appID, ids)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var agent, frame, template string
		var visible bool
		var consent string
		if err := rows.Scan(&agent, &visible, &consent, &frame, &template); err != nil {
			rows.Close()
			return nil, err
		}
		item := &items[index[agent]]
		item.Visible, item.Consent = visible, consent
		if r.manages(frame) {
			item.Framed, item.Template = true, template
		}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT s.agent_id,s.id,coalesce(s.principal_id,''),coalesce(s.team_id,''),s.permissions,coalesce(s.policy_id,'')
      FROM agent_assignments s WHERE `+granted+` AND s.agent_id=ANY($4) ORDER BY s.agent_id,s.id`, p.TenantID, team, members, ids)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var agent string
		var v ManagedAccess
		if err := rows.Scan(&agent, &v.AssignmentID, &v.PrincipalID, &v.TeamID, &v.Permissions, &v.PolicyID); err != nil {
			rows.Close()
			return nil, err
		}
		item := &items[index[agent]]
		item.Access = append(item.Access, v)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return items, commit(ctx, tx)
}

// TransferMember moves a member of a managed team to another one (ADR 027).
func (a *Accounts) TransferMember(ctx context.Context, p Principal, appID, id, key string, in ManagedTransfer) (APIReceipt, error) {
	if in.Version < 1 || !validOrganizationText(in.TeamID, 100) {
		return APIReceipt{}, ErrInput
	}
	return a.managedEvent(ctx, p, appID, id, key, "activation.transfer/"+id, in, MemberEvent{Version: in.Version, TeamID: in.TeamID}, "application.member_transferred")
}

// DisableMember records the departure of a member of a managed team, as the
// backend's departure event does (ADR 027).
func (a *Accounts) DisableMember(ctx context.Context, p Principal, appID, id, key string, in ManagedDeparture) (APIReceipt, error) {
	if in.Version < 1 {
		return APIReceipt{}, ErrInput
	}
	return a.managedEvent(ctx, p, appID, id, key, "activation.disable/"+id, in, MemberEvent{Version: in.Version, Disabled: true}, "application.member_disabled")
}

// managedEvent is a manager's event on an activation of the application.
// The caller's rights are checked before the receipt: they still manage a
// team through the application, and the activation is the application's.
// A new event also needs the member in a managed team, not the caller nor a
// manager, and a transfer's destination managed and not the member's current
// team: a replay of the caller's own receipt answers after the member moved
// or left. An event with a new key once the member left the managed teams,
// the same one included, answers ErrNotFound (review R2 #12).
func (a *Accounts) managedEvent(ctx context.Context, p Principal, appID, id, key, operation string, input any, in MemberEvent, action string) (APIReceipt, error) {
	tx, err := a.store.begin(ctx)
	if err != nil {
		return APIReceipt{}, err
	}
	defer rollback(tx)
	r, err := authorizeManager(ctx, tx, p, appID, scopeManagedMemberManage, true)
	if err != nil {
		return APIReceipt{}, err
	}
	v, err := readActivation(ctx, tx, p.TenantID, appID, id)
	if err != nil {
		return APIReceipt{}, err
	}
	out, err := a.withTenantReceipt(ctx, tx, p, operation, key, input, func() (int, any, error) {
		pol, ok := r.policies[v.PolicyID]
		if !ok || !r.manages(v.TeamID) {
			return 0, nil, ErrNotFound
		}
		if v.PrincipalID == p.ID || r.managers[v.PrincipalID] {
			return 0, nil, ErrForbidden
		}
		if !in.Disabled && !r.manages(in.TeamID) {
			return 0, nil, ErrForbidden
		}
		if !in.Disabled && in.TeamID == v.TeamID && in.Version > v.Version {
			return 0, nil, ErrTransition
		}
		return a.memberEvent(ctx, tx, p, appID, v, pol, in, action, !in.Disabled)
	})
	if err != nil {
		return APIReceipt{}, err
	}
	return a.store.settled(ctx, out, commit(ctx, tx))
}
