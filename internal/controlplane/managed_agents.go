package controlplane

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/authoritylog"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/authorization"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane/assignments"
	"github.com/jackc/pgx/v5"
)

// Agents managed from an application (ADR 028 §7, §8): administrators
// approve template revisions per application, and the application's
// managers create agents from them for the teams they manage, give them to
// a member or to the team, take them back, delete them, and set the name,
// consent and visibility of the agents of their teams. A manager chooses no
// resource, corpus or model: only the template, a name and an assignee.

// ErrApprovalCap refuses a creation past an approval's max_agents.
var ErrApprovalCap = errors.New("the approval's agents are at its cap")

// managedPermissions are what a manager gives: the agent's metadata, its
// invocation and its content, in NormalizedPermissions' order.
var managedPermissions = []string{"invoke", "read_content", "read_metadata"}

// TemplateApprovalInput approves template revision name@revision for an
// application's managers, at most MaxAgents agents at once when set.
type TemplateApprovalInput struct {
	Template  string `json:"template"`
	MaxAgents *int   `json:"max_agents"`
}

// TemplateApproval is a template revision an application's managers may
// create agents from, and how many agents they hold from it: those created
// and not deleted yet (a deletion counts until it completes).
type TemplateApproval struct {
	ID            string     `json:"id"`
	ApplicationID string     `json:"application_id"`
	Template      string     `json:"template"`
	MaxAgents     *int       `json:"max_agents"`
	Agents        int        `json:"agents"`
	Status        string     `json:"status"`
	CreatedAt     time.Time  `json:"created_at"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
}

// ManagerTemplate is an active approval as a manager chooses it: what the
// revision pins, its cap and the agents held from it.
type ManagerTemplate struct {
	ApprovalID   string          `json:"approval_id"`
	Template     string          `json:"template"`
	Resources    AgentResources  `json:"resources"`
	Corpora      []CorpusBinding `json:"corpora"`
	LLMProfile   string          `json:"llm_profile,omitempty"`
	Capabilities []string        `json:"capabilities"`
	MaxAgents    *int            `json:"max_agents"`
	Agents       int             `json:"agents"`
}

// ManagedAssignee is who gets an agent a manager creates or assigns: one
// member of the agent's team, or the whole team.
type ManagedAssignee struct {
	PrincipalID string `json:"principal_id,omitempty"`
	Team        *bool  `json:"team,omitempty"`
}

func (a ManagedAssignee) valid() bool {
	if a.Team != nil {
		return *a.Team && a.PrincipalID == ""
	}
	return validOrganizationText(a.PrincipalID, 100)
}

// ManagedAgentInput is a manager's creation: an approved revision, a name
// under the name rule and an assignee.
type ManagedAgentInput struct {
	Template string          `json:"template"`
	Name     string          `json:"name"`
	Assignee ManagedAssignee `json:"assignee"`
}

// ManagedAgentOperation is a manager's creation or deletion, recorded: the
// manager follows the agent with GetManagedAgent.
type ManagedAgentOperation struct {
	AgentID      string `json:"agent_id"`
	AssignmentID string `json:"assignment_id,omitempty"`
	Status       string `json:"status"`
}

// ManagedWithdrawal is a manager's withdrawal: the assignments revoked.
type ManagedWithdrawal struct {
	AgentID string   `json:"agent_id"`
	Revoked []string `json:"revoked"`
}

// auditManagerAction adds an event of the application's audit, the caller
// as actor. Unlike auditApplication it bumps nothing: the routes that
// change who may do what bump the policy version themselves.
func auditManagerAction(ctx context.Context, tx pgx.Tx, p Principal, target, action string) error {
	_, err := tx.Exec(ctx, "INSERT INTO application_audit(id,tenant_id,actor,target,action) VALUES($1,$2,$3,$4,$5)", newID("audit"), p.TenantID, p.ID, target, action)
	return err
}

// framedAgents counts the agents framed by an approval and not deleted.
const framedAgents = `(SELECT count(*) FROM managed_agent_frames f JOIN agents a ON a.id=f.agent_id WHERE f.approval_id=t.id AND a.phase<>'DELETED')`

const approvalColumns = `t.id,t.app_id,t.template_name||'@'||t.revision,t.max_agents,` + framedAgents + `,
    CASE WHEN t.revoked_at IS NULL THEN 'active' ELSE 'revoked' END,t.created_at,t.revoked_at FROM app_template_approvals t`

func scanApproval(row pgx.Row) (TemplateApproval, error) {
	var v TemplateApproval
	err := row.Scan(&v.ID, &v.ApplicationID, &v.Template, &v.MaxAgents, &v.Agents, &v.Status, &v.CreatedAt, &v.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return v, err
}

func readApproval(ctx context.Context, tx pgx.Tx, tenant, appID, id string) (TemplateApproval, error) {
	return scanApproval(tx.QueryRow(ctx, "SELECT "+approvalColumns+" WHERE t.tenant_id=$1 AND t.app_id=$2 AND t.id=$3", tenant, appID, id))
}

// authorizeApprovals admits owners and administrators with agent:assign,
// the right of an assignment policy, from a person's credential: a
// technical account gets ErrForbidden, as for applications. With lock, the
// organization's row is taken FOR UPDATE first.
func authorizeApprovals(ctx context.Context, tx pgx.Tx, p Principal, lock bool) error {
	if p.service != nil {
		return ErrForbidden
	}
	if lock {
		_, err := authorizeTenantAdminMutation(ctx, tx, p, authorization.ManageAssignments)
		return err
	}
	current, err := authorizeTenant(ctx, tx, p, authorization.ScopeAgentAssign)
	if err != nil {
		return err
	}
	if !authorization.CanAdminister(tenantAccess(p), authorization.Role(current.Role), authorization.ManageAssignments) {
		return ErrForbidden
	}
	return nil
}

// ApproveApplicationTemplate lets the managers of application appID create
// agents from one pinned template revision of the organization (ADR 028
// §7). Approving the revision approves what it pins. A revoked application,
// or a revision already approved for it and not revoked, answers
// ErrTransition; whether the organization can still serve the revision is
// checked at each creation.
func (a *Accounts) ApproveApplicationTemplate(ctx context.Context, p Principal, appID, key string, in TemplateApprovalInput) (APIReceipt, error) {
	name, rev, err := templateRef(in.Template)
	if err != nil || len(in.Template) > 112 || !validOrganizationText(appID, 100) || in.MaxAgents != nil && (*in.MaxAgents < 1 || *in.MaxAgents > 100000) {
		return APIReceipt{}, ErrInput
	}
	tx, err := a.store.begin(ctx)
	if err != nil {
		return APIReceipt{}, err
	}
	defer rollback(tx)
	if err = authorizeApprovals(ctx, tx, p, true); err != nil {
		return APIReceipt{}, err
	}
	out, err := a.withTenantReceipt(ctx, tx, p, "template-approval.create/"+appID, key, in, func() (int, any, error) {
		app, err := readApp(ctx, tx, p.TenantID, appID)
		if err != nil {
			return 0, nil, err
		}
		if _, err = readTemplate(ctx, tx, p.TenantID, name, rev); err != nil {
			return 0, nil, err
		}
		if app.Status != "active" {
			return 0, nil, ErrTransition
		}
		id := newID("tpa")
		tag, err := tx.Exec(ctx, `INSERT INTO app_template_approvals(id,tenant_id,app_id,template_name,revision,max_agents,created_by)
            VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (tenant_id,app_id,template_name,revision) WHERE revoked_at IS NULL DO NOTHING`,
			id, p.TenantID, appID, name, rev, in.MaxAgents, p.ID)
		if err != nil {
			return 0, nil, err
		}
		if tag.RowsAffected() != 1 {
			return 0, nil, ErrTransition
		}
		if err = auditManagerAction(ctx, tx, p, id, "application.template_approved"); err != nil {
			return 0, nil, err
		}
		v, err := readApproval(ctx, tx, p.TenantID, appID, id)
		return 201, v, err
	})
	if err != nil {
		return APIReceipt{}, err
	}
	return out, commit(ctx, tx)
}

// ListTemplateApprovals lists a page of an application's approvals, active
// and revoked, in ID order, after the ID after, at most limit (1 to 100).
func (a *Accounts) ListTemplateApprovals(ctx context.Context, p Principal, appID, after string, limit int) ([]TemplateApproval, error) {
	if limit < 1 || limit > 100 || len(after) > 100 || !validOrganizationText(appID, 100) {
		return nil, ErrInput
	}
	tx, err := a.store.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	if err = authorizeApprovals(ctx, tx, p, false); err != nil {
		return nil, err
	}
	if _, err = readApp(ctx, tx, p.TenantID, appID); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, "SELECT "+approvalColumns+" WHERE t.tenant_id=$1 AND t.app_id=$2 AND t.id>$3 ORDER BY t.id LIMIT $4", p.TenantID, appID, after, limit)
	if err != nil {
		return nil, err
	}
	items := []TemplateApproval{}
	for rows.Next() {
		v, err := scanApproval(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, v)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return items, commit(ctx, tx)
}

// RevokeTemplateApproval ends an approval: the managers create no more
// agents from it; those they created keep their frame. An approval already
// revoked answers unchanged, without an event.
func (a *Accounts) RevokeTemplateApproval(ctx context.Context, p Principal, appID, id, key string) (APIReceipt, error) {
	if !validOrganizationText(appID, 100) || !validOrganizationText(id, 100) {
		return APIReceipt{}, ErrInput
	}
	tx, err := a.store.begin(ctx)
	if err != nil {
		return APIReceipt{}, err
	}
	defer rollback(tx)
	if err = authorizeApprovals(ctx, tx, p, true); err != nil {
		return APIReceipt{}, err
	}
	in := struct {
		ApplicationID string `json:"application_id"`
		ApprovalID    string `json:"approval_id"`
	}{appID, id}
	out, err := a.withTenantReceipt(ctx, tx, p, "template-approval.revoke/"+id, key, in, func() (int, any, error) {
		tag, err := tx.Exec(ctx, `UPDATE app_template_approvals SET revoked_at=clock_timestamp(),revoked_by=$4
            WHERE tenant_id=$1 AND app_id=$2 AND id=$3 AND revoked_at IS NULL`, p.TenantID, appID, id, p.ID)
		if err != nil {
			return 0, nil, err
		}
		if tag.RowsAffected() == 1 {
			if err = auditManagerAction(ctx, tx, p, id, "application.template_approval_revoked"); err != nil {
				return 0, nil, err
			}
		}
		v, err := readApproval(ctx, tx, p.TenantID, appID, id)
		return 200, v, err
	})
	if err != nil {
		return APIReceipt{}, err
	}
	return out, commit(ctx, tx)
}

// ListManagerTemplates lists the application's active approvals to a
// manager, by template name then revision, with what each revision pins.
func (a *Accounts) ListManagerTemplates(ctx context.Context, p Principal, appID string) ([]ManagerTemplate, error) {
	tx, err := a.store.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	if _, err = authorizeManager(ctx, tx, p, appID, scopeManagedTeamRead, false); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT t.id,t.template_name||'@'||t.revision,r.spec,t.max_agents,`+framedAgents+`
        FROM app_template_approvals t JOIN agent_template_revisions r ON (r.tenant_id,r.name,r.revision)=(t.tenant_id,t.template_name,t.revision)
        WHERE t.tenant_id=$1 AND t.app_id=$2 AND t.revoked_at IS NULL ORDER BY t.template_name,t.revision`, p.TenantID, appID)
	if err != nil {
		return nil, err
	}
	items := []ManagerTemplate{}
	for rows.Next() {
		var v ManagerTemplate
		var spec TemplateSpec
		if err = rows.Scan(&v.ApprovalID, &v.Template, &spec, &v.MaxAgents, &v.Agents); err != nil {
			rows.Close()
			return nil, err
		}
		v.Resources, v.Corpora, v.LLMProfile, v.Capabilities = spec.Resources, spec.Corpora, spec.LLMProfile, spec.Capabilities
		if v.Corpora == nil {
			v.Corpora = []CorpusBinding{}
		}
		items = append(items, v)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return items, commit(ctx, tx)
}

// managedFrame is the frame of an agent the manager area created, by this
// application, for a team the caller manages.
type managedFrame struct {
	Team, Approval, Template string
}

// managedView is how one agent stands toward the caller's managed teams
// (ADR 028 §8), read in the request's transaction.
type managedView struct {
	// visible: the agent is in the manager's view: not deleted, of kind
	// agent, and framed for a managed team or held through an active
	// assignment by such a team or by a member of it.
	visible bool
	// frame is set when this application's manager area created it for a
	// team the caller manages.
	frame *managedFrame
	// outside: someone outside the managed teams holds it, through an
	// active assignment to another team or to a person who is no member of
	// a managed team.
	outside bool
	// inTeam are its active assignments to its frame's team or to a member
	// of that team.
	inTeam []string
	// teams and members are the managed teams and, for each member of one
	// of them (an activation of the application), that team.
	teams   []string
	members map[string]string
}

// managedTeamIDs are the teams the caller manages, in ID order.
func (r managerRights) teamIDs() []string {
	ids := make([]string, 0, len(r.teams))
	for id := range r.teams {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// readManagedView reads how agent id, whose phase and kind the caller read,
// stands toward the caller's managed teams.
func readManagedView(ctx context.Context, tx pgx.Tx, p Principal, r managerRights, appID, id, phase, kind string) (managedView, error) {
	v := managedView{teams: r.teamIDs(), members: map[string]string{}}
	rows, err := tx.Query(ctx, `SELECT principal_id,team_id FROM app_activations WHERE tenant_id=$1 AND app_id=$2 AND team_id=ANY($3)`, p.TenantID, appID, v.teams)
	if err != nil {
		return v, err
	}
	for rows.Next() {
		var principal, team string
		if err = rows.Scan(&principal, &team); err != nil {
			rows.Close()
			return v, err
		}
		v.members[principal] = team
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return v, err
	}
	var f managedFrame
	err = tx.QueryRow(ctx, `SELECT f.team_id,f.approval_id,t.template_name||'@'||t.revision FROM managed_agent_frames f
        JOIN app_template_approvals t ON t.id=f.approval_id WHERE f.tenant_id=$1 AND f.agent_id=$2 AND f.app_id=$3`, p.TenantID, id, appID).
		Scan(&f.Team, &f.Approval, &f.Template)
	switch {
	case err == nil && r.manages(f.Team):
		v.frame = &f
	case err != nil && !errors.Is(err, pgx.ErrNoRows):
		return v, err
	}
	rows, err = tx.Query(ctx, `SELECT id,coalesce(principal_id,''),coalesce(team_id,'') FROM agent_assignments
        WHERE tenant_id=$1 AND agent_id=$2 AND status='active' ORDER BY id`, p.TenantID, id)
	if err != nil {
		return v, err
	}
	held := false
	for rows.Next() {
		var assignment, principal, team string
		if err = rows.Scan(&assignment, &principal, &team); err != nil {
			rows.Close()
			return v, err
		}
		inside := team != "" && r.manages(team) || principal != "" && v.members[principal] != ""
		held = held || inside
		v.outside = v.outside || !inside
		if v.frame != nil && (team == v.frame.Team || principal != "" && v.members[principal] == v.frame.Team) {
			v.inTeam = append(v.inTeam, assignment)
		}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return v, err
	}
	v.visible = phase != "DELETED" && kind == "agent" && (v.frame != nil || held)
	return v, nil
}

// readManagedAgent is agent id as a manager sees it: name, state, its
// access in the managed teams, its frame and its settings. Never content.
func readManagedAgent(ctx context.Context, tx pgx.Tx, p Principal, id string, v managedView) (ManagedAgent, error) {
	t, err := scanTenantAgent(tx.QueryRow(ctx, "SELECT "+tenantAgentColumns+", '{}'::text[]"+agentViewFrom+"WHERE a.tenant_id=$1 AND a.id=$2", p.TenantID, id), nil)
	if err != nil {
		return ManagedAgent{}, err
	}
	m := ManagedAgent{ID: t.ID, Name: t.Name, State: t.State, Access: []ManagedAccess{}, Framed: v.frame != nil}
	if v.frame != nil {
		m.Template = v.frame.Template
	}
	if err = tx.QueryRow(ctx, "SELECT discoverable,inbound_mode FROM agents WHERE id=$1", id).Scan(&m.Visible, &m.Consent); err != nil {
		return ManagedAgent{}, err
	}
	members := make([]string, 0, len(v.members))
	for principal := range v.members {
		members = append(members, principal)
	}
	rows, err := tx.Query(ctx, `SELECT id,coalesce(principal_id,''),coalesce(team_id,''),permissions,coalesce(policy_id,'') FROM agent_assignments
        WHERE tenant_id=$1 AND agent_id=$2 AND status='active' AND (team_id=ANY($3) OR principal_id=ANY($4)) ORDER BY id`, p.TenantID, id, v.teams, members)
	if err != nil {
		return ManagedAgent{}, err
	}
	for rows.Next() {
		var a ManagedAccess
		if err = rows.Scan(&a.AssignmentID, &a.PrincipalID, &a.TeamID, &a.Permissions, &a.PolicyID); err != nil {
			rows.Close()
			return ManagedAgent{}, err
		}
		m.Access = append(m.Access, a)
	}
	rows.Close()
	return m, rows.Err()
}

// GetManagedAgent answers one agent of the manager's view; any other agent,
// a deleted one included, is ErrNotFound.
func (c *AgentCatalog) GetManagedAgent(ctx context.Context, p Principal, appID, id string) (ManagedAgent, error) {
	if !validOrganizationText(id, 100) {
		return ManagedAgent{}, ErrInput
	}
	tx, err := c.accounts.store.begin(ctx)
	if err != nil {
		return ManagedAgent{}, err
	}
	defer rollback(tx)
	r, err := authorizeManager(ctx, tx, p, appID, scopeManagedTeamRead, false)
	if err != nil {
		return ManagedAgent{}, err
	}
	var phase, kind string
	err = tx.QueryRow(ctx, "SELECT phase,kind FROM agents WHERE tenant_id=$1 AND id=$2", p.TenantID, id).Scan(&phase, &kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return ManagedAgent{}, ErrNotFound
	}
	if err != nil {
		return ManagedAgent{}, err
	}
	v, err := readManagedView(ctx, tx, p, r, appID, id, phase, kind)
	if err != nil {
		return ManagedAgent{}, err
	}
	if !v.visible {
		return ManagedAgent{}, ErrNotFound
	}
	m, err := readManagedAgent(ctx, tx, p, id, v)
	if err != nil {
		return ManagedAgent{}, err
	}
	return m, commit(ctx, tx)
}

// managedAssignee checks a manager's assignee for team: the team, or one of
// its members (an activation of the application whose current team it is,
// not disabled, with an active agent_user membership) who is neither the
// caller nor a manager of the application (decision 7).
func managedAssignee(ctx context.Context, tx pgx.Tx, p Principal, r managerRights, appID, team string, in ManagedAssignee) (assignments.Input, error) {
	if in.Team != nil {
		return assignments.Input{TeamID: team, Permissions: managedPermissions}, nil
	}
	if in.PrincipalID == p.ID || r.managers[in.PrincipalID] {
		return assignments.Input{}, ErrForbidden
	}
	var member bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM app_activations v JOIN memberships m ON (m.tenant_id,m.principal_id)=(v.tenant_id,v.principal_id)
        JOIN principals pr ON (pr.tenant_id,pr.id)=(v.tenant_id,v.principal_id)
        WHERE v.tenant_id=$1 AND v.app_id=$2 AND v.team_id=$3 AND v.principal_id=$4 AND NOT v.disabled
          AND m.status='active' AND m.role='agent_user' AND pr.status='active')`, p.TenantID, appID, team, in.PrincipalID).Scan(&member)
	if err != nil {
		return assignments.Input{}, err
	}
	if !member {
		return assignments.Input{}, ErrForbidden
	}
	return assignments.Input{PrincipalID: in.PrincipalID, Permissions: managedPermissions}, nil
}

// managedShortfall is a creation's refusal by capacity (ADR 028 §8): the
// organization's quotas answer as POST /v1/agents does, an agent alone
// needing more vCPUs or RAM than the organization's quotas included; only
// the host's own shortfalls answer as a deployment plan.
func managedShortfall(plan DeploymentPlan) error {
	for _, v := range plan.Checks {
		if v.Available == nil || *v.Available >= v.Required {
			continue
		}
		switch v.Resource {
		case "agent_vcpus":
			return &OrganizationQuotaError{Quota: "max_vcpus"}
		case "agent_memory_mib":
			return &OrganizationQuotaError{Quota: "max_memory_mib"}
		case "max_agents", "max_storage_mib", "max_active_vms", "max_vcpus", "max_memory_mib":
			return &OrganizationQuotaError{Quota: v.Resource}
		}
		e := DeploymentShortfall(v)
		return &e
	}
	return nil
}

// CreateManagedAgent creates, for team, one agent of an approved template
// revision through the deployment path (ADR 028 §8): asleep, visible, with
// manual consent, named as asked, with the revision's resources, corpora,
// capabilities and model grant. In the same transaction, its frame and its
// assignment to the assignee. The organization's row is locked first, then
// the host and the organization's quota (ADR 021), so that concurrent
// creations never exceed a quota or an approval's cap.
func (c *AgentCatalog) CreateManagedAgent(ctx context.Context, p Principal, appID, team, key string, in ManagedAgentInput) (APIReceipt, error) {
	name, rev, err := templateRef(in.Template)
	if err != nil || len(in.Template) > 112 || !validName(in.Name) || !in.Assignee.valid() || !validOrganizationText(team, 100) {
		return APIReceipt{}, ErrInput
	}
	tx, err := c.accounts.store.begin(ctx)
	if err != nil {
		return APIReceipt{}, err
	}
	defer rollback(tx)
	r, err := authorizeManager(ctx, tx, p, appID, scopeManagedAgentManage, true)
	if err != nil {
		return APIReceipt{}, err
	}
	out, err := c.accounts.withTenantReceipt(ctx, tx, p, "managed-agent.create/"+appID+"/"+team, key, in, func() (int, any, error) {
		if !r.manages(team) {
			return 0, nil, ErrNotFound
		}
		var approval string
		var limit *int
		err := tx.QueryRow(ctx, `SELECT id,max_agents FROM app_template_approvals
            WHERE tenant_id=$1 AND app_id=$2 AND template_name=$3 AND revision=$4 AND revoked_at IS NULL`, p.TenantID, appID, name, rev).Scan(&approval, &limit)
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, nil, ErrForbidden
		}
		if err != nil {
			return 0, nil, err
		}
		assignee, err := managedAssignee(ctx, tx, p, r, appID, team, in.Assignee)
		if err != nil {
			return 0, nil, err
		}
		plan := reservationPlan{DeploymentRequest: DeploymentRequest{Template: in.Template, Count: 1}, host: c.host}
		if plan.spec, err = readTemplate(ctx, tx, p.TenantID, name, rev); err != nil {
			return 0, nil, err
		}
		plan.Resources = &plan.spec.Resources
		// What the organization can still serve: a disabled model alias is
		// a conflict, never 404, which means a team outside the view.
		if plan.release, err = validateTemplate(ctx, tx, p.TenantID, c.host, plan.spec); err != nil {
			if errors.Is(err, ErrNotFound) {
				err = ErrTransition
			}
			return 0, nil, err
		}
		if limit != nil {
			var held int
			if err = tx.QueryRow(ctx, `SELECT count(*) FROM managed_agent_frames f JOIN agents a ON a.id=f.agent_id
                WHERE f.approval_id=$1 AND a.phase<>'DELETED'`, approval).Scan(&held); err != nil {
				return 0, nil, err
			}
			if held >= *limit {
				return 0, nil, ErrApprovalCap
			}
		}
		status, err := planCapacity(ctx, tx, p.TenantID, c.host, plan.DeploymentRequest)
		if err != nil {
			return 0, nil, err
		}
		if err = managedShortfall(status); err != nil {
			return 0, nil, err
		}
		ids, err := plan.reserveAgents(ctx, tx, p)
		if err != nil {
			return 0, nil, err
		}
		id := ids[0]
		if _, err = tx.Exec(ctx, "UPDATE agent_specs SET name=$2 WHERE agent_id=$1", id, in.Name); err != nil {
			return 0, nil, err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO managed_agent_frames(agent_id,tenant_id,app_id,team_id,approval_id,created_by) VALUES($1,$2,$3,$4,$5,$6)`,
			id, p.TenantID, appID, team, approval, p.ID); err != nil {
			return 0, nil, err
		}
		subject := assignments.Subject{Tenant: p.TenantID, Agent: id, Actor: p.ID}
		s, err := subject.CreateAssignment(ctx, tx, "PROVISIONING", assignee)
		if err != nil {
			return 0, nil, err
		}
		if err = auditManagerAction(ctx, tx, p, id, "application.agent_created"); err != nil {
			return 0, nil, err
		}
		return 202, ManagedAgentOperation{AgentID: id, AssignmentID: s.ID, Status: "PENDING"}, nil
	})
	if err != nil {
		return APIReceipt{}, err
	}
	return out, commit(ctx, tx)
}

// managedMutation runs a manager's mutation of agent id: the caller's
// rights with managed-agent:manage and the organization's row first, then
// the agent's row, then the receipt, then fn with the agent's view, which
// answers ErrNotFound itself for an agent outside the view.
func (c *AgentCatalog) managedMutation(ctx context.Context, p Principal, appID, id, key, operation string, input any,
	fn func(tx pgx.Tx, r managerRights, a agent, host string, v managedView) (int, any, error)) (APIReceipt, error) {
	if !validOrganizationText(id, 100) {
		return APIReceipt{}, ErrInput
	}
	tx, err := c.accounts.store.begin(ctx)
	if err != nil {
		return APIReceipt{}, err
	}
	defer rollback(tx)
	r, err := authorizeManager(ctx, tx, p, appID, scopeManagedAgentManage, true)
	if err != nil {
		return APIReceipt{}, err
	}
	a, host, err := tenantAgentForUpdate(ctx, tx, p, id)
	if err != nil {
		return APIReceipt{}, err
	}
	out, err := c.accounts.withTenantReceipt(ctx, tx, p, operation+"/"+appID+"/"+id, key, input, func() (int, any, error) {
		v, err := readManagedView(ctx, tx, p, r, appID, id, a.Phase, a.Kind)
		if err != nil {
			return 0, nil, err
		}
		if !v.visible {
			return 0, nil, ErrNotFound
		}
		return fn(tx, r, a, host, v)
	})
	if err != nil {
		return APIReceipt{}, err
	}
	return c.accounts.store.settled(ctx, out, commit(ctx, tx))
}

// AssignManagedAgent gives a framed agent without an assignee in its team
// to one member of the team or to the team.
func (c *AgentCatalog) AssignManagedAgent(ctx context.Context, p Principal, appID, id, key string, in ManagedAssignee) (APIReceipt, error) {
	if !in.valid() {
		return APIReceipt{}, ErrInput
	}
	return c.managedMutation(ctx, p, appID, id, key, "managed-agent.assign", in, func(tx pgx.Tx, r managerRights, a agent, _ string, v managedView) (int, any, error) {
		if v.frame == nil {
			return 0, nil, ErrForbidden
		}
		input, err := managedAssignee(ctx, tx, p, r, appID, v.frame.Team, in)
		if err != nil {
			return 0, nil, err
		}
		if a.Phase != "LIVE" {
			return 0, nil, ErrUnavailable
		}
		if len(v.inTeam) > 0 {
			return 0, nil, ErrTransition
		}
		s, err := assignments.Subject{Tenant: p.TenantID, Agent: id, Actor: p.ID}.CreateAssignment(ctx, tx, a.Phase, input)
		if err != nil {
			return 0, nil, err
		}
		return 201, s, auditManagerAction(ctx, tx, p, id, "application.agent_assigned")
	})
}

// WithdrawManagedAgent revokes every active assignment of a framed agent to
// its team or to a member of it, on the assignment revocation path (ADR
// 002). The agent stays in the team, unassigned, counted in the quotas.
func (c *AgentCatalog) WithdrawManagedAgent(ctx context.Context, p Principal, appID, id, key string) (APIReceipt, error) {
	return c.managedMutation(ctx, p, appID, id, key, "managed-agent.withdraw", struct{}{}, func(tx pgx.Tx, _ managerRights, _ agent, _ string, v managedView) (int, any, error) {
		if v.frame == nil {
			return 0, nil, ErrForbidden
		}
		if len(v.inTeam) == 0 {
			return 0, nil, ErrTransition
		}
		subject := assignments.Subject{Tenant: p.TenantID, Agent: id, Actor: p.ID}
		objects := make([][]string, 0, len(v.inTeam))
		for _, assignment := range v.inTeam {
			if _, err := subject.RevokeAssignment(ctx, tx, assignment); err != nil {
				return 0, nil, err
			}
			objects = append(objects, []string{assignment})
		}
		revoked := c.accounts.store.revocations(tx, p.TenantID)
		if err := revoked.add(ctx, authoritylog.AccessAssignment, p.TenantID, objects); err != nil {
			return 0, nil, err
		}
		if err := auditManagerAction(ctx, tx, p, id, "application.agent_withdrawn"); err != nil {
			return 0, nil, err
		}
		body, err := revoked.body(ManagedWithdrawal{AgentID: id, Revoked: v.inTeam})
		return 200, body, err
	})
}

// DeleteManagedAgent deletes a framed agent as DELETE /v1/agents/{id}
// does, unless someone outside the managed teams holds it. An agent being
// created answers ErrUnavailable; one holding a member's personal volume
// ErrTransition; one already being deleted the same deletion.
func (c *AgentCatalog) DeleteManagedAgent(ctx context.Context, p Principal, appID, id, key string) (APIReceipt, error) {
	in := struct {
		AgentID string `json:"agent_id"`
	}{id}
	return c.managedMutation(ctx, p, appID, id, key, "managed-agent.delete", in, func(tx pgx.Tx, _ managerRights, a agent, host string, v managedView) (int, any, error) {
		if v.frame == nil || v.outside {
			return 0, nil, ErrForbidden
		}
		if a.Phase == "PROVISIONING" {
			return 0, nil, ErrUnavailable
		}
		var personal bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM personal_volume_holds WHERE tenant_id=$1 AND agent_id=$2)`, p.TenantID, id).Scan(&personal); err != nil {
			return 0, nil, err
		}
		if personal {
			return 0, nil, ErrTransition
		}
		_, first, err := requestTenantDeletion(ctx, tx, p, a, host)
		if err != nil {
			return 0, nil, err
		}
		if first {
			if err = auditManagerAction(ctx, tx, p, id, "application.agent_deleted"); err != nil {
				return 0, nil, err
			}
		}
		return 202, ManagedAgentOperation{AgentID: id, Status: "PENDING"}, nil
	})
}

// managedSetting sets one setting of an agent of the manager's view,
// framed or not, a member's personal agent included, unless someone outside
// the managed teams holds it (ADR 028 §8). apply changes it and reports
// whether it did; a change is audited in the application's audit with
// action. The answer is the agent as GetManagedAgent gives it.
func (c *AgentCatalog) managedSetting(ctx context.Context, p Principal, appID, id, key, operation string, input any, action string,
	apply func(tx pgx.Tx) (bool, error)) (APIReceipt, error) {
	return c.managedMutation(ctx, p, appID, id, key, operation, input, func(tx pgx.Tx, _ managerRights, a agent, _ string, v managedView) (int, any, error) {
		if v.outside {
			return 0, nil, ErrForbidden
		}
		if a.Phase != "LIVE" {
			return 0, nil, ErrUnavailable
		}
		changed, err := apply(tx)
		if err != nil {
			return 0, nil, err
		}
		if changed {
			if err = auditManagerAction(ctx, tx, p, id, action); err != nil {
				return 0, nil, err
			}
		}
		m, err := readManagedAgent(ctx, tx, p, id, v)
		return 200, m, err
	})
}

// RenameManagedAgent sets the name of an agent of the manager's view, under
// the name rule, with the effects of PUT /v1/agents/{id}/name.
func (c *AgentCatalog) RenameManagedAgent(ctx context.Context, p Principal, appID, id, key, name string) (APIReceipt, error) {
	if !validName(name) {
		return APIReceipt{}, ErrInput
	}
	in := struct {
		Name string `json:"name"`
	}{name}
	return c.managedSetting(ctx, p, appID, id, key, "managed-agent.rename", in, "application.agent_renamed", func(tx pgx.Tx) (bool, error) {
		return renameAgentRow(ctx, tx, p, id, name)
	})
}

// SetManagedAgentConsent sets the inbound mode of an agent of the manager's
// view, with the effects of PUT /v1/agents/{id}/inbound: a change bumps the
// organization's policy version and is audited in the agent's trail.
func (c *AgentCatalog) SetManagedAgentConsent(ctx context.Context, p Principal, appID, id, key, mode string) (APIReceipt, error) {
	if mode != "auto" && mode != "manual" {
		return APIReceipt{}, ErrInput
	}
	in := struct {
		Mode string `json:"mode"`
	}{mode}
	return c.managedSetting(ctx, p, appID, id, key, "managed-agent.inbound", in, "application.agent_consent_changed", func(tx pgx.Tx) (bool, error) {
		changed, err := setInboundMode(ctx, tx, p, id, mode)
		if err == nil && changed {
			err = agentSettingEvent(ctx, tx, p, id, "agent.inbound_changed")
		}
		return changed, err
	})
}

// SetManagedAgentVisibility shows or hides an agent of the manager's view,
// with the effects of PUT /v1/agents/{id}/visibility. An owner does not
// hide their own agent (ADR 028 §1): a manager who owns it is refused.
func (c *AgentCatalog) SetManagedAgentVisibility(ctx context.Context, p Principal, appID, id, key string, visible bool) (APIReceipt, error) {
	in := struct {
		Visible bool `json:"visible"`
	}{visible}
	return c.managedSetting(ctx, p, appID, id, key, "managed-agent.visibility", in, "application.agent_visibility_changed", func(tx pgx.Tx) (bool, error) {
		var owns bool
		if err := tx.QueryRow(ctx, "SELECT "+ownedByCaller+" FROM agents a WHERE a.tenant_id=$1 AND a.id=$3", p.TenantID, p.ID, id).Scan(&owns); err != nil {
			return false, err
		}
		if owns {
			return false, ErrForbidden
		}
		return setAgentVisibility(ctx, tx, p, id, visible)
	})
}
