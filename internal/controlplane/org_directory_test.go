package controlplane

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/authorization"
)

func directoryIDs(items []DirectoryListing) []string {
	ids := []string{}
	for _, v := range items {
		ids = append(ids, v.AgentID)
	}
	return ids
}

func sortedIDs(ids ...string) []string {
	out := slices.Clone(ids)
	slices.Sort(out)
	return out
}

func agentAudit(t *testing.T, l *tenantLab, agent, action string) int {
	t.Helper()
	var n int
	if err := l.s.pool.QueryRow(t.Context(), "SELECT count(*) FROM tenant_agent_audit WHERE agent_id=$1 AND action=$2", agent, action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func policyVersion(t *testing.T, l *tenantLab, tenant string) int64 {
	t.Helper()
	var v int64
	if err := l.s.pool.QueryRow(t.Context(), "SELECT policy_version FROM organizations WHERE id=$1", tenant).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// ADR 028 §2: every member reads the organization's directory, whatever
// its role or assignments: the visible agents of kind agent, being created
// or live, with their name, their owner's and team's names, whether they
// accept requests and their consent. Hidden, deleted and foreign agents are
// absent, and nothing beyond those fields is said.
func TestTheDirectoryListsTheOrganizationsVisibleAgents(t *testing.T) {
	l, c, owner := agentLab(t)
	ctx := t.Context()
	bob := addMember(t, l, owner, "bob", authorization.AgentUser)
	addMember(t, l, owner, "carol", authorization.AgentUser)
	dave := addMember(t, l, owner, "dave", authorization.AgentUser)
	carol := agentPrincipal(t, l, "carol", agentScopes)
	team := createTeam(t, l, owner, "Support")
	if _, err := l.a.AddTeamMember(ctx, owner, team.ID, "join-dave", AddTeamMemberInput{PrincipalID: dave.PrincipalID}); err != nil {
		t.Fatal(err)
	}
	mine := activateTenantAgent(t, l, c, owner, "Pi-personnel")
	shared := activateTenantAgent(t, l, c, owner, "Assistant")
	hidden := activateTenantAgent(t, l, c, owner, "Secret")
	gone := activateTenantAgent(t, l, c, owner, "Gone")
	pending := createTenantAgent(t, c, owner, "Pending")
	all := []string{"read_metadata", "invoke", "read_content"}
	assign(t, l, owner, mine, CreateAssignmentInput{PrincipalID: bob.PrincipalID, Permissions: all}, "bob-mine")
	// Bob invokes the shared agent without reading its content: he is not
	// its owner; the team that reads it shows.
	assign(t, l, owner, shared, CreateAssignmentInput{PrincipalID: bob.PrincipalID, Permissions: []string{"invoke"}}, "bob-shared")
	assign(t, l, owner, shared, CreateAssignmentInput{TeamID: team.ID, Permissions: all}, "team-shared")
	if _, err := c.SetAgentVisibility(ctx, owner, hidden, "hide", false); err != nil {
		t.Fatal(err)
	}
	if _, err := l.s.pool.Exec(ctx, "UPDATE agents SET phase='QUIESCING' WHERE id=$1", gone); err != nil {
		t.Fatal(err)
	}
	// Another organization's visible, live agent, with the same name.
	if _, err := l.s.pool.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ('org-other','Other');
        INSERT INTO agents(id,tenant_id,phase,discoverable) VALUES ('agt-other','org-other','LIVE',true)`); err != nil {
		t.Fatal(err)
	}
	if _, err := l.s.pool.Exec(ctx, `INSERT INTO agent_specs(agent_id,name,release_id,host_id,vcpus,memory_mib,volume_mib,auto_start)
        SELECT 'agt-other','Pi-personnel',release_id,host_id,vcpus,memory_mib,volume_mib,auto_start FROM agent_specs WHERE agent_id=$1`, mine); err != nil {
		t.Fatal(err)
	}
	list := func(p Principal, after, q string, limit int) []DirectoryListing {
		t.Helper()
		items, err := c.ListDirectoryAgents(ctx, p, after, q, limit)
		if err != nil {
			t.Fatal(err)
		}
		return items
	}
	items := list(carol, "", "", 100)
	if got, want := directoryIDs(items), sortedIDs(mine, shared, pending); !slices.Equal(got, want) {
		t.Fatalf("listed %v, want %v", got, want)
	}
	byID := map[string]DirectoryListing{}
	for _, v := range items {
		byID[v.AgentID] = v
	}
	if v := byID[mine]; v.Name != "Pi-personnel" || v.Owner == nil || *v.Owner != (DirectoryOwner{bob.PrincipalID, "bob"}) || v.Team != nil || !v.AcceptsRequests || v.Consent != "manual" {
		t.Fatalf("bob's agent %+v", v)
	}
	if v := byID[shared]; v.Owner != nil || v.Team == nil || *v.Team != (DirectoryTeam{team.ID, "Support"}) || !v.AcceptsRequests {
		t.Fatalf("the team's agent %+v %+v", v, v.Owner)
	}
	if v := byID[pending]; v.AcceptsRequests || v.Owner != nil || v.Team != nil || v.Name != "Pending" {
		t.Fatalf("an agent being created %+v", v)
	}
	// Nothing beyond the whitelist: no harness, state, resources,
	// description, other assignment or e-mail address.
	raw, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	var fields []map[string]any
	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	allowed := map[string][]string{"": {"agent_id", "name", "owner", "team", "accepts_requests", "consent"},
		"owner": {"principal_id", "display_name"}, "team": {"id", "name"}}
	for _, item := range fields {
		for k, v := range item {
			if !slices.Contains(allowed[""], k) {
				t.Fatal("the directory says", k)
			}
			if nested, ok := v.(map[string]any); ok {
				for n := range nested {
					if !slices.Contains(allowed[k], n) {
						t.Fatal("the directory says", k, n)
					}
				}
			}
		}
	}
	if strings.Contains(string(raw), "@") {
		t.Fatal("the directory names an e-mail address", string(raw))
	}
	// A member still reads only the agents assigned to them otherwise.
	if _, err = c.GetTenantAgent(ctx, carol, mine); !errors.Is(err, ErrNotFound) {
		t.Fatal("a directory entry opened the agent's view", err)
	}

	// The search keeps the agents whose name, owner's or team's name holds
	// the text, ignoring case; % and _ are literal.
	if _, err = c.RenameAgent(ctx, owner, shared, "percent", "Aide à 100%"); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string][]string{
		"BOB":  {mine},
		"supp": {shared},
		"PEND": {pending},
		"%":    {shared},
		"_":    {},
		"à 1":  {shared},
		"zzz":  {},
	} {
		if got := directoryIDs(list(carol, "", q, 100)); !slices.Equal(got, sortedIDs(want...)) {
			t.Errorf("q %q: %v, want %v", q, got, want)
		}
	}
	// Pages in agent ID order.
	ordered := sortedIDs(mine, shared, pending)
	first := list(carol, "", "", 1)
	if len(first) != 1 || first[0].AgentID != ordered[0] {
		t.Fatal("first page", directoryIDs(first))
	}
	if got := directoryIDs(list(carol, ordered[0], "", 100)); !slices.Equal(got, ordered[1:]) {
		t.Fatal("next page", got)
	}
	for _, bad := range []struct {
		after, q string
		limit    int
	}{{"", "", 0}, {"", "", 101}, {strings.Repeat("a", 101), "", 1}, {"", strings.Repeat("é", 61), 1}, {"", "a\x00b", 1}, {"", "a\nb", 1}, {"", "\xff", 1}} {
		if _, err = c.ListDirectoryAgents(ctx, carol, bad.after, bad.q, bad.limit); !errors.Is(err, ErrInput) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	if _, err = c.ListDirectoryAgents(ctx, Principal{Kind: "platform", ID: "operator"}, "", "", 10); !errors.Is(err, ErrForbidden) {
		t.Fatal("the platform read an organization's directory", err)
	}
	// Without agent:read, nothing.
	if _, err = c.ListDirectoryAgents(ctx, agentPrincipal(t, l, "carol", "org:read"), "", "", 10); !errors.Is(err, ErrForbidden) {
		t.Fatal("read without agent:read", err)
	}
	// Shown again, it is listed again.
	if _, err = c.SetAgentVisibility(ctx, owner, hidden, "show", true); err != nil {
		t.Fatal(err)
	}
	if got := directoryIDs(list(carol, "", "", 100)); !slices.Contains(got, hidden) {
		t.Fatal("shown again", got)
	}
}

// ADR 028 §1, §10: one flag, read in each reader's transaction. Right after
// an agent is hidden, the directory omits it, A2A discovery and its Agent
// Card do not find it, and Submit refuses it as recipient; it may still
// send. Showing it brings it back. Who changes it, and how it is audited.
func TestHidingAnAgentTakesEffectEverywhereAtOnce(t *testing.T) {
	l, c, owner := agentLab(t)
	ctx := t.Context()
	caller := activateTenantAgent(t, l, c, owner, "caller")
	target := activateTenantAgent(t, l, c, owner, "target")
	pending := createTenantAgent(t, c, owner, "pending")
	people := map[string]Principal{}
	for subject, role := range map[string]authorization.Role{"operator": authorization.AgentOperator, "plain": authorization.AgentUser,
		"auditor": authorization.Auditor} {
		addMember(t, l, owner, subject, role)
		people[subject] = agentPrincipal(t, l, subject, agentScopes)
	}
	setProfile(t, c, owner, target, "describe", directoryProfile("Answers.", true, 10302))
	if err := l.s.RecordDirectoryPublished(ctx, claimOne(t, l.s, target), "cid-target"); err != nil {
		t.Fatal(err)
	}
	if _, err := l.s.pool.Exec(ctx, `INSERT INTO mandates(id,agent_id,origin_event_id,max_requests,remaining,expires_at)
        VALUES ('mandate-caller',$1,'evt-caller',20,20,clock_timestamp()+interval '1 hour'),
               ('mandate-target',$2,'evt-target',20,20,clock_timestamp()+interval '1 hour')`, caller, target); err != nil {
		t.Fatal(err)
	}
	vm := tenantCaller(t, l.s, caller)
	n := 0
	submit := func(from, to, mandate string) error {
		t.Helper()
		n++
		_, err := l.s.Submit(ctx, from, "submit-"+string(rune('a'+n)), Submission{RecipientAgentID: to, MandateID: mandate,
			PayloadRef: "payload", PayloadHash: [32]byte{1}, ExpiresAt: time.Now().Add(time.Hour)})
		return err
	}
	check := func(visible bool) {
		t.Helper()
		if _, err := l.s.DescribeAgentFromVM(ctx, vm, target); (err == nil) != visible || !visible && !errors.Is(err, ErrNotFound) {
			t.Fatal("describe", visible, err)
		}
		found, err := l.s.FindDirectoryAgentsFromVM(ctx, vm, []string{"cid-target"}, []int{10302})
		if err != nil || (len(found) == 1) != visible {
			t.Fatal("discover", visible, found, err)
		}
		if err = submit(caller, target, "mandate-caller"); (err == nil) != visible || !visible && !errors.Is(err, ErrNotFound) {
			t.Fatal("submit", visible, err)
		}
		items, err := c.ListDirectoryAgents(ctx, people["plain"], "", "", 100)
		if err != nil || slices.Contains(directoryIDs(items), target) != visible {
			t.Fatal("directory", visible, directoryIDs(items), err)
		}
	}
	// Visible from its creation.
	check(true)
	before := policyVersion(t, l, owner.TenantID)
	r, err := c.SetAgentVisibility(ctx, people["operator"], target, "hide", false)
	var out AgentVisibility
	if err != nil || r.Status != 200 || json.Unmarshal(r.Body, &out) != nil || out != (AgentVisibility{target, false}) {
		t.Fatal("hide", err, r.Status, string(r.Body))
	}
	check(false)
	if e := publication(t, c, owner, target); e.Visible || e.Publication != "pending" {
		t.Fatal("the Directory's record does not follow", e)
	}
	// A hidden agent still sends.
	if err = submit(target, caller, "mandate-target"); err != nil {
		t.Fatal("a hidden agent could not send", err)
	}
	if again, err := c.SetAgentVisibility(ctx, people["operator"], target, "hide", false); err != nil || !again.Replayed {
		t.Fatal("replay", err)
	}
	if _, err = c.SetAgentVisibility(ctx, people["operator"], target, "hide", true); !errors.Is(err, ErrConflict) {
		t.Fatal("the same key for another value", err)
	}
	// Unchanged: 200 without an event.
	if r, err = c.SetAgentVisibility(ctx, owner, target, "hide-again", false); err != nil || r.Status != 200 || agentAudit(t, l, target, "agent.visibility_changed") != 1 {
		t.Fatal("unchanged", err, agentAudit(t, l, target, "agent.visibility_changed"))
	}
	if _, err = c.SetAgentVisibility(ctx, owner, target, "show", true); err != nil {
		t.Fatal(err)
	}
	check(true)
	// Who can find an agent is not an authorization rule.
	if got := policyVersion(t, l, owner.TenantID); got != before || agentAudit(t, l, target, "agent.visibility_changed") != 2 {
		t.Fatal("policy version or audit", got, before, agentAudit(t, l, target, "agent.visibility_changed"))
	}
	// Owners, administrators and operators only; a live agent of the
	// organization only.
	for subject, want := range map[string]error{"plain": ErrForbidden, "auditor": ErrForbidden} {
		if _, err = c.SetAgentVisibility(ctx, people[subject], target, "x-"+subject, false); !errors.Is(err, want) {
			t.Fatal(subject, err)
		}
	}
	if _, err = c.SetAgentVisibility(ctx, owner, pending, "early", false); !errors.Is(err, ErrUnavailable) {
		t.Fatal("an agent being created", err)
	}
	if _, err = c.SetAgentVisibility(ctx, owner, "agt_missing", "missing", false); !errors.Is(err, ErrNotFound) {
		t.Fatal("unknown agent", err)
	}
	if _, err = l.s.pool.Exec(ctx, `INSERT INTO organizations(id,name) VALUES ('org-other','Other')`); err != nil {
		t.Fatal(err)
	}
	foreign := owner
	foreign.TenantID = "org-other"
	if _, err = c.SetAgentVisibility(ctx, foreign, target, "foreign", false); err == nil {
		t.Fatal("another organization hid the agent")
	}
	if _, err = c.SetAgentVisibility(ctx, Principal{Kind: "platform", ID: "operator"}, target, "platform", false); !errors.Is(err, ErrInput) {
		t.Fatal("the platform", err)
	}
}

// ADR 028 §3.1, §4: administrators rename any agent and set its consent;
// an agent's owner, a person holding it alone through a direct assignment
// with read_content, does with owned-agent:configure. A team's agent has no
// owner. The name rule holds; a rename is audited and bumps nothing; a
// consent change bumps the policy version, as before.
func TestAnOwnerRenamesAndConfiguresTheirAgent(t *testing.T) {
	l, c, owner := agentLab(t)
	ctx := t.Context()
	bob := addMember(t, l, owner, "bob", authorization.AgentUser)
	dave := addMember(t, l, owner, "dave", authorization.AgentUser)
	for subject, role := range map[string]authorization.Role{"carol": authorization.AgentUser,
		"auditor": authorization.Auditor, "operator": authorization.AgentOperator} {
		addMember(t, l, owner, subject, role)
	}
	people := map[string]Principal{"bob": agentPrincipal(t, l, "bob", agentScopes),
		"bob-unscoped": agentPrincipal(t, l, "bob", strings.ReplaceAll(agentScopes, " owned-agent:configure", "")),
		"bob-owner":    agentPrincipal(t, l, "bob", "org:read agent:read owned-agent:configure"),
		"carol":        agentPrincipal(t, l, "carol", agentScopes), "dave": agentPrincipal(t, l, "dave", agentScopes),
		"auditor": agentPrincipal(t, l, "auditor", agentScopes), "operator": agentPrincipal(t, l, "operator", agentScopes)}
	team := createTeam(t, l, owner, "Support")
	if _, err := l.a.AddTeamMember(ctx, owner, team.ID, "join-dave", AddTeamMemberInput{PrincipalID: dave.PrincipalID}); err != nil {
		t.Fatal(err)
	}
	mine := activateTenantAgent(t, l, c, owner, "Pi")
	shared := activateTenantAgent(t, l, c, owner, "Support")
	metadata := activateTenantAgent(t, l, c, owner, "Watched")
	pending := createTenantAgent(t, c, owner, "Pending")
	all := []string{"read_metadata", "invoke", "read_content"}
	assign(t, l, owner, mine, CreateAssignmentInput{PrincipalID: bob.PrincipalID, Permissions: all}, "bob-mine")
	assign(t, l, owner, shared, CreateAssignmentInput{TeamID: team.ID, Permissions: all}, "team-shared")
	assign(t, l, owner, metadata, CreateAssignmentInput{PrincipalID: bob.PrincipalID, Permissions: []string{"read_metadata", "invoke"}}, "bob-metadata")
	assign(t, l, owner, pending, CreateAssignmentInput{PrincipalID: bob.PrincipalID, Permissions: all}, "bob-pending")

	// owned says who owns it, to the caller.
	if v, err := c.GetTenantAgent(ctx, people["bob"], mine); err != nil || !v.Owned {
		t.Fatal("bob's own agent", v.Owned, err)
	}
	if v, err := c.GetTenantAgent(ctx, owner, mine); err != nil || v.Owned {
		t.Fatal("an administrator owns nothing by role", v.Owned, err)
	}
	if v, err := c.GetTenantAgent(ctx, people["dave"], shared); err != nil || v.Owned {
		t.Fatal("a team's agent has no owner", v.Owned, err)
	}
	listed, err := c.ListTenantAgents(ctx, people["bob"], "", 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range listed {
		if v.Owned != (v.ID == mine || v.ID == pending) {
			t.Fatal("listed owned", v.ID, v.Owned)
		}
	}

	rename := func(p Principal, id, key, name string) (TenantAgent, error) {
		t.Helper()
		r, err := c.RenameAgent(ctx, p, id, key, name)
		var v TenantAgent
		if err == nil && (r.Status != 200 || json.Unmarshal(r.Body, &v) != nil) {
			t.Fatal("rename answer", r.Status, string(r.Body))
		}
		return v, err
	}
	before := policyVersion(t, l, owner.TenantID)
	v, err := rename(people["bob-owner"], mine, "rename", "Pi de Bob")
	if err != nil || v.ID != mine || v.Name != "Pi de Bob" || !v.Owned {
		t.Fatal("the owner renames", v, err)
	}
	if _, err = rename(people["bob-owner"], mine, "rename", "Other"); !errors.Is(err, ErrConflict) {
		t.Fatal("the same key for another name", err)
	}
	// The same name: 200, no change, no event.
	if _, err = rename(people["bob"], mine, "same", "Pi de Bob"); err != nil || agentAudit(t, l, mine, "agent.renamed") != 1 {
		t.Fatal("unchanged", err, agentAudit(t, l, mine, "agent.renamed"))
	}
	if got := policyVersion(t, l, owner.TenantID); got != before {
		t.Fatal("a rename bumped the policy version", got, before)
	}
	// Administrators rename any agent, a team's included.
	if v, err = rename(people["operator"], shared, "op", "Support desk"); err != nil || v.Name != "Support desk" || v.Owned {
		t.Fatal("an operator renames", v, err)
	}
	// The name rule.
	for _, name := range []string{"", " Pi", "Pi ", "Pi\u202eboB", "Pi\u200b", "Pi\nde", strings.Repeat("a", 61)} {
		if _, err = rename(owner, mine, "bad", name); !errors.Is(err, ErrInput) {
			t.Fatalf("accepted %q: %v", name, err)
		}
	}
	// Refusals: unseen 404; seen without the right 403.
	for label, tc := range map[string]struct {
		p     Principal
		agent string
		want  error
	}{
		"a member who does not see it":    {people["carol"], mine, ErrNotFound},
		"an auditor":                      {people["auditor"], mine, ErrForbidden},
		"a team's member":                 {people["dave"], shared, ErrForbidden},
		"an owner without the scope":      {people["bob-unscoped"], mine, ErrForbidden},
		"a holder without read_content":   {people["bob"], metadata, ErrForbidden},
		"another member's agent":          {people["dave"], mine, ErrNotFound},
		"an unknown agent":                {people["bob"], "agt_missing", ErrNotFound},
		"an owner of an agent being made": {people["bob"], pending, ErrUnavailable},
	} {
		if _, err = rename(tc.p, tc.agent, "refused-"+strings.Join(strings.Fields(strings.ReplaceAll(label, "'", "")), "-"), "Mine now"); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", label, err, tc.want)
		}
	}
	// A team that also holds it ends the ownership; revoked, it returns.
	held := assign(t, l, owner, mine, CreateAssignmentInput{TeamID: team.ID, Permissions: []string{"read_metadata"}}, "team-mine")
	if _, err = rename(people["bob"], mine, "with-team", "Pi partagé"); !errors.Is(err, ErrForbidden) {
		t.Fatal("an owner of an agent a team also holds", err)
	}
	if _, err = c.SetInboundPolicy(ctx, people["bob"], mine, "with-team", "auto"); !errors.Is(err, ErrForbidden) {
		t.Fatal("consent of an agent a team also holds", err)
	}
	if _, err = l.a.RevokeAgentAssignment(ctx, owner, mine, held.ID, "team-mine-revoke"); err != nil {
		t.Fatal(err)
	}

	// The owner's consent: the effects of an administrator's.
	before = policyVersion(t, l, owner.TenantID)
	r, err := c.SetInboundPolicy(ctx, people["bob-owner"], mine, "auto", "auto")
	var policy InboundPolicy
	if err != nil || json.Unmarshal(r.Body, &policy) != nil || policy != (InboundPolicy{mine, "auto"}) {
		t.Fatal("the owner opens their agent", err, string(r.Body))
	}
	if got := policyVersion(t, l, owner.TenantID); got != before+1 || agentAudit(t, l, mine, "agent.inbound_changed") != 1 {
		t.Fatal("consent effects", got, before, agentAudit(t, l, mine, "agent.inbound_changed"))
	}
	for label, tc := range map[string]struct {
		p     Principal
		agent string
		want  error
	}{
		"a team's member":            {people["dave"], shared, ErrForbidden},
		"an owner without the scope": {people["bob-unscoped"], mine, ErrForbidden},
		"a member who does not see":  {people["carol"], mine, ErrNotFound},
	} {
		if _, err = c.SetInboundPolicy(ctx, tc.p, tc.agent, "x-"+strings.Join(strings.Fields(strings.ReplaceAll(label, "'", "")), "-"), "manual"); !errors.Is(err, tc.want) {
			t.Errorf("consent, %s: %v, want %v", label, err, tc.want)
		}
	}
	// A token with neither scope is refused before anything is read.
	if _, err = c.SetInboundPolicy(ctx, agentPrincipal(t, l, "bob", "org:read agent:read"), mine, "none", "manual"); !errors.Is(err, ErrForbidden) {
		t.Fatal("neither scope", err)
	}
	if _, err = rename(agentPrincipal(t, l, "carol", "org:read agent:read"), mine, "none", "X"); !errors.Is(err, ErrForbidden) {
		t.Fatal("neither scope", err)
	}
	// The trail records a rename per change, with its actor.
	var actor string
	if err = l.s.pool.QueryRow(ctx, "SELECT actor_principal_id FROM tenant_agent_audit WHERE agent_id=$1 AND action='agent.renamed'", mine).Scan(&actor); err != nil || actor != bob.PrincipalID {
		t.Fatal("rename audit", actor, err)
	}
}

// ADR 028 §1, migration 0092: the organization's agents never configured by
// an administrator become visible; an agent with a Directory profile, or
// whose directory an administrator changed, keeps its flag; deleted agents,
// corpus builders and the historical domain's agents are left as they were.
func TestMigrationMakesUnconfiguredAgentsVisible(t *testing.T) {
	s := migrationStore(t)
	ctx := t.Context()
	at := len(controlPlaneMigrations)
	for i, m := range controlPlaneMigrations {
		if m.name == "directory-names" {
			at = i
		}
	}
	if at == len(controlPlaneMigrations) {
		t.Fatal("no directory-names migration")
	}
	if err := migrateFirst(ctx, s, at); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO organizations(id,name) VALUES ('org-a','A')`,
		`INSERT INTO principals(id,tenant_id,kind,issuer,subject,display_name) VALUES ('prn-a','org-a','user','https://issuer.example','alice','Alice')`,
		`INSERT INTO users(id,display_name) VALUES ('usr-legacy','Legacy')`,
		`INSERT INTO agents(id,tenant_id,phase) VALUES ('plain','org-a','LIVE'),('creating','org-a','PROVISIONING'),
           ('profiled','org-a','LIVE'),('changed','org-a','LIVE'),('shown','org-a','LIVE'),('deleting','org-a','QUIESCING'),('deleted','org-a','DELETED')`,
		`UPDATE agents SET discoverable=true WHERE id='shown'`,
		`INSERT INTO agents(id,owner_user_id,phase) VALUES ('legacy','usr-legacy','LIVE')`,
		`INSERT INTO agents(id,tenant_id,kind,builder_principal,phase) VALUES ('builder','org-a','corpus_builder','prn-a','LIVE')`,
		`INSERT INTO agent_directory(agent_id,tenant_id,description,skills) VALUES ('profiled','org-a','Hidden on purpose.','{10302}')`,
		`INSERT INTO tenant_agent_audit(id,tenant_id,actor_principal_id,agent_id,action) VALUES ('audit-1','org-a','prn-a','changed','agent.directory_changed')`,
	} {
		if _, err := s.pool.Exec(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	if err := s.migrate(ctx, controlPlaneMigrations); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"plain": true, "creating": true, "profiled": false, "changed": false, "shown": true,
		"deleting": false, "deleted": false, "legacy": false, "builder": false}
	for id, visible := range want {
		var got bool
		if err := s.pool.QueryRow(ctx, "SELECT discoverable FROM agents WHERE id=$1", id).Scan(&got); err != nil || got != visible {
			t.Errorf("%s: discoverable %v, want %v (%v)", id, got, visible, err)
		}
	}
	// The new audit actions and the name's issue time exist.
	for _, q := range []string{
		`INSERT INTO tenant_agent_audit(id,tenant_id,actor_principal_id,agent_id,action) VALUES ('audit-2','org-a','prn-a','plain','agent.renamed'),('audit-3','org-a','prn-a','plain','agent.visibility_changed')`,
		`INSERT INTO tenant_member_audit(id,tenant_id,actor_principal_id,target_principal_id,action,previous_role,next_role,changed) VALUES ('audit-4','org-a','prn-a','prn-a','member.renamed','agent_user','agent_user',true)`,
		`UPDATE principals SET display_name_iat=clock_timestamp() WHERE id='prn-a'`,
	} {
		if _, err := s.pool.Exec(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
}
