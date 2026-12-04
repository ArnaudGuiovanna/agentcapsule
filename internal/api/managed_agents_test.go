package api

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
)

// Agents managed from an application (ADR 028 §7, §8, lot L2): the
// administrators' approvals of template revisions, and the agents managers
// create, give, take back, delete and configure in the teams they manage.

// managerAgentScopes are a manager's sign-in scopes with the agents' one.
const managerAgentScopes = managerScopes + " managed-agent:manage"

// rbacManagedArea is the matrix's manager area with an approval of
// matrix-base@1 and {managed_agent}, a live agent its manager created for
// team A and gave to the team, built once per fixture.
func rbacManagedArea(t *testing.T, f *rbacFixture) *managerArea {
	t.Helper()
	m := rbacManagerArea(t, f)
	if f.ids["manager_approval"] == "" {
		var approval controlplane.TemplateApproval
		f.must(t, "owner", "POST", "/v1/applications/"+m.app+"/template-approvals", `{"template":"matrix-base@1"}`, 201, &approval)
		f.ids["manager_approval"] = approval.ID
		f.ids["managed_agent"] = managedCreate(t, m, m.token(t, "alice", managerAgentScopes), m.a, "Matrix managed", `{"team":true}`, true)
	}
	return m
}

// managedCreate creates an agent as a manager, for team, and provisions it
// when live is set.
func managedCreate(t *testing.T, m *managerArea, token, team, name, assignee string, live bool) string {
	t.Helper()
	body := fmt.Sprintf(`{"template":"matrix-base@1","name":%q,"assignee":%s}`, name, assignee)
	r := call(t, m.f.server, "POST", "/v1/applications/"+m.app+"/managed-teams/"+team+"/agents", token, m.f.next(), body)
	var out controlplane.ManagedAgentOperation
	if r.Code != 202 || json.Unmarshal(r.Body.Bytes(), &out) != nil || out.AgentID == "" {
		t.Fatal("managed creation", r.Code, r.Body.String())
	}
	if live {
		m.f.provision(t, out.AgentID)
	}
	return out.AgentID
}

// rbacManagedFixture gives the matrix's application columns the manager's,
// whose token adds managed-agent:manage, and the area's backend.
func rbacManagedFixture(t *testing.T, f *rbacFixture) map[string]string {
	m := rbacManagedArea(t, f)
	return map[string]string{"token@app-member": m.token(t, "alice", managerAgentScopes), "token@app-backend": m.backend,
		"manager_app": m.app, "manager_team": m.a, "name": f.next()}
}

// rbacFreshManaged adds a disposable live agent the manager created for
// team A and gave to the team.
func rbacFreshManaged(t *testing.T, f *rbacFixture) map[string]string {
	v := rbacManagedFixture(t, f)
	v["fresh"] = managedCreate(t, rbacManagerArea(t, f), v["token@app-member"], v["manager_team"], "Matrix "+v["name"], `{"team":true}`, true)
	return v
}

// rbacFreshUnassigned adds one the manager then took back.
func rbacFreshUnassigned(t *testing.T, f *rbacFixture) map[string]string {
	v := rbacFreshManaged(t, f)
	r := call(t, f.server, "POST", "/v1/applications/"+v["manager_app"]+"/managed-agents/"+v["fresh"]+"/withdraw", v["token@app-member"], f.next(), `{}`)
	if r.Code != 200 {
		t.Fatal("withdraw", r.Code, r.Body.String())
	}
	return v
}

// rbacApprovalFixture adds an approval of a disposable application.
func rbacApprovalFixture(t *testing.T, f *rbacFixture) map[string]string {
	v := appFixture(t, f)
	var approval controlplane.TemplateApproval
	f.must(t, "owner", "POST", "/v1/applications/"+v["app"]+"/template-approvals", `{"template":"matrix-base@1"}`, 201, &approval)
	v["template_approval"] = approval.ID
	return v
}

var managedAgentRoutesMatrix = []rbacRoute{
	{Method: "GET", Path: "/v1/applications/{app}/template-approvals", Success: 200, Want: rbacManage, fresh: rbacApprovalFixture,
		Note: "an approval of a disposable application"},
	{Method: "POST", Path: "/v1/applications/{app}/template-approvals", Success: 201, Want: rbacManage, body: `{"template":"matrix-base@1","max_agents":10}`, fresh: appFixture,
		Note: "a disposable application"},
	{Method: "POST", Path: "/v1/applications/{app}/template-approvals/{template_approval}/revoke", Success: 200, Want: rbacManage, body: `{}`, fresh: rbacApprovalFixture,
		Note: "a disposable approval"},
	{Method: "GET", Path: "/v1/applications/{manager_app}/manager-templates", Success: 200, Want: rbacManagerOnly, fresh: rbacManagedFixture,
		Note: "the application member is a manager of the application"},
	{Method: "POST", Path: "/v1/applications/{manager_app}/managed-teams/{manager_team}/agents", Success: 202, Want: rbacManagerOnly,
		body: `{"template":"matrix-base@1","name":"Matrix {name}","assignee":{"team":true}}`, fresh: rbacManagedFixture,
		Note: "a manager with managed-agent:manage, for a team they manage"},
	{Method: "GET", Path: "/v1/applications/{manager_app}/managed-agents/{managed_agent}", Success: 200, Want: rbacManagerOnly, fresh: rbacManagedFixture,
		Note: "an agent the manager created"},
	{Method: "DELETE", Path: "/v1/applications/{manager_app}/managed-agents/{fresh}", Success: 202, Want: rbacManagerOnly, fresh: rbacFreshManaged,
		Note: "a disposable agent the manager created"},
	{Method: "POST", Path: "/v1/applications/{manager_app}/managed-agents/{fresh}/assign", Success: 201, Want: rbacManagerOnly, body: `{"team":true}`, fresh: rbacFreshUnassigned,
		Note: "a disposable agent the manager created, then took back"},
	{Method: "POST", Path: "/v1/applications/{manager_app}/managed-agents/{fresh}/withdraw", Success: 200, Want: rbacManagerOnly, body: `{}`, fresh: rbacFreshManaged,
		revokes: "assignment", Note: "a disposable agent the manager created"},
	{Method: "PUT", Path: "/v1/applications/{manager_app}/managed-agents/{managed_agent}/name", Success: 200, Want: rbacManagerOnly, body: `{"name":"Matrix managed"}`,
		fresh: rbacManagedFixture, Note: "an agent the manager created"},
	{Method: "PUT", Path: "/v1/applications/{manager_app}/managed-agents/{managed_agent}/inbound", Success: 200, Want: rbacManagerOnly, body: `{"mode":"manual"}`,
		fresh: rbacManagedFixture, Note: "an agent the manager created"},
	{Method: "PUT", Path: "/v1/applications/{manager_app}/managed-agents/{managed_agent}/visibility", Success: 200, Want: rbacManagerOnly, body: `{"visible":true}`,
		fresh: rbacManagedFixture, Note: "an agent the manager created"},
}

func init() {
	for key, body := range map[string]string{
		"PUT /v1/applications/{manager_app}/managed-agents/{managed_agent}/name":       `{"name":"Matrix other"}`,
		"PUT /v1/applications/{manager_app}/managed-agents/{managed_agent}/inbound":    `{"mode":"auto"}`,
		"PUT /v1/applications/{manager_app}/managed-agents/{managed_agent}/visibility": `{"visible":false}`,
	} {
		idempotencyOtherBody[key] = body
	}
	follow := "/v1/applications/{manager_app}/managed-agents/{id}"
	asyncRoutes["POST /v1/applications/{manager_app}/managed-teams/{manager_team}/agents"] = asyncRoute{"agent_id", follow}
	asyncRoutes["DELETE /v1/applications/{manager_app}/managed-agents/{fresh}"] = asyncRoute{"agent_id", follow}
}

type approvalPage struct {
	Items []controlplane.TemplateApproval
}

type templatePage struct {
	Items []controlplane.ManagerTemplate
}

type managedAgentPage struct{ Items []managedAnswer }

// managedAnswer is a ManagedAgent as the API answers it.
type managedAnswer struct {
	managedAgentAnswer
	Framed   bool   `json:"framed"`
	Template string `json:"template"`
	Visible  bool   `json:"visible"`
	Consent  string `json:"consent"`
}

// managedCall sends a manager's request and checks its status.
func managedCall(t *testing.T, m *managerArea, token, method, path, key, body string, want int) *httptest.ResponseRecorder {
	t.Helper()
	r := call(t, m.f.server, method, path, token, key, body)
	if r.Code != want {
		t.Fatalf("%s %s: %d, want %d: %s", method, path, r.Code, want, r.Body.String())
	}
	return r
}

func managedProblem(t *testing.T, r *httptest.ResponseRecorder, code string) {
	t.Helper()
	if problemCode(r) != code {
		t.Fatalf("problem %q, want %q: %s", problemCode(r), code, r.Body.String())
	}
}

// managedAudit counts the organization's events by outcome, action and
// target, for actor.
func managedAudit(t *testing.T, f *rbacFixture, actor string) (done, refused map[string]int) {
	t.Helper()
	done, refused = map[string]int{}, map[string]int{}
	cursor := ""
	for {
		path := "/v1/audit?limit=200"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		r := call(t, f.server, "GET", path, f.token(t, "owner"), "", "")
		var page controlplane.AuditPage
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &page) != nil {
			t.Fatal("audit", r.Code, r.Body.String())
		}
		for _, e := range page.Items {
			if e.Actor != actor {
				continue
			}
			switch e.Outcome {
			case "done":
				done[e.Action+" "+e.Target]++
			case "refused":
				refused[e.Action]++
			}
		}
		if page.Next == "" {
			return done, refused
		}
		cursor = page.Next
	}
}

// TestTemplateApprovals: the administrators' frame (ADR 028 §7).
func TestTemplateApprovals(t *testing.T) {
	f := newRBACFixture(t)
	m := newManagerArea(t, f)
	path := "/v1/applications/" + m.app + "/template-approvals"
	owner := f.token(t, "owner")
	r := managedCall(t, m, owner, "POST", path, "approve", `{"template":"matrix-base@1","max_agents":2}`, 201)
	var approval controlplane.TemplateApproval
	if err := json.Unmarshal(r.Body.Bytes(), &approval); err != nil || approval.ApplicationID != m.app || approval.Template != "matrix-base@1" ||
		approval.MaxAgents == nil || *approval.MaxAgents != 2 || approval.Agents != 0 || approval.Status != "active" || approval.RevokedAt != nil {
		t.Fatal("approval", r.Body.String(), err)
	}
	if again := managedCall(t, m, owner, "POST", path, "approve", `{"template":"matrix-base@1","max_agents":2}`, 201); again.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatal("replay")
	}
	// One approval not revoked per application and revision.
	managedProblem(t, managedCall(t, m, owner, "POST", path, "twice", `{"template":"matrix-base@1"}`, 409), "invalid_transition")
	// The revision must be the organization's; the application too.
	managedCall(t, m, owner, "POST", path, "unknown", `{"template":"matrix-base@9"}`, 404)
	managedCall(t, m, owner, "POST", path, "unknown-name", `{"template":"nothing@1"}`, 404)
	managedCall(t, m, owner, "POST", "/v1/applications/app_"+strings.Repeat("0", 32)+"/template-approvals", "no-app", `{"template":"matrix-base@1"}`, 404)
	managedCall(t, m, f.token(t, "foreign"), "POST", path, "foreign", `{"template":"matrix-base@1"}`, 404)
	for i, body := range []string{`{"template":"matrix-base@1","max_agents":0}`, `{"template":"matrix-base@1","max_agents":100001}`, `{"template":"matrix-base"}`,
		`{"template":"matrix-base@0"}`, `{"max_agents":1}`, `{"template":"matrix-base@1","other":1}`} {
		managedCall(t, m, owner, "POST", path, fmt.Sprint("bad-", i), body, 400)
	}
	// Who: owners and administrators, never a technical account, an operator
	// or the application's tokens.
	for _, token := range []string{f.token(t, "service"), f.token(t, "operator"), f.token(t, "auditor"), m.backend, m.token(t, "alice", managerAgentScopes)} {
		managedCall(t, m, token, "POST", path, "who", `{"template":"matrix-base@1"}`, 403)
		managedCall(t, m, token, "GET", path, "", "", 403)
	}
	// No cap: null.
	other := managedCall(t, m, owner, "POST", "/v1/applications/"+m.other+"/template-approvals", "other", `{"template":"matrix-base@1","max_agents":null}`, 201)
	if !strings.Contains(other.Body.String(), `"max_agents":null`) {
		t.Fatal("no cap", other.Body.String())
	}

	// The list, in ID order, active and revoked.
	page := managerGet[approvalPage](t, m, owner, path, 200).Items
	if len(page) != 1 || page[0].ID != approval.ID {
		t.Fatal("list", page)
	}
	revoke := path + "/" + approval.ID + "/revoke"
	r = managedCall(t, m, owner, "POST", revoke, "revoke", `{}`, 200)
	var revoked controlplane.TemplateApproval
	if err := json.Unmarshal(r.Body.Bytes(), &revoked); err != nil || revoked.Status != "revoked" || revoked.RevokedAt == nil {
		t.Fatal("revoke", r.Body.String())
	}
	if again := managedCall(t, m, owner, "POST", revoke, "revoke-again", `{}`, 200); !strings.Contains(again.Body.String(), `"status":"revoked"`) {
		t.Fatal("revoke again", again.Body.String())
	}
	managedCall(t, m, owner, "POST", "/v1/applications/"+m.other+"/template-approvals/"+approval.ID+"/revoke", "elsewhere", `{}`, 404)
	// Revoked, the revision can be approved again.
	managedCall(t, m, owner, "POST", path, "approve-again", `{"template":"matrix-base@1"}`, 201)
	all := managerGet[approvalPage](t, m, owner, path, 200).Items
	if len(all) != 2 || all[0].ID >= all[1].ID || all[0].Status == all[1].Status {
		t.Fatal("the approvals in ID order, one revoked", all)
	}
	if page = managerGet[approvalPage](t, m, owner, path+"?limit=1", 200).Items; len(page) != 1 || page[0].ID != all[0].ID {
		t.Fatal("first page", page)
	}
	if page = managerGet[approvalPage](t, m, owner, path+"?after="+all[0].ID, 200).Items; len(page) != 1 || page[0].ID != all[1].ID {
		t.Fatal("next page", page)
	}
	// A revoked application approves nothing.
	managedCall(t, m, owner, "POST", "/v1/applications/"+m.other+"/revoke", "revoke-app", `{}`, 200)
	managedProblem(t, managedCall(t, m, owner, "POST", "/v1/applications/"+m.other+"/template-approvals", "revoked-app", `{"template":"matrix-base@1"}`, 409), "invalid_transition")

	var ownerID string
	if err := f.db.QueryRow(t.Context(), "SELECT principal_id FROM memberships WHERE tenant_id=$1 AND role='org_owner'", f.ids["org"]).Scan(&ownerID); err != nil {
		t.Fatal(err)
	}
	done, refused := managedAudit(t, f, ownerID)
	if done["application.template_approved "+approval.ID] != 1 || done["application.template_approval_revoked "+approval.ID] != 1 || refused["application.template_approved"] == 0 {
		t.Fatal("audit", done, refused)
	}
}

// TestManagerAgents is the table of a manager's cases (ADR 028 §8).
func TestManagerAgents(t *testing.T) {
	f := newRBACFixture(t)
	m := newManagerArea(t, f)
	owner := f.token(t, "owner")
	f.must(t, "owner", "POST", "/v1/applications/"+m.app+"/template-approvals", `{"template":"matrix-base@1","max_agents":3}`, 201, nil)
	// A second revision, approved for the other application only.
	f.must(t, "owner", "POST", "/v1/templates", strings.ReplaceAll(rbacTemplateBody, "{name}", "matrix-base"), 201, nil)
	f.must(t, "owner", "POST", "/v1/applications/"+m.other+"/template-approvals", `{"template":"matrix-base@2"}`, 201, nil)
	alice := m.token(t, "alice", managerAgentScopes)
	base := "/v1/applications/" + m.app
	create := func(token, team, key, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		return managedCall(t, m, token, "POST", base+"/managed-teams/"+team+"/agents", key, body, want)
	}
	body := func(template, name, assignee string) string {
		return fmt.Sprintf(`{"template":%q,"name":%q,"assignee":%s}`, template, name, assignee)
	}
	bob := fmt.Sprintf(`{"principal_id":%q}`, m.principal["bob"])

	// The templates a manager chooses from.
	templates := managerGet[templatePage](t, m, alice, base+"/manager-templates", 200).Items
	if len(templates) != 1 || templates[0].Template != "matrix-base@1" || templates[0].Resources.VCPUs != 1 || templates[0].Corpora == nil ||
		templates[0].MaxAgents == nil || *templates[0].MaxAgents != 3 || templates[0].Agents != 0 {
		t.Fatal("manager templates", templates)
	}

	// Outside the managed teams: 404; a template not approved for this
	// application, revoked or unknown: 403.
	create(alice, m.c, "team-c", body("matrix-base@1", "Pi", bob), 404)
	create(alice, "team_"+strings.Repeat("0", 32), "team-x", body("matrix-base@1", "Pi", bob), 404)
	create(alice, m.a, "not-approved", body("matrix-base@2", "Pi", bob), 403)
	create(alice, m.a, "unknown", body("nothing@1", "Pi", bob), 403)
	// The assignee: never the caller, another manager, a member of another
	// team or a member from the CLI.
	for who, key := range map[string]string{"alice": "self", "dave": "team-c-member", "frank": "cli-member"} {
		create(alice, m.a, key, body("matrix-base@1", "Pi", fmt.Sprintf(`{"principal_id":%q}`, m.principal[who])), 403)
	}
	// Bodies outside the schema and names outside the rule.
	for i, b := range []string{body("matrix-base@1", "Pi de \u202eahtraM", bob), body("matrix-base@1", strings.Repeat("x", 61), bob), body("matrix-base@1", " Pi", bob),
		body("matrix-base@1", "Pi", `{"team":false}`), body("matrix-base@1", "Pi", `{}`), body("matrix-base@1", "Pi", `{"team":true,"principal_id":"x"}`),
		`{"template":"matrix-base@1","name":"Pi"}`} {
		create(alice, m.a, fmt.Sprint("bad-", i), b, 400)
	}
	// The scope, the caller and the application.
	create(m.token(t, "alice", managerScopes), m.a, "no-scope", body("matrix-base@1", "Pi", bob), 403)
	create(m.token(t, "bob", managerAgentScopes), m.a, "not-manager", body("matrix-base@1", "Pi", bob), 403)
	create(owner, m.a, "owner", body("matrix-base@1", "Pi", bob), 403)
	create(m.backend, m.a, "backend", body("matrix-base@1", "Pi", bob), 403)
	managedCall(t, m, alice, "POST", "/v1/applications/"+m.other+"/managed-teams/"+m.a+"/agents", "other-app", body("matrix-base@1", "Pi", bob), 404)

	// A creation: asleep, visible, manual, named as asked, framed, and
	// given to bob with the three permissions.
	r := create(alice, m.a, "pi-bob", body("matrix-base@1", "Pi de Bob", bob), 202)
	var op controlplane.ManagedAgentOperation
	if err := json.Unmarshal(r.Body.Bytes(), &op); err != nil || op.Status != "PENDING" || op.AssignmentID == "" || r.Header().Get("Retry-After") == "" {
		t.Fatal("creation", r.Body.String(), err)
	}
	if again := create(alice, m.a, "pi-bob", body("matrix-base@1", "Pi de Bob", bob), 202); again.Body.String() != r.Body.String() || again.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatal("replay", again.Body.String())
	}
	create(alice, m.a, "pi-bob", body("matrix-base@1", "Pi de Carol", bob), 422)
	agent := op.AgentID
	got := managerGet[managedAnswer](t, m, alice, base+"/managed-agents/"+agent, 200)
	if got.Name != "Pi de Bob" || got.State != "PROVISIONING" || !got.Framed || got.Template != "matrix-base@1" || !got.Visible || got.Consent != "manual" ||
		len(got.Access) != 1 || got.Access[0].PrincipalID != m.principal["bob"] || got.Access[0].AssignmentID != op.AssignmentID || len(got.Access[0].Permissions) != 3 {
		t.Fatalf("the created agent %+v", got)
	}
	var autoStart bool
	if err := f.db.QueryRow(t.Context(), "SELECT auto_start FROM agent_specs WHERE agent_id=$1", agent).Scan(&autoStart); err != nil || autoStart {
		t.Fatal("asleep", autoStart, err)
	}
	// Being created: settings, assignment and deletion wait.
	managedProblem(t, managedCall(t, m, alice, "PUT", base+"/managed-agents/"+agent+"/name", "early-name", `{"name":"Pi"}`, 409), "agent_unavailable")
	managedProblem(t, managedCall(t, m, alice, "DELETE", base+"/managed-agents/"+agent, "early-delete", "", 409), "agent_unavailable")
	f.provision(t, agent)

	// Bob sees it, and its owner's settings are his.
	bobToken := m.token(t, "bob", personScopes+" owned-agent:configure")
	if r := call(t, f.server, "GET", "/v1/agents/"+agent, bobToken, "", ""); r.Code != 200 || !strings.Contains(r.Body.String(), `"owned":true`) {
		t.Fatal("bob's agent", r.Code, r.Body.String())
	}
	// Listed in team A's agents; not in team B's.
	list := managerGet[managedAgentPage](t, m, alice, base+"/managed-teams/"+m.a+"/agents", 200).Items
	if i := slices.IndexFunc(list, func(v managedAnswer) bool { return v.ID == agent }); i < 0 || !list[i].Framed || list[i].Template != "matrix-base@1" || list[i].Consent != "manual" {
		t.Fatal("team A's agents", list)
	}
	if i := slices.IndexFunc(list, func(v managedAnswer) bool { return v.ID == m.agent }); i < 0 || list[i].Framed {
		t.Fatal("the shared agent is not framed", list)
	}
	if got := managerGet[managedAgentPage](t, m, alice, base+"/managed-teams/"+m.b+"/agents", 200).Items; len(got) != 0 {
		t.Fatal("team B's agents", got)
	}

	// Withdrawal: bob's assignment is revoked, recorded; the agent stays in
	// the team, listed without access.
	r = managedCall(t, m, alice, "POST", base+"/managed-agents/"+agent+"/withdraw", "withdraw", `{}`, 200)
	var withdrawal struct {
		AgentID     string                          `json:"agent_id"`
		Revoked     []string                        `json:"revoked"`
		Revocations []controlplane.AccessRevocation `json:"revocations"`
	}
	if err := json.Unmarshal(r.Body.Bytes(), &withdrawal); err != nil || withdrawal.AgentID != agent || !slices.Equal(withdrawal.Revoked, []string{op.AssignmentID}) ||
		len(withdrawal.Revocations) != 1 || withdrawal.Revocations[0].Kind != "assignment" {
		t.Fatal("withdrawal", r.Body.String())
	}
	if r := call(t, f.server, "GET", "/v1/agents/"+agent, bobToken, "", ""); r.Code != 404 {
		t.Fatal("bob after the withdrawal", r.Code)
	}
	list = managerGet[managedAgentPage](t, m, alice, base+"/managed-teams/"+m.a+"/agents", 200).Items
	if i := slices.IndexFunc(list, func(v managedAnswer) bool { return v.ID == agent }); i < 0 || len(list[i].Access) != 0 {
		t.Fatal("a withdrawn agent stays in the team", list)
	}
	managedProblem(t, managedCall(t, m, alice, "POST", base+"/managed-agents/"+agent+"/withdraw", "withdraw-again", `{}`, 409), "invalid_transition")
	// Assignment: to carol, then refused while she holds it.
	managedCall(t, m, alice, "POST", base+"/managed-agents/"+agent+"/assign", "to-dave", fmt.Sprintf(`{"principal_id":%q}`, m.principal["dave"]), 403)
	managedCall(t, m, alice, "POST", base+"/managed-agents/"+agent+"/assign", "to-alice", fmt.Sprintf(`{"principal_id":%q}`, m.principal["alice"]), 403)
	r = managedCall(t, m, alice, "POST", base+"/managed-agents/"+agent+"/assign", "to-carol", fmt.Sprintf(`{"principal_id":%q}`, m.principal["carol"]), 201)
	if !strings.Contains(r.Body.String(), m.principal["carol"]) {
		t.Fatal("assignment", r.Body.String())
	}
	managedProblem(t, managedCall(t, m, alice, "POST", base+"/managed-agents/"+agent+"/assign", "to-team", `{"team":true}`, 409), "invalid_transition")

	// An agent the manager area did not create: no assignment, withdrawal
	// or deletion (decision 9).
	solo := f.activeAgent(t, f.next())
	f.must(t, "owner", "POST", "/v1/agents/"+solo+"/assignments", fmt.Sprintf(`{"principal_id":%q,"permissions":["read_metadata","invoke","read_content"]}`, m.principal["bob"]), 201, nil)
	managedCall(t, m, alice, "POST", base+"/managed-agents/"+solo+"/withdraw", "solo-withdraw", `{}`, 403)
	managedCall(t, m, alice, "POST", base+"/managed-agents/"+solo+"/assign", "solo-assign", `{"team":true}`, 403)
	managedCall(t, m, alice, "DELETE", base+"/managed-agents/"+solo, "solo-delete", "", 403)
	// Settings: a member's personal agent, framed or not, held only within
	// the managed teams.
	var version int64
	if err := f.db.QueryRow(t.Context(), "SELECT policy_version FROM organizations WHERE id=$1", f.ids["org"]).Scan(&version); err != nil {
		t.Fatal(err)
	}
	r = managedCall(t, m, alice, "PUT", base+"/managed-agents/"+solo+"/name", "solo-name", `{"name":"Pi de Bob"}`, 200)
	if !strings.Contains(r.Body.String(), `"name":"Pi de Bob"`) || !strings.Contains(r.Body.String(), `"framed":false`) {
		t.Fatal("rename", r.Body.String())
	}
	managedCall(t, m, alice, "PUT", base+"/managed-agents/"+solo+"/name", "solo-bidi", `{"name":"Pi \u202e"}`, 400)
	if r = managedCall(t, m, alice, "PUT", base+"/managed-agents/"+solo+"/inbound", "solo-auto", `{"mode":"auto"}`, 200); !strings.Contains(r.Body.String(), `"consent":"auto"`) {
		t.Fatal("consent", r.Body.String())
	}
	var bumped int64
	if err := f.db.QueryRow(t.Context(), "SELECT policy_version FROM organizations WHERE id=$1", f.ids["org"]).Scan(&bumped); err != nil || bumped != version+1 {
		t.Fatal("the policy version", version, bumped, err)
	}
	if r = managedCall(t, m, alice, "PUT", base+"/managed-agents/"+solo+"/visibility", "solo-hide", `{"visible":false}`, 200); !strings.Contains(r.Body.String(), `"visible":false`) {
		t.Fatal("visibility", r.Body.String())
	}
	var after int64
	if err := f.db.QueryRow(t.Context(), "SELECT policy_version FROM organizations WHERE id=$1", f.ids["org"]).Scan(&after); err != nil || after != bumped {
		t.Fatal("a visibility grants no right: no bump", bumped, after, err)
	}
	if r := call(t, f.server, "GET", "/v1/directory/agents", owner, "", ""); r.Code != 200 || strings.Contains(r.Body.String(), solo) {
		t.Fatal("a hidden agent leaves the directory", r.Code)
	}
	managedCall(t, m, alice, "PUT", base+"/managed-agents/"+solo+"/visibility", "solo-bad", `{}`, 400)
	// Held from outside the managed teams: frank, from the CLI, holds the
	// fixture's personal agent; the user and a team hold the shared one.
	for _, held := range []string{m.personal, m.agent} {
		managedCall(t, m, alice, "PUT", base+"/managed-agents/"+held+"/name", "outside-name-"+held, `{"name":"Pi"}`, 403)
		managedCall(t, m, alice, "PUT", base+"/managed-agents/"+held+"/inbound", "outside-inbound-"+held, `{"mode":"auto"}`, 403)
		managedCall(t, m, alice, "PUT", base+"/managed-agents/"+held+"/visibility", "outside-visibility-"+held, `{"visible":false}`, 403)
	}
	// An owner does not hide their own agent, even as a manager.
	own := f.activeAgent(t, f.next())
	f.must(t, "owner", "POST", "/v1/agents/"+own+"/assignments", fmt.Sprintf(`{"principal_id":%q,"permissions":["read_metadata","invoke","read_content"]}`, m.principal["alice"]), 201, nil)
	managedCall(t, m, alice, "PUT", base+"/managed-agents/"+own+"/visibility", "own-hide", `{"visible":false}`, 403)
	managedCall(t, m, alice, "PUT", base+"/managed-agents/"+own+"/name", "own-name", `{"name":"Pi d'Alice"}`, 200)
	// Outside the view: an agent only dave (team C) holds, and another
	// organization's.
	davesAgent := f.activeAgent(t, f.next())
	f.must(t, "owner", "POST", "/v1/agents/"+davesAgent+"/assignments", fmt.Sprintf(`{"principal_id":%q,"permissions":["read_metadata"]}`, m.principal["dave"]), 201, nil)
	for _, unseen := range []string{davesAgent, "agt_" + strings.Repeat("0", 32)} {
		managerGet[any](t, m, alice, base+"/managed-agents/"+unseen, 404)
		managedCall(t, m, alice, "PUT", base+"/managed-agents/"+unseen+"/name", "unseen-"+unseen, `{"name":"Pi"}`, 404)
		managedCall(t, m, alice, "DELETE", base+"/managed-agents/"+unseen, "unseen-delete-"+unseen, "", 404)
		managedCall(t, m, alice, "POST", base+"/managed-agents/"+unseen+"/withdraw", "unseen-withdraw-"+unseen, `{}`, 404)
	}

	// The approval's cap: three agents at once (pi-bob is one).
	team := create(alice, m.a, "team-1", body("matrix-base@1", "Pi de l'équipe", `{"team":true}`), 202)
	var teamOp controlplane.ManagedAgentOperation
	if err := json.Unmarshal(team.Body.Bytes(), &teamOp); err != nil {
		t.Fatal(err)
	}
	create(alice, m.a, "team-2", body("matrix-base@1", "Pi 2", `{"team":true}`), 202)
	managedProblem(t, create(alice, m.a, "team-3", body("matrix-base@1", "Pi 3", `{"team":true}`), 409), "approval_cap_reached")
	// A deletion counts until it completes.
	f.provision(t, teamOp.AgentID)
	r = managedCall(t, m, alice, "DELETE", base+"/managed-agents/"+teamOp.AgentID, "delete-team-1", "", 202)
	if !strings.Contains(r.Body.String(), `"status":"PENDING"`) || r.Header().Get("Retry-After") == "" {
		t.Fatal("deletion", r.Body.String())
	}
	if again := managedCall(t, m, alice, "DELETE", base+"/managed-agents/"+teamOp.AgentID, "delete-team-1-again", "", 202); again.Body.String() != r.Body.String() {
		t.Fatal("the same deletion", again.Body.String())
	}
	managedProblem(t, create(alice, m.a, "team-3", body("matrix-base@1", "Pi 3", `{"team":true}`), 409), "approval_cap_reached")
	if _, err := f.db.Exec(t.Context(), "UPDATE agents SET phase='DELETED' WHERE id=$1", teamOp.AgentID); err != nil {
		t.Fatal(err)
	}
	managerGet[any](t, m, alice, base+"/managed-agents/"+teamOp.AgentID, 404)
	create(alice, m.a, "team-3", body("matrix-base@1", "Pi 3", `{"team":true}`), 202)

	// Held outside by an administrator's assignment: no deletion, no setting.
	f.must(t, "owner", "POST", "/v1/agents/"+agent+"/assignments", fmt.Sprintf(`{"principal_id":%q,"permissions":["read_metadata"]}`, m.principal["frank"]), 201, nil)
	managedCall(t, m, alice, "DELETE", base+"/managed-agents/"+agent, "outside-delete", "", 403)
	managedCall(t, m, alice, "PUT", base+"/managed-agents/"+agent+"/name", "outside-framed", `{"name":"Pi"}`, 403)

	// A revoked approval: no more creations; its agents stay manageable.
	var approvals approvalPage
	f.must(t, "owner", "GET", base+"/template-approvals", "", 200, &approvals)
	if len(approvals.Items) != 1 || approvals.Items[0].Agents != 3 {
		t.Fatal("approvals", approvals.Items)
	}
	f.must(t, "owner", "POST", base+"/template-approvals/"+approvals.Items[0].ID+"/revoke", `{}`, 200, nil)
	create(alice, m.a, "after-revoke", body("matrix-base@1", "Pi 4", `{"team":true}`), 403)
	if got := managerGet[templatePage](t, m, alice, base+"/manager-templates", 200).Items; len(got) != 0 {
		t.Fatal("a revoked approval is not offered", got)
	}
	managedCall(t, m, alice, "POST", base+"/managed-agents/"+agent+"/withdraw", "withdraw-after-revoke", `{}`, 200)

	// No content: an invocation bob made reaches no manager's answer.
	f.static["bob-managed"] = bobToken
	solosInvocation := ""
	{
		var inv controlplane.Invocation
		f.must(t, "bob-managed", "POST", "/v1/agents/"+solo+"/invocations", `{"content":[{"type":"text","text":"private question"}]}`, 202, &inv)
		solosInvocation = inv.ID
	}
	for _, path := range []string{"/manager-templates", "/managed-agents/" + solo, "/managed-agents/" + agent, "/managed-teams/" + m.a + "/agents"} {
		r := call(t, f.server, "GET", base+path, alice, "", "")
		if r.Code != 200 || strings.Contains(r.Body.String(), solosInvocation) || strings.Contains(r.Body.String(), "private") {
			t.Fatal(path, r.Code, r.Body.String())
		}
	}

	// The audit: each action with the manager as actor, in the application's
	// trail and in the agent's; refused attempts too.
	done, refused := managedAudit(t, f, m.principal["alice"])
	for _, want := range []string{"application.agent_created " + agent, "agent.created " + agent, "assignment.created " + agent,
		"application.agent_withdrawn " + agent, "assignment.revoked " + agent, "application.agent_assigned " + agent,
		"application.agent_renamed " + solo, "agent.renamed " + solo, "application.agent_consent_changed " + solo, "agent.inbound_changed " + solo,
		"application.agent_visibility_changed " + solo, "agent.visibility_changed " + solo,
		"application.agent_deleted " + teamOp.AgentID, "agent.delete_requested " + teamOp.AgentID} {
		if done[want] == 0 {
			t.Error("no event", want)
		}
	}
	if done["application.agent_deleted "+teamOp.AgentID] != 1 || done["application.agent_created "+agent] != 1 {
		t.Error("events counted once", done)
	}
	for _, action := range []string{"application.agent_created", "application.agent_assigned", "application.agent_withdrawn", "application.agent_deleted",
		"application.agent_renamed", "application.agent_consent_changed", "application.agent_visibility_changed"} {
		if refused[action] == 0 {
			t.Error("no refused attempt", action)
		}
	}
}

// managedRequest is a request safe to send from several goroutines.
func managedRequest(m *managerArea, token, path, key, body string) int {
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Idempotency-Key", key)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	m.f.server.ServeHTTP(w, r)
	if w.Code != 202 {
		var p struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &p)
		return -w.Code*1000 - len(p.Code)
	}
	return 202
}

// Concurrent creations never exceed the organization's quota nor an
// approval's cap: the organization's row, the host and the quota lock, in
// ADR 021's order.
func TestConcurrentManagedCreations(t *testing.T) {
	f := newRBACFixture(t)
	m := newManagerArea(t, f)
	alice := m.token(t, "alice", managerAgentScopes)
	path := "/v1/applications/" + m.app + "/managed-teams/" + m.a + "/agents"
	run := func(n int, prefix string) (created int, codes []string) {
		var wg sync.WaitGroup
		var mu sync.Mutex
		for i := range n {
			wg.Go(func() {
				code := managedRequest(m, alice, path, fmt.Sprint(prefix, i), fmt.Sprintf(`{"template":"matrix-base@1","name":"Pi %s %d","assignee":{"team":true}}`, prefix, i))
				mu.Lock()
				defer mu.Unlock()
				if code == 202 {
					created++
				} else {
					codes = append(codes, fmt.Sprint(code))
				}
			})
		}
		wg.Wait()
		return created, codes
	}
	f.must(t, "owner", "POST", "/v1/applications/"+m.app+"/template-approvals", `{"template":"matrix-base@1","max_agents":3}`, 201, nil)
	if created, codes := run(8, "cap-"); created != 3 {
		t.Fatal("past the approval's cap", created, codes)
	}
	var approvals approvalPage
	f.must(t, "owner", "GET", "/v1/applications/"+m.app+"/template-approvals", "", 200, &approvals)
	f.must(t, "owner", "POST", "/v1/applications/"+m.app+"/template-approvals/"+approvals.Items[0].ID+"/revoke", `{}`, 200, nil)
	f.must(t, "owner", "POST", "/v1/applications/"+m.app+"/template-approvals", `{"template":"matrix-base@1"}`, 201, nil)
	var status controlplane.OrganizationQuotaStatus
	f.must(t, "owner", "GET", "/v1/organizations/current/quotas", "", 200, &status)
	r := call(t, f.server, "PUT", "/v1/organizations/"+f.ids["org"]+"/quotas", f.token(t, "platform"), f.next(), fmt.Sprintf(`{"max_agents":%d}`, status.Usage.Agents+2))
	if r.Code != 200 {
		t.Fatal("quota", r.Code, r.Body.String())
	}
	created, codes := run(8, "quota-")
	if created != 2 {
		t.Fatal("past the organization's quota", created, codes)
	}
	r = call(t, f.server, "POST", path, alice, "past-quota", `{"template":"matrix-base@1","name":"Pi","assignee":{"team":true}}`)
	var p quotaProblemBody
	if r.Code != 409 || json.Unmarshal(r.Body.Bytes(), &p) != nil || p.Code != "organization_quota_exceeded" || p.Quota != "max_agents" {
		t.Fatal("the quota's answer", r.Code, r.Body.String())
	}
	f.must(t, "owner", "GET", "/v1/organizations/current/quotas", "", 200, &status)
	if status.Usage.Agents != *status.Limits.MaxAgents {
		t.Fatal("usage", status.Usage, *status.Limits.MaxAgents)
	}
}

// What the organization or its host can no longer serve refuses a manager's
// creation as a deployment plan's would, but a disabled model alias, which
// answers 409, never 404 (ADR 028 §8); nothing is reserved.
func TestManagedCreationRefusals(t *testing.T) {
	f := newRBACFixture(t)
	m := newManagerArea(t, f)
	alice := m.token(t, "alice", managerAgentScopes)
	base := "/v1/applications/" + m.app
	create := func(template, key string, want int, code string) *httptest.ResponseRecorder {
		t.Helper()
		r := managedCall(t, m, alice, "POST", base+"/managed-teams/"+m.a+"/agents", key,
			fmt.Sprintf(`{"template":%q,"name":"Pi","assignee":{"team":true}}`, template), want)
		managedProblem(t, r, code)
		return r
	}
	count := func() (n int) {
		t.Helper()
		if err := f.db.QueryRow(t.Context(), "SELECT count(*) FROM managed_agent_frames").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// A revision whose model alias is then disabled.
	alias := rbacFreshAlias(t, f)["fresh"]
	f.must(t, "owner", "POST", "/v1/templates", strings.Replace(strings.ReplaceAll(rbacTemplateBody, "{name}", "matrix-model"), `"resources"`, `"llm_profile":"`+alias+`","resources"`, 1), 201, nil)
	for _, template := range []string{"matrix-base@1", "matrix-model@1"} {
		f.must(t, "owner", "POST", base+"/template-approvals", `{"template":"`+template+`"}`, 201, nil)
	}
	f.must(t, "owner", "POST", "/v1/llm/aliases/"+alias+"/disable", `{}`, 200, nil)
	create("matrix-model@1", "alias", 409, "invalid_transition")
	// A host without room for its volume: its storage limit is what its
	// agents already reserve.
	var reserved int64
	if err := f.db.QueryRow(t.Context(), `SELECT coalesce(sum(x.volume_mib+x.reserved_growth_mib),0) FROM agent_specs x JOIN agents a ON a.id=x.agent_id
        WHERE x.host_id='local' AND a.phase<>'DELETED'`).Scan(&reserved); err != nil {
		t.Fatal(err)
	}
	if err := f.l.store.ConfigureHostStorage(t.Context(), "local", max(reserved, 64)); err != nil {
		t.Fatal(err)
	}
	var shortfall struct {
		Resource string `json:"resource"`
	}
	r := create("matrix-base@1", "host", 409, "deployment_capacity_exceeded")
	if err := json.Unmarshal(r.Body.Bytes(), &shortfall); err != nil || shortfall.Resource != "host_storage_mib" {
		t.Fatal("the host's shortfall", r.Body.String())
	}
	if err := f.l.store.ConfigureHostStorage(t.Context(), "local", 1<<20); err != nil {
		t.Fatal(err)
	}
	// Its harness release deprecated.
	var releases struct{ Items []controlplane.HarnessRelease }
	f.must(t, "platform", "GET", "/v1/harness-releases?limit=200", "", 200, &releases)
	i := slices.IndexFunc(releases.Items, func(r controlplane.HarnessRelease) bool { return r.Name == "reference" && r.Version == "1.0.0" })
	if i < 0 {
		t.Fatal("no reference release", releases.Items)
	}
	f.must(t, "platform", "POST", "/v1/harness-releases/"+releases.Items[i].ID+"/deprecate", `{}`, 200, nil)
	create("matrix-base@1", "harness", 422, "harness_unavailable")
	if n := count(); n != 0 {
		t.Fatal("a refused creation reserved", n)
	}
}
