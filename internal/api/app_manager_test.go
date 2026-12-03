package api

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
)

// The manager area (ADR 027): a person named in an applied policy's
// manager_ids manages that policy's active allowed teams, for the
// application whose token they hold.

const (
	personScopes  = "openid email org:read member:accept member:invite agent:read agent:invoke agent:content:read"
	managerScopes = personScopes + " managed-team:read managed-member:read managed-member:manage"
)

type managedTeamAnswer struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Status    string   `json:"status"`
	PolicyIDs []string `json:"policy_ids"`
}

type managedMemberAnswer struct {
	ActivationID string            `json:"activation_id"`
	PrincipalID  string            `json:"principal_id"`
	DisplayName  string            `json:"display_name"`
	Email        string            `json:"email"`
	Status       string            `json:"status"`
	Manager      bool              `json:"manager"`
	PolicyID     string            `json:"policy_id"`
	TeamID       string            `json:"team_id"`
	Version      int64             `json:"version"`
	State        string            `json:"state"`
	Agents       map[string]string `json:"agents"`
}

type managedAccessAnswer struct {
	AssignmentID string   `json:"assignment_id"`
	PrincipalID  string   `json:"principal_id"`
	TeamID       string   `json:"team_id"`
	Permissions  []string `json:"permissions"`
	PolicyID     string   `json:"policy_id"`
}

type managedAgentAnswer struct {
	ID     string                `json:"id"`
	Name   string                `json:"name"`
	State  string                `json:"state"`
	Access []managedAccessAnswer `json:"access"`
}

// managerArea is an application with two policies, as an application
// usually has them: "accueil" activated its first members, the manager
// among them; "equipe" names the manager over teams A and B. Team C is
// allowed by accueil only.
type managerArea struct {
	f                     *rbacFixture
	app, issuer, backend  string
	other                 string // a second application of the organization
	a, b, c               string // teams
	accueil, equipe       string // policies
	agent, personal       string // the shared agent, and an agent assigned to bob directly
	activation, principal map[string]string
}

// token signs an access token of the area's application for subject.
func (m *managerArea) token(t *testing.T, subject, scope string) string {
	t.Helper()
	return signAppTokenWith(t, m.issuer, subject, map[string]any{"scope": scope})
}

func (m *managerArea) plan(t *testing.T, spec controlplane.PolicySpec) string {
	t.Helper()
	var policy controlplane.AssignmentPolicy
	m.f.must(t, "owner", "POST", "/v1/assignment-policies/plan", stringify(spec), 201, &policy)
	m.f.must(t, "owner", "POST", "/v1/assignment-policies/"+policy.ID+"/apply", "{}", 200, nil)
	return policy.ID
}

// join invites subject into team with policy, as inviter (a token, or ""
// for the owner), and accepts.
func (m *managerArea) join(t *testing.T, inviter, subject, policy, team string) {
	t.Helper()
	body := stringify(controlplane.InviteInput{Email: subject + "@example.test", PolicyID: policy, TeamID: team, ExpiresAt: time.Now().Add(time.Hour).UTC().Truncate(time.Second)})
	var invitation controlplane.Invitation
	if inviter == "" {
		m.f.must(t, "owner", "POST", "/v1/applications/"+m.app+"/invitations", body, 201, &invitation)
	} else {
		r := call(t, m.f.server, "POST", "/v1/applications/"+m.app+"/invitations", inviter, m.f.next(), body)
		if r.Code != 201 || json.Unmarshal(r.Body.Bytes(), &invitation) != nil {
			t.Fatal("invite", subject, r.Code, r.Body.String())
		}
	}
	r := call(t, m.f.server, "POST", "/v1/applications/"+m.app+"/accept", m.token(t, subject, personScopes), m.f.next(), stringify(controlplane.AcceptInvitation{Proof: invitation.Proof}))
	var a controlplane.Activation
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &a) != nil {
		t.Fatal("accept", subject, r.Code, r.Body.String())
	}
	m.activation[subject], m.principal[subject] = a.ID, a.PrincipalID
}

func newManagerArea(t *testing.T, f *rbacFixture) *managerArea {
	t.Helper()
	v := appFixture(t, f)
	m := &managerArea{f: f, app: v["app"], issuer: v["issuer"], backend: v["backend"], a: v["team"],
		b: rbacFreshTeam(t, f)["fresh"], c: rbacFreshTeam(t, f)["fresh"], agent: f.ids["agent"],
		activation: map[string]string{}, principal: map[string]string{}}
	m.other = appFixture(t, f)["app"]
	shared := controlplane.PolicySlot{Name: "support", TeamID: m.a, AgentID: m.agent, Permissions: []string{"read_metadata", "invoke", "read_content"}}
	m.accueil = m.plan(t, controlplane.PolicySpec{ApplicationID: m.app, AllowedTeams: []string{m.a, m.b, m.c}, OnExhaustion: "refuse", Slots: []controlplane.PolicySlot{shared}})
	m.join(t, "", "alice", m.accueil, m.a)
	m.equipe = m.plan(t, controlplane.PolicySpec{ApplicationID: m.app, AllowedTeams: []string{m.a, m.b}, ManagerIDs: []string{m.principal["alice"]}, OnExhaustion: "refuse", Slots: []controlplane.PolicySlot{shared}})
	m.join(t, m.token(t, "alice", personScopes), "bob", m.equipe, m.a)
	m.join(t, "", "carol", m.accueil, m.a)
	m.join(t, "", "dave", m.accueil, m.c)
	// frank is in team A from the CLI, not from the application.
	frank := f.member(t, "agent_user").PrincipalID
	m.principal["frank"] = frank
	f.must(t, "owner", "POST", "/v1/teams/"+m.a+"/members", teamMemberBody(frank), 201, nil)
	// An agent assigned to bob directly, and to frank.
	m.personal = f.activeAgent(t, f.next())
	for _, who := range []string{"bob", "frank"} {
		f.must(t, "owner", "POST", "/v1/agents/"+m.personal+"/assignments", fmt.Sprintf(`{"principal_id":%q,"permissions":["read_metadata"]}`, m.principal[who]), 201, nil)
	}
	return m
}

func managerGet[T any](t *testing.T, m *managerArea, token, path string, want int) T {
	t.Helper()
	r := call(t, m.f.server, "GET", path, token, "", "")
	var out T
	if r.Code != want {
		t.Fatalf("GET %s: %d, want %d: %s", path, r.Code, want, r.Body.String())
	}
	if want == 200 {
		if err := json.Unmarshal(r.Body.Bytes(), &out); err != nil {
			t.Fatal(path, err)
		}
	}
	return out
}

func managedMembers(t *testing.T, m *managerArea, token, team string) map[string]managedMemberAnswer {
	t.Helper()
	page := managerGet[struct{ Items []managedMemberAnswer }](t, m, token, "/v1/applications/"+m.app+"/managed-teams/"+team+"/members", 200)
	out := map[string]managedMemberAnswer{}
	for _, v := range page.Items {
		for who, id := range m.activation {
			if id == v.ActivationID {
				out[who] = v
			}
		}
	}
	if len(out) != len(page.Items) {
		t.Fatalf("members %+v include an activation of no fixture member", page.Items)
	}
	return out
}

func memberNames(members map[string]managedMemberAnswer) []string {
	var names []string
	for who := range members {
		names = append(names, who)
	}
	slices.Sort(names)
	return names
}

func TestManagerAreaViews(t *testing.T) {
	f := newRBACFixture(t)
	m := newManagerArea(t, f)
	alice := m.token(t, "alice", managerScopes)
	base := "/v1/applications/" + m.app

	// The managed teams: A and B through equipe; C, allowed by accueil
	// only, is not one.
	teams := managerGet[struct{ Items []managedTeamAnswer }](t, m, alice, base+"/managed-teams", 200).Items
	want := []string{m.a, m.b}
	slices.Sort(want)
	if len(teams) != 2 || teams[0].ID != want[0] || teams[1].ID != want[1] {
		t.Fatalf("managed teams %+v, want %v", teams, want)
	}
	for _, team := range teams {
		if team.Status != "active" || team.Name == "" || !slices.Equal(team.PolicyIDs, []string{m.equipe}) {
			t.Fatalf("managed team %+v", team)
		}
	}

	// Team A's members: the application's activations in A, whatever their
	// policy; not dave (team C), not frank (from the CLI).
	members := managedMembers(t, m, alice, m.a)
	if got := memberNames(members); !slices.Equal(got, []string{"alice", "bob", "carol"}) {
		t.Fatalf("team A's members %v", got)
	}
	for who, v := range members {
		if v.Email != who+"@example.test" || v.Status != "active" || v.TeamID != m.a || v.Version != 1 || v.State != "ready" || v.Manager != (who == "alice") || v.PrincipalID != m.principal[who] {
			t.Fatalf("%s: %+v", who, v)
		}
	}
	if members["bob"].PolicyID != m.equipe || members["carol"].PolicyID != m.accueil || members["bob"].Agents["support"] != m.agent {
		t.Fatalf("policies and slots %+v", members)
	}
	if got := managedMembers(t, m, alice, m.b); len(got) != 0 {
		t.Fatal("team B's members", got)
	}
	// Pages in activation order.
	ids := []string{members["alice"].ActivationID, members["bob"].ActivationID, members["carol"].ActivationID}
	slices.Sort(ids)
	first := managerGet[struct{ Items []managedMemberAnswer }](t, m, alice, base+"/managed-teams/"+m.a+"/members?limit=1", 200).Items
	next := managerGet[struct{ Items []managedMemberAnswer }](t, m, alice, base+"/managed-teams/"+m.a+"/members?limit=2&after="+ids[0], 200).Items
	if len(first) != 1 || first[0].ActivationID != ids[0] || len(next) != 2 || next[0].ActivationID != ids[1] || next[1].ActivationID != ids[2] {
		t.Fatal("pages", first, next)
	}
	managerGet[any](t, m, alice, base+"/managed-teams/"+m.a+"/members?limit=101", 400)

	// Team A's agents: the shared agent through the team's grants, and the
	// agent assigned to bob; frank's access to it is not shown.
	agents := managerGet[struct{ Items []managedAgentAnswer }](t, m, alice, base+"/managed-teams/"+m.a+"/agents", 200).Items
	byID := map[string]managedAgentAnswer{}
	for _, a := range agents {
		byID[a.ID] = a
	}
	if len(agents) != 2 || byID[m.agent].ID == "" || byID[m.personal].ID == "" {
		t.Fatalf("team A's agents %+v", agents)
	}
	for _, access := range byID[m.agent].Access {
		if access.TeamID != m.a || access.PrincipalID != "" || access.PolicyID == "" || len(access.Permissions) != 3 {
			t.Fatalf("shared agent access %+v", access)
		}
	}
	if len(byID[m.agent].Access) != 2 {
		t.Fatalf("the shared agent's grants, one per policy: %+v", byID[m.agent].Access)
	}
	if access := byID[m.personal].Access; len(access) != 1 || access[0].PrincipalID != m.principal["bob"] || access[0].TeamID != "" || !slices.Equal(access[0].Permissions, []string{"read_metadata"}) {
		t.Fatalf("bob's agent access %+v", access)
	}
	if got := managerGet[struct{ Items []managedAgentAnswer }](t, m, alice, base+"/managed-teams/"+m.b+"/agents", 200).Items; len(got) != 0 {
		t.Fatal("team B's agents", got)
	}

	// No content: bob's invocation and its result appear in no view.
	f.static["bob-manager"] = m.token(t, "bob", personScopes)
	inv := f.invoke(t, "bob-manager")
	f.complete(t, inv)
	for _, path := range []string{"/managed-teams", "/managed-teams/" + m.a + "/members", "/managed-teams/" + m.a + "/agents"} {
		r := call(t, f.server, "GET", base+path, alice, "", "")
		if r.Code != 200 || strings.Contains(r.Body.String(), inv) || strings.Contains(r.Body.String(), "private") || strings.Contains(r.Body.String(), "admitted_work") {
			t.Fatal(path, r.Code, r.Body.String())
		}
	}

	// Outside the managed scope: 404, as what does not exist.
	for _, path := range []string{"/managed-teams/" + m.c + "/members", "/managed-teams/" + m.c + "/agents", "/managed-teams/team_" + strings.Repeat("0", 32) + "/members"} {
		managerGet[any](t, m, alice, base+path, 404)
	}
	managerGet[any](t, m, alice, "/v1/applications/"+m.other+"/managed-teams", 404)

	// Scopes: each route needs its own; a token without them is unchanged.
	six := m.token(t, "alice", personScopes)
	teamOnly := m.token(t, "alice", personScopes+" managed-team:read")
	managerGet[any](t, m, six, base+"/managed-teams", 403)
	managerGet[any](t, m, six, base+"/managed-teams/"+m.a+"/members", 403)
	managerGet[any](t, m, teamOnly, base+"/managed-teams", 200)
	managerGet[any](t, m, teamOnly, base+"/managed-teams/"+m.a+"/agents", 200)
	managerGet[any](t, m, teamOnly, base+"/managed-teams/"+m.a+"/members", 403)
	managerGet[any](t, m, six, "/v1/agents/"+m.agent, 200)

	// A member who manages nothing gets 403, whatever its token asks.
	bob := m.token(t, "bob", managerScopes)
	managerGet[any](t, m, bob, base+"/managed-teams", 403)
	managerGet[any](t, m, bob, base+"/managed-teams/"+m.a+"/members", 403)
	// Other credentials: the organization's owner, the backend, another
	// organization.
	for _, token := range []string{f.token(t, "owner"), m.backend, f.token(t, "foreign")} {
		managerGet[any](t, m, token, base+"/managed-teams", 403)
		managerGet[any](t, m, token, base+"/managed-teams/"+m.a+"/members", 403)
	}

	// An administrator's role widens nothing: the organization-wide routes
	// refuse the application token, whatever it asks; the manager routes
	// still show the managed teams only.
	f.must(t, "owner", "POST", "/v1/members/"+m.principal["alice"]+"/role", `{"role":"org_admin"}`, 200, nil)
	wide := m.token(t, "alice", managerScopes+" team:read member:read member:manage team:manage")
	for _, path := range []string{"/v1/teams", "/v1/members", "/v1/teams/" + m.c + "/members", "/v1/applications/" + m.app + "/activations"} {
		managerGet[any](t, m, wide, path, 403)
	}
	if got := managerGet[struct{ Items []managedTeamAnswer }](t, m, wide, base+"/managed-teams", 200).Items; len(got) != 2 {
		t.Fatal("an administrator's managed teams", got)
	}

	// A manager no longer in manager_ids loses the area at the next request,
	// with the same token.
	if _, err := f.db.Exec(t.Context(), `UPDATE app_policies SET spec=spec-'manager_ids' WHERE id=$1`, m.equipe); err != nil {
		t.Fatal(err)
	}
	managerGet[any](t, m, alice, base+"/managed-teams", 403)
	managerGet[any](t, m, alice, base+"/managed-teams/"+m.a+"/members", 403)
}

// managerEvent posts a manager's event on an activation.
func managerEvent(t *testing.T, m *managerArea, token, who, action, key, body string, want int) *httptest.ResponseRecorder {
	t.Helper()
	path := "/v1/applications/" + m.app + "/activations/" + m.activation[who] + "/" + action
	r := call(t, m.f.server, "POST", path, token, key, body)
	if r.Code != want {
		t.Fatalf("%s %s as key %q: %d, want %d: %s", action, who, key, r.Code, want, r.Body.String())
	}
	return r
}

func TestManagerAreaActions(t *testing.T) {
	f := newRBACFixture(t)
	m := newManagerArea(t, f)
	alice := m.token(t, "alice", managerScopes)
	transfer := func(version int, team string) string {
		return fmt.Sprintf(`{"version":%d,"team_id":%q}`, version, team)
	}

	// A transfer between managed teams, on the activation's event path.
	r := managerEvent(t, m, alice, "bob", "transfer", "move-bob", transfer(2, m.b), 200)
	var moved controlplane.Activation
	if err := json.Unmarshal(r.Body.Bytes(), &moved); err != nil || moved.TeamID != m.b || moved.Version != 2 || moved.State != "ready" || moved.PrincipalID != m.principal["bob"] {
		t.Fatal("transfer", r.Body.String(), err)
	}
	if !strings.Contains(r.Body.String(), `"revocations"`) {
		t.Fatal("a transfer out of a team reports its revocation", r.Body.String())
	}
	again := managerEvent(t, m, alice, "bob", "transfer", "move-bob", transfer(2, m.b), 200)
	if again.Body.String() != r.Body.String() || again.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatal("replay", again.Body.String())
	}
	managerEvent(t, m, alice, "bob", "transfer", "move-bob", transfer(3, m.a), 422)
	managerEvent(t, m, alice, "bob", "transfer", "stale", transfer(2, m.a), 409)
	managerEvent(t, m, alice, "bob", "transfer", "older", transfer(1, m.a), 409)
	managerEvent(t, m, alice, "bob", "transfer", "same", transfer(2, m.b), 200)
	if got := memberNames(managedMembers(t, m, alice, m.b)); !slices.Equal(got, []string{"bob"}) {
		t.Fatal("team B after the transfer", got)
	}
	if got := memberNames(managedMembers(t, m, alice, m.a)); !slices.Equal(got, []string{"alice", "carol"}) {
		t.Fatal("team A after the transfer", got)
	}
	memberships := map[string]string{}
	rows, err := f.db.Query(t.Context(), `SELECT team_id,status FROM team_memberships WHERE principal_id=$1`, m.principal["bob"])
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var team, status string
		if err := rows.Scan(&team, &status); err != nil {
			t.Fatal(err)
		}
		memberships[team] = status
	}
	rows.Close()
	if memberships[m.a] != "revoked" || memberships[m.b] != "active" {
		t.Fatal("bob's team memberships", memberships)
	}

	// The destination must be a managed team allowed by the activation's
	// own policy: C is allowed by accueil, but alice does not manage it.
	managerEvent(t, m, alice, "bob", "transfer", "to-c", transfer(3, m.c), 403)
	managerEvent(t, m, alice, "carol", "transfer", "carol-to-c", transfer(2, m.c), 403)
	managerEvent(t, m, alice, "carol", "transfer", "carol-unknown", transfer(2, "team_"+strings.Repeat("0", 32)), 403)
	managerEvent(t, m, alice, "carol", "transfer", "carol-to-b", transfer(2, m.b), 200)
	// Outside the managed teams: dave in C.
	managerEvent(t, m, alice, "dave", "transfer", "dave", transfer(2, m.b), 404)
	managerEvent(t, m, alice, "dave", "disable", "dave-off", `{"version":2}`, 404)
	// Never on oneself, nor on another manager.
	managerEvent(t, m, alice, "alice", "transfer", "self", transfer(2, m.b), 403)
	managerEvent(t, m, alice, "alice", "disable", "self-off", `{"version":2}`, 403)
	m.plan(t, controlplane.PolicySpec{ApplicationID: m.app, AllowedTeams: []string{m.b}, ManagerIDs: []string{m.principal["carol"]}, OnExhaustion: "refuse",
		Slots: []controlplane.PolicySlot{{Name: "support", TeamID: m.b, AgentID: m.agent, Permissions: []string{"read_metadata"}}}})
	managerEvent(t, m, alice, "carol", "transfer", "peer", transfer(3, m.a), 403)
	if v := managedMembers(t, m, alice, m.b)["carol"]; !v.Manager {
		t.Fatal("carol is now a manager", v)
	}

	// The scope, the request and the caller.
	managerEvent(t, m, m.token(t, "alice", personScopes+" managed-team:read managed-member:read"), "bob", "transfer", "no-scope", transfer(3, m.a), 403)
	managerEvent(t, m, m.token(t, "dave", managerScopes), "bob", "transfer", "not-manager", transfer(3, m.a), 403)
	managerEvent(t, m, m.backend, "bob", "transfer", "backend", transfer(3, m.a), 403)
	managerEvent(t, m, f.token(t, "owner"), "bob", "transfer", "owner", transfer(3, m.a), 403)
	managerEvent(t, m, alice, "bob", "transfer", "", transfer(3, m.a), 400)
	for i, body := range []string{`{"version":0,"team_id":"` + m.a + `"}`, `{"version":3}`, `{"version":3,"team_id":"` + m.a + `","disabled":true}`, `{"team_id":"` + m.a + `"}`} {
		managerEvent(t, m, alice, "bob", "transfer", fmt.Sprint("bad-", i), body, 400)
	}
	managerEvent(t, m, alice, "bob", "disable", "bad-disable", `{"version":3,"team_id":"`+m.a+`"}`, 400)

	// A member the backend moves out of the managed teams leaves the area.
	r = call(t, f.server, "PUT", "/v1/applications/"+m.app+"/activations/"+m.activation["carol"], m.backend, "backend-carol", transfer(3, m.c))
	if r.Code != 200 {
		t.Fatal("backend transfer", r.Code, r.Body.String())
	}
	managerEvent(t, m, alice, "carol", "transfer", "carol-gone", transfer(4, m.b), 404)

	// A departure: bob's membership ends, his tokens get 401, and a replay
	// still answers.
	bob := m.token(t, "bob", personScopes)
	if r := call(t, f.server, "GET", "/v1/organizations/current", bob, "", ""); r.Code != 200 {
		t.Fatal("bob before", r.Code)
	}
	r = managerEvent(t, m, alice, "bob", "disable", "bob-leaves", `{"version":3}`, 200)
	var left controlplane.Activation
	if err := json.Unmarshal(r.Body.Bytes(), &left); err != nil || !left.Disabled || left.State != "disabled" || left.Version != 3 || !strings.Contains(r.Body.String(), `"admitted_work"`) {
		t.Fatal("departure", r.Body.String(), err)
	}
	if r := call(t, f.server, "GET", "/v1/organizations/current", bob, "", ""); r.Code != 401 {
		t.Fatal("bob after", r.Code)
	}
	if again := managerEvent(t, m, alice, "bob", "disable", "bob-leaves", `{"version":3}`, 200); again.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatal("departure replay")
	}
	managerEvent(t, m, alice, "bob", "disable", "bob-again", `{"version":4}`, 404)
	managerEvent(t, m, alice, "bob", "transfer", "bob-back", transfer(4, m.a), 404)
	if got := managedMembers(t, m, alice, m.b); len(got) != 0 {
		t.Fatal("team B after the departure", memberNames(got))
	}

	// The audit: each new event with the manager as actor, and the refused
	// attempts at both routes.
	r = call(t, f.server, "GET", "/v1/audit?limit=200", f.token(t, "owner"), "", "")
	var page controlplane.AuditPage
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &page) != nil {
		t.Fatal("audit", r.Code, r.Body.String())
	}
	done, refused := map[string]int{}, map[string]int{}
	for _, e := range page.Items {
		if e.Actor != m.principal["alice"] {
			continue
		}
		switch e.Outcome {
		case "done":
			done[e.Action+" "+e.Target]++
		case "refused":
			refused[e.Action]++
		}
	}
	if done["application.member_transferred "+m.activation["bob"]] != 1 || done["application.member_transferred "+m.activation["carol"]] != 1 ||
		done["application.member_disabled "+m.activation["bob"]] != 1 {
		t.Fatal("done events", done)
	}
	if refused["application.member_transferred"] == 0 || refused["application.member_disabled"] == 0 {
		t.Fatal("refused attempts", refused)
	}
}

// rbacManagerArea is the matrix's manager area, built once per fixture.
func rbacManagerArea(t *testing.T, f *rbacFixture) *managerArea {
	t.Helper()
	if f.ids["manager_app"] == "" {
		m := newManagerArea(t, f)
		f.ids["manager_app"], f.ids["manager_issuer"], f.ids["manager_backend"] = m.app, m.issuer, m.backend
		f.ids["manager_team"], f.ids["manager_team_b"], f.ids["manager_policy"] = m.a, m.b, m.accueil
	}
	return &managerArea{f: f, app: f.ids["manager_app"], issuer: f.ids["manager_issuer"], backend: f.ids["manager_backend"],
		a: f.ids["manager_team"], b: f.ids["manager_team_b"], accueil: f.ids["manager_policy"], activation: map[string]string{}, principal: map[string]string{}}
}

// rbacManagerFixture gives the matrix's application columns the manager
// area's: its manager, whose token asks for the manager scopes, and its
// backend.
func rbacManagerFixture(t *testing.T, f *rbacFixture) map[string]string {
	m := rbacManagerArea(t, f)
	return map[string]string{"token@app-member": m.token(t, "alice", managerScopes), "token@app-backend": m.backend, "manager_app": m.app, "manager_team": m.a}
}

// rbacManagedActivation adds a member to the managed team A, for one call.
func rbacManagedActivation(t *testing.T, f *rbacFixture) map[string]string {
	v := rbacManagerFixture(t, f)
	m := rbacManagerArea(t, f)
	who := "member-" + f.next()
	m.join(t, "", who, m.accueil, m.a)
	v["managed_activation"], v["manager_team_b"] = m.activation[who], m.b
	return v
}

const rbacManagerOnly = "403 403 403 403 403 403 403 403 403 403 401 401 403 S 403"

var managerRoutesMatrix = []rbacRoute{
	{Method: "GET", Path: "/v1/applications/{manager_app}/managed-teams", Success: 200, Want: rbacManagerOnly, fresh: rbacManagerFixture,
		Note: "the application member is a manager of the application, with the manager scopes"},
	{Method: "GET", Path: "/v1/applications/{manager_app}/managed-teams/{manager_team}/members", Success: 200, Want: rbacManagerOnly, fresh: rbacManagerFixture,
		Note: "a team the application member manages"},
	{Method: "GET", Path: "/v1/applications/{manager_app}/managed-teams/{manager_team}/agents", Success: 200, Want: rbacManagerOnly, fresh: rbacManagerFixture,
		Note: "a team the application member manages"},
	{Method: "POST", Path: "/v1/applications/{manager_app}/activations/{managed_activation}/transfer", Success: 200, Want: rbacManagerOnly, body: `{"version":2,"team_id":"{manager_team_b}"}`,
		fresh: rbacManagedActivation, revokes: "team_membership", Note: "a disposable member of a team the application member manages, to another one"},
	{Method: "POST", Path: "/v1/applications/{manager_app}/activations/{managed_activation}/disable", Success: 200, Want: rbacManagerOnly, body: `{"version":2}`,
		fresh: rbacManagedActivation, revokes: "member", Note: "a disposable member of a team the application member manages"},
}
