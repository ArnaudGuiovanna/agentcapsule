package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
)

// The organization's directory, its agents' visibility, their names and the
// owner's settings (ADR 028, lot L1).

// rbacOwnedSetting is the rule of an agent's settings that its owner may
// change (ADR 028 §3.1, §4): administrators with agent:manage, and the
// owner with owned-agent:configure. {owned} is an agent the user holds
// alone through a direct assignment, and for the application member one it
// owns the same way, its token adding owned-agent:configure.
const rbacOwnedSetting = "S S S 403 S 404 404 404 403 404 401 401 400 S 403"

// rbacTeamSetting is the same rule on {agent}, which a team holds too: it
// has no owner, and whoever sees it without agent:manage is refused.
const rbacTeamSetting = "S S S 403 403 403 404 404 403 404 401 401 400 403 403"

var directoryRoutesMatrix = []rbacRoute{
	{Method: "GET", Path: "/v1/directory/agents", Success: 200, Want: "F F F F F F F F F F 401 401 403 F 403", hides: []string{"{hidden}"},
		Note: "the caller's organization's visible agents; a hidden one is absent"},
	{Method: "PUT", Path: "/v1/agents/{agent}/visibility", Success: 200, Want: "S S S 403 403 403 403 403 403 404 401 401 400 403 403", body: `{"visible":true}`},
	{Method: "PUT", Path: "/v1/agents/{agent}/name", Success: 200, Want: rbacTeamSetting, body: `{"name":"matrix-agent"}`,
		Note: "a team holds the agent: it has no owner"},
	{Method: "PUT", Path: "/v1/agents/{owned}/name", Success: 200, Want: rbacOwnedSetting, body: `{"name":"Matrix owned"}`, fresh: rbacOwnerScope,
		Note: "an agent the caller owns: the user's, the application member's own with owned-agent:configure"},
	{Method: "PUT", Path: "/v1/agents/{owned}/inbound", Success: 200, Want: rbacOwnedSetting, body: `{"mode":"manual"}`, fresh: rbacOwnerScope,
		Note: "an agent the caller owns: the user's, the application member's own with owned-agent:configure"},
}

func init() {
	for key, body := range map[string]string{
		"PUT /v1/agents/{agent}/visibility": `{"visible":false}`,
		"PUT /v1/agents/{agent}/name":       `{"name":"matrix other"}`,
		"PUT /v1/agents/{owned}/name":       `{"name":"Matrix other"}`,
		"PUT /v1/agents/{owned}/inbound":    `{"mode":"auto"}`,
	} {
		idempotencyOtherBody[key] = body
	}
}

// rbacPersonScopes are the six scopes of an application member's sign-in.
const rbacPersonScopes = "openid email org:read member:accept member:invite agent:read agent:invoke agent:content:read"

// rbacOwnerScope gives the application member a token that adds
// owned-agent:configure, which every member's sign-in asks for (ADR 028 §9).
func rbacOwnerScope(t *testing.T, f *rbacFixture) map[string]string {
	return map[string]string{"token@app-member": signAppTokenWith(t, f.appIssuer, "alice", map[string]any{"scope": rbacPersonScopes + " owned-agent:configure"})}
}

// rbacDirectoryFixture adds {owned}, the user's own agent, the application
// member's own, and {hidden}, an agent its organization hid.
func rbacDirectoryFixture(t *testing.T, f *rbacFixture) {
	t.Helper()
	var member string
	if err := f.db.QueryRow(t.Context(), "SELECT id FROM principals WHERE issuer=$1 AND subject='alice'", f.appIssuer).Scan(&member); err != nil {
		t.Fatal("the application member", err)
	}
	f.ids["app_member_principal"] = member
	give := func(agent, principal string) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"principal_id": principal, "permissions": []string{"read_metadata", "invoke", "read_content"}})
		f.must(t, "owner", "POST", "/v1/agents/"+agent+"/assignments", string(body), 201, nil)
	}
	f.ids["owned"] = f.activeAgent(t, "matrix-owned")
	give(f.ids["owned"], f.ids["user_principal"])
	f.own["app-member"]["owned"] = f.activeAgent(t, "matrix-app-owned")
	give(f.own["app-member"]["owned"], member)
	f.ids["hidden"] = f.activeAgent(t, "matrix-hidden")
	f.must(t, "owner", "PUT", "/v1/agents/"+f.ids["hidden"]+"/visibility", `{"visible":false}`, 200, nil)
}

type directoryPage struct {
	Items []controlplane.DirectoryListing `json:"items"`
}

func (p directoryPage) find(id string) *controlplane.DirectoryListing {
	for i := range p.Items {
		if p.Items[i].AgentID == id {
			return &p.Items[i]
		}
	}
	return nil
}

// ADR 028 over HTTP: the directory, the visibility, the owner's rename and
// consent, the agents' names on the request lists, and the members' real
// names from their access tokens.
func TestHTTPDirectoryNamesAndOwnerSettings(t *testing.T) {
	f := newRBACFixture(t)
	ctx := t.Context()
	owned := f.own["app-member"]["owned"]
	member := f.ids["app_member_principal"]
	scoped := rbacOwnerScope(t, f)["token@app-member"]
	request := func(token, method, path, key, body string, code int, out any) string {
		t.Helper()
		r := call(t, f.server, method, path, token, key, body)
		if r.Code != code {
			t.Fatalf("%s %s: %d, want %d: %s", method, path, r.Code, code, r.Body.String())
		}
		if out != nil {
			if err := json.Unmarshal(r.Body.Bytes(), out); err != nil {
				t.Fatal(method, path, err)
			}
		}
		return r.Body.String()
	}
	appMember, owner, user := f.token(t, "app-member"), f.token(t, "owner"), f.token(t, "user")

	// Every creation path makes a visible agent: POST /v1/agents and a
	// deployment's reservation, which pools use (ADR 028 §1).
	var hidden, pooled int
	if err := f.db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE NOT discoverable),
          count(*) FILTER (WHERE discoverable AND id IN (SELECT agent_id FROM agent_deployment_members))
        FROM agents WHERE tenant_id=$1 AND kind='agent' AND id<>$2`, f.ids["org"], f.ids["hidden"]).Scan(&hidden, &pooled); err != nil {
		t.Fatal(err)
	}
	if hidden != 0 || pooled == 0 {
		t.Fatal("hidden agents", hidden, "visible deployed agents", pooled)
	}

	// The directory, as a member who reads its own agents only.
	var page directoryPage
	request(appMember, "GET", "/v1/directory/agents?q=MATRIX-APP-OWNED", "", "", 200, &page)
	if len(page.Items) != 1 || page.Items[0].AgentID != owned || page.Items[0].Owner == nil ||
		*page.Items[0].Owner != (controlplane.DirectoryOwner{PrincipalID: member, DisplayName: "Member"}) || page.Items[0].Consent != "manual" {
		t.Fatalf("the member's own agent in the directory: %+v", page.Items)
	}
	request(appMember, "GET", "/v1/directory/agents", "", "", 200, &page)
	if page.find(f.ids["hidden"]) != nil || page.find(f.ids["agent"]) == nil || page.find(f.ids["agent"]).Team == nil {
		t.Fatalf("directory %+v", page.Items)
	}
	for _, query := range []string{"?limit=0", "?limit=101", "?limit=x", "?q=", "?q=" + strings.Repeat("x", 61)} {
		request(appMember, "GET", "/v1/directory/agents"+query, "", "", 400, nil)
	}
	request(appMember, "POST", "/v1/directory/agents", "post", "{}", 405, nil)
	// A directory entry does not open the agent's own view.
	request(f.token(t, "unassigned"), "GET", "/v1/agents/"+owned, "", "", 404, nil)

	// Members' names come from their access token (ADR 028 §3.2), the
	// newest token's winning.
	var minimum time.Time
	if err := f.db.QueryRow(ctx, "SELECT minimum_iat FROM applications WHERE issuer=$1", f.appIssuer).Scan(&minimum); err != nil {
		t.Fatal(err)
	}
	for time.Now().Add(-4 * time.Second).Before(minimum) {
		time.Sleep(100 * time.Millisecond)
	}
	base := time.Now().Add(-2 * time.Second).Unix()
	named := func(iat int64, claims map[string]any) string {
		claims["iat"] = iat
		return signAppTokenWith(t, f.appIssuer, "alice", claims)
	}
	renamed := func() int {
		t.Helper()
		var n int
		if err := f.db.QueryRow(ctx, "SELECT count(*) FROM tenant_member_audit WHERE target_principal_id=$1 AND action='member.renamed'", member).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	current := func(token string) string {
		t.Helper()
		var c controlplane.CurrentOrganization
		request(token, "GET", "/v1/organizations/current", "", "", 200, &c)
		return c.DisplayName
	}
	if got := current(named(base, map[string]any{"name": "  Alice Martin "})); got != "Alice Martin" || renamed() != 1 {
		t.Fatal("the token's name", got, renamed())
	}
	if got := current(named(base, map[string]any{"name": "Alice Martin"})); got != "Alice Martin" || renamed() != 1 {
		t.Fatal("the same name again", got, renamed())
	}
	// A token issued earlier, still valid, never sets an older name back;
	// one of the same second does not either.
	for _, iat := range []int64{base - 1, base} {
		if got := current(named(iat, map[string]any{"name": "Old Name"})); got != "Alice Martin" {
			t.Fatal("an older token set its name", iat, got)
		}
	}
	// Deceptive characters, or no name claim, change nothing.
	if got := current(named(base+1, map[string]any{"name": "Alice \u202eMartin"})); got != "Alice Martin" {
		t.Fatal("a deceptive name", got)
	}
	if got := current(named(base+1, map[string]any{"preferred_username": "alice.durand", "nickname": "Al"})); got != "Alice Martin" {
		t.Fatal("a username became a name", got)
	}
	if got := current(named(base+1, map[string]any{"given_name": "Alice", "family_name": "Durand"})); got != "Alice Durand" || renamed() != 2 {
		t.Fatal("given and family names", got, renamed())
	}
	var members struct {
		Items []controlplane.Member `json:"items"`
	}
	request(owner, "GET", "/v1/members?limit=200", "", "", 200, &members)
	found := false
	for _, m := range members.Items {
		found = found || m.PrincipalID == member && m.DisplayName == "Alice Durand"
	}
	if !found {
		t.Fatal("the members' list does not show the name")
	}
	request(appMember, "GET", "/v1/directory/agents?q=durand", "", "", 200, &page)
	if v := page.find(owned); v == nil || v.Owner == nil || v.Owner.DisplayName != "Alice Durand" {
		t.Fatalf("the directory does not show the owner's name: %+v", page.Items)
	}
	// The audit carries no name.
	if body := request(owner, "GET", "/v1/audit?limit=200", "", "", 200, nil); strings.Contains(body, "Durand") || strings.Contains(body, "Martin") || !strings.Contains(body, "member.renamed") {
		t.Fatal("the audit and the names", body)
	}
	// A member accepting an invitation is registered with the token's name.
	v := inviteFixture(t, f)
	var activation controlplane.Activation
	request(signAppTokenWith(t, v["issuer"], "alice", map[string]any{"given_name": "Alice", "family_name": "Martin"}), "POST", "/v1/applications/"+v["app"]+"/accept",
		"accept-named", stringify(controlplane.AcceptInvitation{Proof: v["proof"]}), 200, &activation)
	var name string
	var issued *time.Time
	if err := f.db.QueryRow(ctx, "SELECT display_name,display_name_iat FROM principals WHERE id=$1", activation.PrincipalID).Scan(&name, &issued); err != nil || name != "Alice Martin" || issued == nil {
		t.Fatal("registered as", name, issued, err)
	}

	// The owner renames and sets the consent of its own agent, with
	// owned-agent:configure (ADR 028 §3.1, §4).
	var agent controlplane.TenantAgent
	request(scoped, "PUT", "/v1/agents/"+owned+"/name", "rename", `{"name":"Pi d'Alice"}`, 200, &agent)
	if agent.ID != owned || agent.Name != "Pi d'Alice" || !agent.Owned {
		t.Fatalf("renamed %+v", agent)
	}
	if body := request(scoped, "PUT", "/v1/agents/"+owned+"/name", "deceptive", `{"name":"Pi d'Alice\u202e"}`, 400, nil); !strings.Contains(body, "invalid_request") {
		t.Fatal(body)
	}
	request(scoped, "PUT", "/v1/agents/"+owned+"/name", "too-long", `{"name":"`+strings.Repeat("é", 61)+`"}`, 400, nil)
	request(scoped, "PUT", "/v1/agents/"+owned+"/name", "extra", `{"name":"Pi","visible":true}`, 400, nil)
	request(appMember, "PUT", "/v1/agents/"+owned+"/name", "unscoped", `{"name":"Pi"}`, 403, nil)
	request(scoped, "PUT", "/v1/agents/"+f.ids["agent"]+"/name", "team", `{"name":"Mine"}`, 403, nil)
	request(scoped, "PUT", "/v1/agents/"+f.ids["owned"]+"/name", "another", `{"name":"Mine"}`, 404, nil)
	var policy controlplane.InboundPolicy
	request(scoped, "PUT", "/v1/agents/"+owned+"/inbound", "consent", `{"mode":"auto"}`, 200, &policy)
	if policy.Mode != "auto" {
		t.Fatal("consent", policy)
	}
	request(appMember, "GET", "/v1/agents/"+owned, "", "", 200, &agent)
	if !agent.Owned || agent.Name != "Pi d'Alice" {
		t.Fatalf("the owner's view %+v", agent)
	}
	var mine struct {
		Items []controlplane.TenantAgent `json:"items"`
	}
	request(user, "GET", "/v1/agents?limit=200", "", "", 200, &mine)
	for _, a := range mine.Items {
		if a.Owned != (a.ID == f.ids["owned"]) {
			t.Fatal("owned in the user's list", a.ID, a.Owned)
		}
	}

	// Visibility: administrators only; the directory follows at once; the
	// agent's own view does not change.
	request(owner, "PUT", "/v1/agents/"+owned+"/visibility", "empty", `{}`, 400, nil)
	request(scoped, "PUT", "/v1/agents/"+owned+"/visibility", "owner-hides", `{"visible":false}`, 403, nil)
	var visibility controlplane.AgentVisibility
	request(owner, "PUT", "/v1/agents/"+owned+"/visibility", "hide", `{"visible":false}`, 200, &visibility)
	if visibility != (controlplane.AgentVisibility{AgentID: owned, Visible: false}) {
		t.Fatal("visibility", visibility)
	}
	request(appMember, "GET", "/v1/directory/agents", "", "", 200, &page)
	if page.find(owned) != nil {
		t.Fatal("a hidden agent is listed")
	}
	request(appMember, "GET", "/v1/agents/"+owned, "", "", 200, nil)
	request(owner, "PUT", "/v1/agents/"+owned+"/visibility", "show", `{"visible":true}`, 200, nil)

	// Request lists name their agents, hidden or visible (ADR 028 §5).
	held := rbacFreshHeld(t, f)["held"]
	if _, err := f.db.Exec(ctx, "UPDATE agents SET discoverable=false WHERE id=$1", f.ids["sender"]); err != nil {
		t.Fatal(err)
	}
	var heldPage struct {
		Items []controlplane.HeldRequest `json:"items"`
	}
	request(owner, "GET", "/v1/agents/"+f.ids["agent"]+"/held-requests", "", "", 200, &heldPage)
	ok := false
	for _, h := range heldPage.Items {
		ok = ok || h.ID == held && h.SenderName == "matrix-sender"
	}
	if !ok {
		t.Fatalf("held requests %+v", heldPage.Items)
	}
	var sent controlplane.SentRequest
	request(user, "GET", "/v1/sent-requests/"+f.ids["sent"], "", "", 200, &sent)
	if sent.SenderName != "matrix-agent" || sent.RecipientName != "matrix-sender" {
		t.Fatalf("sent %+v", sent)
	}
	var sentPage struct {
		Items []controlplane.SentRequest `json:"items"`
	}
	request(user, "GET", "/v1/sent-requests", "", "", 200, &sentPage)
	if len(sentPage.Items) == 0 || sentPage.Items[0].SenderName != "matrix-agent" || sentPage.Items[0].RecipientName != "matrix-sender" {
		t.Fatalf("sent list %+v", sentPage.Items)
	}
	f.must(t, "owner", "POST", "/v1/agents/"+f.ids["sender"]+"/assignments", `{"principal_id":"`+f.ids["user_principal"]+`","permissions":["read_content"]}`, 201, nil)
	var received struct {
		Items []controlplane.ReceivedRequest `json:"items"`
	}
	request(user, "GET", "/v1/agents/"+f.ids["sender"]+"/received-requests", "", "", 200, &received)
	if len(received.Items) == 0 || received.Items[0].SenderName != "matrix-agent" {
		t.Fatalf("received %+v", received.Items)
	}
}
