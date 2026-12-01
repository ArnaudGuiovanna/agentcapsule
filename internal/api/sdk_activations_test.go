package api

import (
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
)

// activationListFixture is an activation of a fresh application, with
// another application's activation, which its list never names.
func activationListFixture(t *testing.T, f *rbacFixture) map[string]string {
	v := activationFixture(t, f)
	var other string
	if err := f.db.QueryRow(t.Context(), "SELECT id FROM app_activations WHERE app_id<>$1 ORDER BY id LIMIT 1", v["app"]).Scan(&other); err != nil {
		t.Fatal("another application's activation", err)
	}
	v["other_activation"] = other
	return v
}

// SDK-08: an application's backend lists the activations of its
// registration, by ID, and links each to the invitation whose acceptance
// created it, so that it can reconcile after losing an answer. Another
// application's backend gets 404; a member, 403.
func TestApplicationBackendListsItsActivations(t *testing.T) {
	f := newRBACFixture(t)
	v := activePolicyFixture(t, f)
	app := "/v1/applications/" + v["app"]
	invite := func(email string) controlplane.Invitation {
		t.Helper()
		var out controlplane.Invitation
		f.must(t, "owner", "POST", app+"/invitations", fmt.Sprintf(`{"policy_id":%q,"team_id":%q,"email":%q,"expires_at":%q}`, v["policy"], v["team"], email, v["expires"]), 201, &out)
		return out
	}
	accept := func(token, key string, in controlplane.Invitation) controlplane.Activation {
		t.Helper()
		r := call(t, f.server, "POST", app+"/accept", token, key, stringify(controlplane.AcceptInvitation{Proof: in.Proof}))
		var a controlplane.Activation
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &a) != nil {
			t.Fatal("accept", r.Code, r.Body.String())
		}
		return a
	}
	listAt := func(app, token, query string, want int) []controlplane.Activation {
		t.Helper()
		r := call(t, f.server, "GET", app+"/activations"+query, token, "", "")
		if r.Code != want {
			t.Fatal("list", query, r.Code, r.Body.String())
		}
		var page struct {
			Items []controlplane.Activation `json:"items"`
		}
		if want == 200 && (json.Unmarshal(r.Body.Bytes(), &page) != nil || page.Items == nil) {
			t.Fatal("list", query, r.Body.String())
		}
		return page.Items
	}
	list := func(token, query string, want int) []controlplane.Activation {
		t.Helper()
		return listAt(app, token, query, want)
	}
	ids := func(items []controlplane.Activation) []string {
		out := []string{}
		for _, a := range items {
			out = append(out, a.ID)
		}
		return out
	}
	backend := v["backend"]
	if items := list(backend, "", 200); len(items) != 0 {
		t.Fatal("activations before any acceptance", ids(items))
	}
	aliceInvitation, bobInvitation := invite("alice@example.test"), invite("bob@example.test")
	aliceToken, bobToken := signAppToken(t, v["issuer"], "alice", "agentcapsule-api"), signAppToken(t, v["issuer"], "bob", "agentcapsule-api")
	alice := accept(aliceToken, "alice", aliceInvitation)
	bob := accept(bobToken, "bob", bobInvitation)
	if alice.InvitationID != aliceInvitation.ID || bob.InvitationID != bobInvitation.ID {
		t.Fatal("accept names its invitation", alice.InvitationID, bob.InvitationID)
	}
	// A replayed accept, with a fresh key, and a second invitation that
	// Alice accepts too, keep one activation each.
	if again := accept(aliceToken, "alice-again", aliceInvitation); again.ID != alice.ID {
		t.Fatal("replayed accept", again.ID)
	}
	second := invite("alice@example.test")
	if again := accept(aliceToken, "alice-second", second); again.ID != alice.ID || again.InvitationID != aliceInvitation.ID {
		t.Fatal("second invitation", again.ID, again.InvitationID)
	}
	want := []string{alice.ID, bob.ID}
	slices.Sort(want)
	items := list(backend, "", 200)
	if !slices.Equal(ids(items), want) {
		t.Fatal("list", ids(items), want)
	}
	for _, a := range items {
		if a.ApplicationID != v["app"] || a.PolicyID != v["policy"] || a.State != "ready" || a.Version != 1 || a.TeamID != v["team"] ||
			a.InvitationID != map[string]string{alice.ID: aliceInvitation.ID, bob.ID: bobInvitation.ID}[a.ID] || a.PrincipalID == "" || len(a.Agents) != 1 {
			t.Fatalf("item %+v", a)
		}
	}
	// Pages of one, by ID.
	first := list(backend, "?limit=1", 200)
	next := list(backend, "?limit=1&after="+first[0].ID, 200)
	if !slices.Equal(append(ids(first), ids(next)...), want) || len(list(backend, "?limit=1&after="+next[0].ID, 200)) != 0 {
		t.Fatal("pages", ids(first), ids(next))
	}
	// By invitation: any invitation accepted into the activation finds it.
	for invitation, activation := range map[string]string{aliceInvitation.ID: alice.ID, second.ID: alice.ID, bobInvitation.ID: bob.ID} {
		if got := ids(list(backend, "?invitation_id="+invitation, 200)); !slices.Equal(got, []string{activation}) {
			t.Fatal("by invitation", invitation, got)
		}
	}
	if got := list(backend, "?invitation_id=ivt_unknown", 200); len(got) != 0 {
		t.Fatal("unknown invitation", ids(got))
	}
	// The departure shows in the list.
	f.must(t, "owner", "PUT", app+"/activations/"+bob.ID, `{"version":2,"disabled":true}`, 200, nil)
	for _, a := range list(backend, "", 200) {
		if (a.ID == bob.ID) != (a.State == "disabled" && a.Disabled && a.Version == 2) {
			t.Fatalf("after the departure %+v", a)
		}
	}
	// An administrator who manages members lists them too.
	if !slices.Equal(ids(list(f.token(t, "owner"), "", 200)), want) || !slices.Equal(ids(list(f.token(t, "admin"), "", 200)), want) {
		t.Fatal("administrators")
	}
	// Another application's backend, in the same organization: 404 here, and
	// none of these in its own list.
	other := appFixture(t, f)
	otherApp := "/v1/applications/" + other["app"]
	if len(listAt(otherApp, other["backend"], "", 200)) != 0 || len(listAt(otherApp, other["backend"], "?invitation_id="+aliceInvitation.ID, 200)) != 0 {
		t.Fatal("another application's list")
	}
	list(other["backend"], "", 404)
	list(other["backend"], "?invitation_id="+aliceInvitation.ID, 404)
	// One activation of another application is a foreign resource too.
	if r := call(t, f.server, "GET", app+"/activations/"+alice.ID, other["backend"], "", ""); r.Code != 404 {
		t.Fatal("another application's backend reads an activation", r.Code, r.Body.String())
	}
	if r := call(t, f.server, "PUT", app+"/activations/"+alice.ID, other["backend"], "foreign-sync", `{"version":5}`); r.Code != 404 {
		t.Fatal("another application's backend syncs an activation", r.Code, r.Body.String())
	}
	listAt("/v1/applications/app_unknown", backend, "", 404)
	// A member of the application, the operator, a technical account: 403.
	// The other organization's owner: 404. A revoked backend token: 401.
	for _, token := range []string{aliceToken, f.token(t, "operator"), f.token(t, "service"), f.token(t, "user")} {
		list(token, "", 403)
	}
	list(f.token(t, "foreign"), "", 404)
	for _, query := range []string{"?limit=0", "?limit=101", "?limit=x"} {
		list(backend, query, 400)
	}
	var rotated controlplane.IssuedApplication
	f.must(t, "owner", "POST", app+"/rotate", "{}", 200, &rotated)
	list(backend, "", 401)
	if !slices.Equal(ids(list(rotated.ProvisioningToken, "", 200)), want) {
		t.Fatal("the rotated backend token")
	}
}
