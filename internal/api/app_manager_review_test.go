package api

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Review R2 #6, #7 and #12: what the manager actions refuse, and what their
// answers show.
func TestManagerAreaActionsAfterTheReview(t *testing.T) {
	f := newRBACFixture(t)
	m := newManagerArea(t, f)
	alice := m.token(t, "alice", managerScopes)
	transfer := func(version int, team string) string {
		return fmt.Sprintf(`{"version":%d,"team_id":%q}`, version, team)
	}

	// R2 #6: a token without the scope, or of another application, is
	// refused without queueing for the organization's exclusive lock behind
	// a request in progress, which holds it shared.
	var tenant string
	if err := f.db.QueryRow(t.Context(), `SELECT tenant_id FROM app_activations WHERE id=$1`, m.activation["bob"]).Scan(&tenant); err != nil {
		t.Fatal(err)
	}
	held, err := f.db.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = held.Exec(t.Context(), `SELECT id FROM organizations WHERE id=$1 FOR SHARE`, tenant); err != nil {
		t.Fatal(err)
	}
	refusals := []struct {
		token, path string
		want        int
	}{
		{m.token(t, "alice", personScopes+" managed-team:read managed-member:read"), "/v1/applications/" + m.app + "/activations/" + m.activation["bob"] + "/transfer", 403},
		{alice, "/v1/applications/" + m.other + "/activations/" + m.activation["bob"] + "/transfer", 404},
	}
	for i, c := range refusals {
		answered := make(chan int, 1)
		go func() {
			answered <- call(t, f.server, "POST", c.path, c.token, fmt.Sprint("locked-", i), transfer(2, m.b)).Code
		}()
		select {
		case code := <-answered:
			if code != c.want {
				t.Error("refusal", i, code)
			}
		case <-time.After(3 * time.Second):
			_ = held.Rollback(t.Context())
			<-answered
			t.Fatal("a refused manager action waited on the organization's lock", i)
		}
	}
	if err = held.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}

	// R2 #7: a transfer to the member's current team is not an event: it
	// would only bump the version, and show the member's work.
	managerEvent(t, m, alice, "bob", "transfer", "no-op", transfer(2, m.a), 409)
	// A transfer's answer has no count of the member's work; the same event
	// again neither.
	r := managerEvent(t, m, alice, "bob", "transfer", "move", transfer(2, m.b), 200)
	if strings.Contains(r.Body.String(), "admitted_work") || !strings.Contains(r.Body.String(), `"team_id":"`+m.b+`"`) {
		t.Fatal("a transfer's answer", r.Body.String())
	}
	if r = managerEvent(t, m, alice, "bob", "transfer", "move-same", transfer(2, m.b), 200); strings.Contains(r.Body.String(), "admitted_work") {
		t.Fatal("the same transfer again", r.Body.String())
	}
	// The departure keeps it: the manager needs to know what still runs.
	if r = managerEvent(t, m, alice, "bob", "disable", "leave", `{"version":3}`, 200); !strings.Contains(r.Body.String(), `"admitted_work":{"pending":0,"running":0}`) {
		t.Fatal("a departure's answer", r.Body.String())
	}
	// R2 #12: the member left the managed teams: the same departure with a
	// new key answers 404, like any activation outside them; the manager's
	// own receipt still answers.
	managerEvent(t, m, alice, "bob", "disable", "leave-again", `{"version":3}`, 404)
	managerEvent(t, m, alice, "bob", "disable", "leave", `{"version":3}`, 200)
}
