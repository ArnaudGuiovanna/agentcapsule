package api

import (
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
)

// rbacOwnAgentContent is the recipient's owner's rule (ADR 026): read_content
// on the agent; a role that sees it without that right gets 403.
const rbacOwnAgentContent = "403 403 403 403 S S 404 404 403 404 401 401 400 S 403"

// rbacSent makes the agent send a request, with a brief, under the mandate of
// the actor's own invocation inv, to the fixture's other agent (ADR 026). It
// returns the request.
func rbacSent(t *testing.T, f *rbacFixture, inv string) string {
	t.Helper()
	ctx := t.Context()
	var mandate string
	if err := f.db.QueryRow(ctx, "SELECT mandate_id FROM owner_instructions WHERE operation_id=$1", inv).Scan(&mandate); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(ctx, `UPDATE mandates SET valid=true,max_requests=10,remaining=10,expires_at=clock_timestamp()+interval '1 hour' WHERE id=$1`, mandate); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Exec(ctx, `UPDATE agents SET discoverable=true WHERE id=$1`, f.ids["sender"]); err != nil {
		t.Fatal(err)
	}
	key := f.next()
	r, err := f.l.store.Submit(ctx, f.ids["agent"], key, controlplane.Submission{RecipientAgentID: f.ids["sender"], MandateID: mandate,
		PayloadRef: "payload-" + key, PayloadHash: [32]byte{2}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal("sent request", err)
	}
	if _, err = f.db.Exec(ctx, `INSERT INTO request_briefs(request_id) VALUES($1)`, r.RequestID); err != nil {
		t.Fatal(err)
	}
	return r.RequestID
}

// rbacSentRequests gives the user and the application's member a request of
// their own; the other actors use the user's.
func rbacSentRequests(t *testing.T, f *rbacFixture) {
	t.Helper()
	for _, actor := range []string{"user", "app-member"} {
		f.own[actor]["sent"] = rbacSent(t, f, f.own[actor]["inv"])
	}
	// Another request and another invocation of the user, for the
	// idempotency conventions.
	f.own["user"]["other_sent"] = rbacSent(t, f, f.own["user"]["inv"])
	f.own["user"]["other_inv"] = f.invoke(t, "user")
	// Completed, so that it never stands at the head of the agent's queue.
	f.complete(t, f.own["user"]["other_inv"])
	f.ids["sent"], f.ids["other_sent"], f.ids["other_inv"] = f.own["user"]["sent"], f.own["user"]["other_sent"], f.own["user"]["other_inv"]
}
