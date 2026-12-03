package controlplane

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/authorization"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/harnessstore"
)

// visibilityLab is two agents of one organization: a, which alice invokes,
// and b, assigned to melvin, its "owner" (read_content), whose inbound policy
// holds requests for approval (ADR 026).
type visibilityLab struct {
	*invocationLab
	sender, b               string
	alice, bob              Principal
	melvin, carol, operator Principal
	erin                    Principal
	vmA                     VMCaller
}

func newVisibilityLab(t *testing.T) *visibilityLab {
	t.Helper()
	il := newInvocationLab(t)
	v := &visibilityLab{invocationLab: il, sender: il.agent}
	v.alice = il.invoker(t, "alice")
	v.bob = il.invoker(t, "bob")
	v.b = activateTenantAgent(t, il.tenantLab, mustCatalog(t, il.tenantLab), il.owner, "visible-b")
	if _, err := il.s.pool.Exec(t.Context(), "UPDATE agents SET discoverable=true WHERE id=$1", v.b); err != nil {
		t.Fatal(err)
	}
	person := func(subject string, role authorization.Role, scopes string, perms ...string) Principal {
		t.Helper()
		m := addMember(t, il.tenantLab, il.owner, subject, role)
		if len(perms) > 0 {
			assign(t, il.tenantLab, il.owner, v.b, CreateAssignmentInput{PrincipalID: m.PrincipalID, Permissions: perms}, "assign-"+subject)
		}
		return agentPrincipal(t, il.tenantLab, subject, scopes)
	}
	v.melvin = person("melvin", authorization.AgentUser, userScopes, "read_metadata", "invoke", "read_content")
	v.carol = person("carol", authorization.AgentUser, userScopes, "invoke")
	v.operator = person("operator", authorization.AgentOperator, agentScopes)
	v.erin = person("erin", authorization.AgentUser, userScopes)
	v.vmA = il.vm(t)
	return v
}

// invocation starts one of p's invocations on a, working, with a mandate of
// ten requests.
func (v *visibilityLab) invocation(t *testing.T, p Principal, key string) (string, string) {
	t.Helper()
	inv, _, err := v.create(t, p, key, "ask b")
	if err != nil {
		t.Fatal(err)
	}
	v.ackWorking(t, inv.ID)
	var mandate string
	if err = v.s.pool.QueryRow(t.Context(), "SELECT mandate_id FROM owner_instructions WHERE operation_id=$1", inv.ID).Scan(&mandate); err != nil {
		t.Fatal(err)
	}
	if _, err = v.s.pool.Exec(t.Context(), "UPDATE mandates SET max_requests=10,remaining=10 WHERE id=$1", mandate); err != nil {
		t.Fatal(err)
	}
	return inv.ID, mandate
}

func (v *visibilityLab) send(t *testing.T, mandate, key, question, brief string) string {
	t.Helper()
	r, err := v.tr.SubmitFromVM(t.Context(), v.vmA, key, capsuleprotocol.Submission{RecipientAgentID: v.b, MandateID: mandate,
		ExpiresAt: time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond), Payload: text(question), Brief: brief})
	if err != nil {
		t.Fatal("send", err)
	}
	return r.RequestID
}

func (v *visibilityLab) held(t *testing.T, p Principal) map[string]HeldRequest {
	t.Helper()
	items, err := v.c.HeldRequests(t.Context(), p, v.b, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]HeldRequest{}
	for _, h := range items {
		out[h.ID] = h
	}
	return out
}

// The brief stays private until its requester shares it. Only the requester
// shares, per request or for every request of an invocation; only who holds
// read_content on the recipient then reads it. Deciders without that right
// see whether there is one, never its text.
func TestTheRequesterAloneSharesABriefWithTheRecipientsOwner(t *testing.T) {
	v := newVisibilityLab(t)
	ctx := t.Context()
	inv, mandate := v.invocation(t, v.alice, "inv-1")
	const brief = "Check the Q3 travel budget against the policy."
	withBrief := v.send(t, mandate, "r1", "Here are the Q3 lines: ... please check them.", brief)
	without := v.send(t, mandate, "r2", "A question without a brief.", "")
	for _, bad := range []string{strings.Repeat("x", 501), "tab\tinside", " "} {
		if _, err := v.tr.SubmitFromVM(ctx, v.vmA, "bad-"+bad[:1], capsuleprotocol.Submission{RecipientAgentID: v.b, MandateID: mandate,
			ExpiresAt: time.Now().Add(time.Hour), Payload: text("q"), Brief: bad}); !errors.Is(err, ErrInput) {
			t.Fatalf("brief %q accepted: %v", bad, err)
		}
	}

	for name, p := range map[string]Principal{"melvin": v.melvin, "carol": v.carol, "operator": v.operator} {
		h := v.held(t, p)
		if h[withBrief].BriefStatus != BriefPrivate || h[withBrief].Brief != "" || h[without].BriefStatus != BriefNone {
			t.Fatal(name, "sees a brief before it is shared", h)
		}
	}

	// Nobody but the requester shares it: not the recipient's owner, not
	// another invoker of a, not the organization's owner.
	for name, p := range map[string]Principal{"melvin": v.melvin, "bob": v.bob, "owner": v.owner, "operator": v.operator} {
		if _, err := v.c.ShareRequestBrief(ctx, p, withBrief, "share-"+name); !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrForbidden) {
			t.Fatal(name, "shared alice's brief", err)
		}
	}
	if _, err := v.c.ShareRequestBrief(ctx, v.alice, without, "nothing"); !errors.Is(err, ErrTransition) {
		t.Fatal("shared a brief that does not exist", err)
	}
	r, err := v.c.ShareRequestBrief(ctx, v.alice, withBrief, "share")
	var shared BriefShare
	if err != nil || r.Status != 200 || json.Unmarshal(r.Body, &shared) != nil || shared != (BriefShare{RequestID: withBrief, BriefStatus: BriefShared}) {
		t.Fatal("share", err, string(r.Body))
	}
	if again, err := v.c.ShareRequestBrief(ctx, v.alice, withBrief, "share"); err != nil || !again.Replayed {
		t.Fatal("replay", err)
	}
	if again, err := v.c.ShareRequestBrief(ctx, v.alice, withBrief, "share-again"); err != nil || again.Status != 200 {
		t.Fatal("sharing twice", err)
	}

	if h := v.held(t, v.melvin)[withBrief]; h.BriefStatus != BriefShared || h.Brief != brief {
		t.Fatal("the recipient's owner does not see the shared brief", h)
	}
	for name, p := range map[string]Principal{"carol (invoke only)": v.carol, "operator": v.operator} {
		if h := v.held(t, p)[withBrief]; h.BriefStatus != BriefShared || h.Brief != "" {
			t.Fatal(name, "reads a brief without read_content", h)
		}
	}
	// A token without agent:content:read does not read it either.
	narrow := agentPrincipal(t, v.tenantLab, "melvin", "org:read agent:read agent:invoke")
	if h := v.held(t, narrow)[withBrief]; h.Brief != "" {
		t.Fatal("a token without agent:content:read reads the brief")
	}

	// Sharing an invocation's briefs shares those of every request it sent,
	// before or after; another invocation's stay private.
	inv2, mandate2 := v.invocation(t, v.alice, "inv-2")
	early := v.send(t, mandate2, "r3", "Early question.", "Early brief.")
	if _, err := v.c.ShareInvocationBriefs(ctx, v.bob, inv2, "bob-shares"); !errors.Is(err, ErrNotFound) {
		t.Fatal("bob shared alice's invocation", err)
	}
	if _, err := v.c.ShareInvocationBriefs(ctx, v.melvin, inv2, "melvin-shares"); !errors.Is(err, ErrNotFound) {
		t.Fatal("melvin shared alice's invocation", err)
	}
	r, err = v.c.ShareInvocationBriefs(ctx, v.alice, inv2, "share-inv")
	var all InvocationBriefShare
	if err != nil || json.Unmarshal(r.Body, &all) != nil || all != (InvocationBriefShare{InvocationID: inv2, ShareRequestBriefs: true}) {
		t.Fatal("share the invocation's briefs", err, string(r.Body))
	}
	late := v.send(t, mandate2, "r4", "Late question.", "Late brief.")
	h := v.held(t, v.melvin)
	if h[early].Brief != "Early brief." || h[late].Brief != "Late brief." {
		t.Fatal("the invocation's briefs are not shared", h)
	}
	_, mandate3 := v.invocation(t, v.alice, "inv-3")
	other := v.send(t, mandate3, "r5", "Other question.", "Other brief.")
	if h := v.held(t, v.melvin)[other]; h.BriefStatus != BriefPrivate || h.Brief != "" {
		t.Fatal("another invocation's brief is shared", h)
	}

	// The recipient agent never receives the brief; it receives the request.
	if _, err := v.c.DecideHeldRequest(ctx, v.melvin, v.b, withBrief, "accept", true); err != nil {
		t.Fatal(err)
	}
	m := mockStores(t, t.TempDir(), v.sender, v.b)
	m.SetHandler(func(ctx context.Context, target string, event harnessstore.Event, tx harnessstore.SQL) ([]byte, error) {
		return []byte(`{"received":true}`), nil
	})
	rt := &peerRuntime{MockRuntime: m}
	v.runAgent(t, v.b)
	if err = v.tr.DispatchMailbox(ctx, mailboxFor(t, v.s, withBrief, "request"), time.Minute, rt); err != nil {
		t.Fatal(err)
	}
	if body := string(rt.events[0].Body); strings.Contains(body, "travel budget") || !strings.Contains(body, "Q3 lines") {
		t.Fatal("the recipient agent's event", body)
	}

	// Each share is audited once, with its request or its invocation.
	var audited int
	if err = v.s.pool.QueryRow(ctx, `SELECT count(*) FROM tenant_agent_audit WHERE actor_principal_id=$1 AND agent_id=$2 AND
        ((action='agent.request_brief_shared' AND request_id=$3) OR (action='agent.request_briefs_shared' AND operation_id=$4))`,
		v.alice.ID, v.sender, withBrief, inv2).Scan(&audited); err != nil || audited != 2 {
		t.Fatal("audit", audited, err)
	}
	feed, err := v.tenantLab.a.ListAudit(ctx, v.owner, "", 200)
	if err != nil {
		t.Fatal(err)
	}
	refs := map[string]string{}
	for _, e := range feed.Items {
		refs[e.Action] = e.Reference
	}
	if refs["agent.request_brief_shared"] != withBrief || refs["agent.request_briefs_shared"] != inv2 {
		t.Fatal("audit feed", refs)
	}
	_ = inv
}

// The recipient's VM reports the steps of its run on the request and the
// journal of its workspace. Its owner reads the steps with their paths and
// the journal; the requester reads the steps without paths; nobody else.
func TestTheRecipientsOwnerFollowsItsAgentsWorkOnARequest(t *testing.T) {
	v := newVisibilityLab(t)
	ctx := t.Context()
	_, mandate := v.invocation(t, v.alice, "inv")
	req := v.send(t, mandate, "r1", "Summarize the attached plan.", "Summarize the plan.")
	declined := v.send(t, mandate, "r2", "Another.", "")
	vmB := v.runAgent(t, v.b)
	steps := capsuleprotocol.RequestActivity{Steps: []capsuleprotocol.ActivityStep{
		{Run: 1, Seq: 1, Call: 1, Tool: "read", Phase: "start", Path: "plan/notes.md"},
		{Run: 1, Seq: 2, Call: 1, Tool: "read", Phase: "end", Status: "ok", DurationMS: 4, Path: "plan/notes.md"},
		{Run: 1, Seq: 3, Call: 2, Tool: "bash", Phase: "start"},
	}}
	// Not before it is delivered: a held request is not worked on.
	if err := v.s.ReportRequestActivityFromVM(ctx, vmB, req, steps); !errors.Is(err, ErrTransition) {
		t.Fatal("activity on a held request", err)
	}
	if _, err := v.c.DecideHeldRequest(ctx, v.melvin, v.b, req, "accept", true); err != nil {
		t.Fatal(err)
	}
	if _, err := v.c.DecideHeldRequest(ctx, v.melvin, v.b, declined, "decline", false); err != nil {
		t.Fatal(err)
	}
	// Only the recipient's VM reports, and only valid steps.
	if err := v.s.ReportRequestActivityFromVM(ctx, v.vmA, req, steps); !errors.Is(err, ErrNotFound) {
		t.Fatal("the sender reported the recipient's activity", err)
	}
	if err := v.s.ReportRequestActivityFromVM(ctx, vmB, req, capsuleprotocol.RequestActivity{Steps: []capsuleprotocol.ActivityStep{
		{Run: 1, Seq: 9, Call: 9, Tool: "bash", Phase: "start", Path: "cmd.sh"}}}); !errors.Is(err, ErrInput) {
		t.Fatal("a step with a command's path", err)
	}
	if err := v.s.ReportRequestActivityFromVM(ctx, vmB, declined, steps); !errors.Is(err, ErrTransition) {
		t.Fatal("activity on a declined request", err)
	}
	stale := vmB
	stale.Generation++
	if err := v.s.ReportRequestActivityFromVM(ctx, stale, req, steps); err == nil {
		t.Fatal("a VM of another generation reported")
	}
	for range 2 { // a retried batch is stored once
		if err := v.s.ReportRequestActivityFromVM(ctx, vmB, req, steps); err != nil {
			t.Fatal(err)
		}
	}
	// A run started again after a restart is told apart.
	if err := v.s.ReportRequestActivityFromVM(ctx, vmB, req, capsuleprotocol.RequestActivity{Steps: []capsuleprotocol.ActivityStep{
		{Run: 2, Seq: 1, Call: 1, Tool: "write", Phase: "start", Path: "summary.md"},
		{Run: 2, Seq: 2, Call: 1, Tool: "write", Phase: "end", Status: "error", DurationMS: 0, Path: "summary.md"}}}); err != nil {
		t.Fatal(err)
	}

	got, err := v.c.ReceivedRequestActivity(ctx, v.melvin, v.b, req, 0, 1000)
	if err != nil || got.State != "DELIVERING" || len(got.Steps) != 5 || got.Journal != nil || got.StepsTruncated {
		t.Fatalf("recipient's view %+v %v", got, err)
	}
	if s := got.Steps[1]; s.Seq != 2 || s.Run != 1 || s.Call != 1 || s.Tool != "read" || s.Phase != "end" || s.Status != "ok" || s.DurationMS == nil || *s.DurationMS != 4 || s.Path != "plan/notes.md" || s.At.IsZero() {
		t.Fatalf("step %+v", s)
	}
	if s := got.Steps[3]; s.Seq != 4 || s.Run != 2 || s.Path != "summary.md" {
		t.Fatalf("second run %+v", s)
	}
	if s := got.Steps[2]; s.DurationMS != nil || s.Status != "" {
		t.Fatalf("a start step has an outcome %+v", s)
	}
	if page, err := v.c.ReceivedRequestActivity(ctx, v.melvin, v.b, req, 3, 1); err != nil || len(page.Steps) != 1 || page.Steps[0].Seq != 4 {
		t.Fatal("page after 3", page, err)
	}
	mine, err := v.c.SentRequestActivity(ctx, v.alice, req, 0, 1000)
	if err != nil || len(mine.Steps) != 5 || mine.Journal != nil {
		t.Fatalf("requester's view %+v %v", mine, err)
	}
	for _, s := range mine.Steps {
		if s.Path != "" {
			t.Fatal("the requester sees a path of the recipient's workspace", s)
		}
	}

	// The journal: the latest run's replaces an earlier one's, never the
	// reverse.
	journal := func(run int, path string) capsuleprotocol.RequestActivity {
		return capsuleprotocol.RequestActivity{Journal: &capsuleprotocol.WorkJournal{Run: run, Outcome: "completed", Created: 1, Deleted: 1, Complete: true,
			Changes: []capsuleprotocol.JournalChange{{Change: "created", Path: path, SizeBytes: 42}, {Change: "deleted", Path: "zz-old.txt", SizeBytes: 3}}}}
	}
	for _, j := range []capsuleprotocol.RequestActivity{journal(1, "first.md"), journal(2, "summary.md"), journal(1, "stale.md")} {
		if err := v.s.ReportRequestActivityFromVM(ctx, vmB, req, j); err != nil {
			t.Fatal(err)
		}
	}
	got, err = v.c.ReceivedRequestActivity(ctx, v.melvin, v.b, req, 5, 1000)
	if err != nil || len(got.Steps) != 0 || got.Journal == nil || got.Journal.Run != 2 || got.Journal.Changes[0].Path != "summary.md" || got.Journal.At.IsZero() {
		t.Fatalf("journal %+v %v", got.Journal, err)
	}
	if mine, err = v.c.SentRequestActivity(ctx, v.alice, req, 0, 10); err != nil || mine.Journal != nil {
		t.Fatal("the requester sees the journal", err)
	}

	// The recipient's owner lists what b received, with the progress.
	list, err := v.c.ReceivedRequests(ctx, v.melvin, v.b, "", 100)
	if err != nil || len(list) != 2 || list[0].ID != declined || list[1].ID != req {
		t.Fatal("received", list, err)
	}
	if r := list[1]; r.SenderAgentID != v.sender || r.RequestedBy != v.alice.ID || r.State != "DELIVERING" || r.Steps != 5 || r.LastStepAt == nil ||
		!r.JournalAvailable || r.BriefStatus != BriefPrivate || r.Brief != "" || r.DecidedAt == nil {
		t.Fatalf("received request %+v", r)
	}
	if page, err := v.c.ReceivedRequests(ctx, v.melvin, v.b, declined, 1); err != nil || len(page) != 1 || page[0].ID != req {
		t.Fatal("second page", page, err)
	}
	if _, err := v.c.ShareRequestBrief(ctx, v.alice, req, "share"); err != nil {
		t.Fatal(err)
	}
	if list, err = v.c.ReceivedRequests(ctx, v.melvin, v.b, "", 100); err != nil || list[1].Brief != "Summarize the plan." {
		t.Fatal("the shared brief in the received list", list, err)
	}

	// Who else: a role sees b but has no read_content; an assignee with
	// invoke only neither; a member without any right does not see b; the
	// requester is not b's owner.
	for name, c := range map[string]struct {
		p    Principal
		want error
	}{"owner": {v.owner, ErrForbidden}, "operator": {v.operator, ErrForbidden}, "carol": {v.carol, ErrForbidden},
		"erin": {v.erin, ErrNotFound}, "alice": {v.alice, ErrNotFound}} {
		if _, err := v.c.ReceivedRequests(ctx, c.p, v.b, "", 10); !errors.Is(err, c.want) {
			t.Fatal(name, "received list", err)
		}
		if _, err := v.c.ReceivedRequestActivity(ctx, c.p, v.b, req, 0, 10); !errors.Is(err, c.want) {
			t.Fatal(name, "activity", err)
		}
	}
	if _, err := v.c.ReceivedRequestActivity(ctx, v.melvin, v.sender, req, 0, 10); !errors.Is(err, ErrNotFound) {
		t.Fatal("a request through an agent that did not receive it", err)
	}
	for name, p := range map[string]Principal{"melvin": v.melvin, "bob": v.bob, "owner": v.owner} {
		if _, err := v.c.SentRequestActivity(ctx, p, req, 0, 10); !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrForbidden) {
			t.Fatal(name, "reads alice's request's progress", err)
		}
	}
	for _, bad := range []struct{ after, limit int }{{-1, 10}, {0, 0}, {0, MaxRequestStepPage + 1}} {
		if _, err := v.c.ReceivedRequestActivity(ctx, v.melvin, v.b, req, bad.after, bad.limit); !errors.Is(err, ErrInput) {
			t.Fatal("bounds", bad, err)
		}
	}
}

// A request keeps at most MaxRequestSteps steps; the rest are refused and
// the activity says so.
func TestARequestKeepsABoundedNumberOfSteps(t *testing.T) {
	v := newVisibilityLab(t)
	ctx := t.Context()
	if _, err := v.s.pool.Exec(ctx, "UPDATE agents SET inbound_mode='auto' WHERE id=$1", v.b); err != nil {
		t.Fatal(err)
	}
	_, mandate := v.invocation(t, v.alice, "inv")
	req := v.send(t, mandate, "r1", "Work hard.", "")
	vmB := v.runAgent(t, v.b)
	seq := 0
	for batch := 0; batch <= MaxRequestSteps/capsuleprotocol.MaxActivitySteps; batch++ {
		var in capsuleprotocol.RequestActivity
		for range capsuleprotocol.MaxActivitySteps {
			seq++
			in.Steps = append(in.Steps, capsuleprotocol.ActivityStep{Run: 1, Seq: seq, Call: seq, Tool: "bash", Phase: "start"})
		}
		// The host's rate of calls is not what this checks.
		if _, err := v.s.pool.Exec(ctx, "UPDATE request_activity SET call_tat=NULL WHERE request_id=$1", req); err != nil {
			t.Fatal(err)
		}
		if err := v.s.ReportRequestActivityFromVM(ctx, vmB, req, in); err != nil {
			t.Fatal(batch, err)
		}
	}
	got, err := v.c.ReceivedRequestActivity(ctx, v.melvin, v.b, req, 0, MaxRequestStepPage)
	if err != nil || len(got.Steps) != MaxRequestSteps || !got.StepsTruncated || got.Steps[MaxRequestSteps-1].Seq != MaxRequestSteps {
		t.Fatal(len(got.Steps), got.StepsTruncated, err)
	}
}

// The requester lists the requests their invocations sent, on the agents
// they still see, and reads each one's brief and reply. Nobody else does.
func TestTheRequesterFollowsTheRequestsTheirAgentsSent(t *testing.T) {
	v := newVisibilityLab(t)
	ctx := t.Context()
	if _, err := v.s.pool.Exec(ctx, "UPDATE agents SET inbound_mode='auto' WHERE id=$1", v.b); err != nil {
		t.Fatal(err)
	}
	inv, mandate := v.invocation(t, v.alice, "inv")
	first := v.send(t, mandate, "r1", "What is the capital of France?", "A geography question.")
	second := v.send(t, mandate, "r2", "And of Italy?", "")
	_, bobMandate := v.invocation(t, v.bob, "bob-inv")
	bobs := v.send(t, bobMandate, "r3", "Bob's question.", "Bob's brief.")

	list, err := v.c.SentRequests(ctx, v.alice, "", "", 100)
	if err != nil || len(list) != 2 || list[0].ID != second || list[1].ID != first {
		t.Fatal("alice's sent requests", list, err)
	}
	if s := list[1]; s.SenderAgentID != v.sender || s.RecipientAgentID != v.b || s.InvocationID != inv || s.State != "DELIVERING" ||
		s.BriefStatus != BriefPrivate || s.Brief != "" || s.Reply != nil {
		t.Fatalf("sent request %+v", s)
	}
	if page, err := v.c.SentRequests(ctx, v.alice, v.sender, second, 1); err != nil || len(page) != 1 || page[0].ID != first {
		t.Fatal("page", page, err)
	}
	if bob, err := v.c.SentRequests(ctx, v.bob, "", "", 100); err != nil || len(bob) != 1 || bob[0].ID != bobs {
		t.Fatal("bob's sent requests", bob, err)
	}
	if none, err := v.c.SentRequests(ctx, v.melvin, "", "", 100); err != nil || len(none) != 0 {
		t.Fatal("melvin sent nothing", none, err)
	}
	if owners, err := v.c.SentRequests(ctx, v.owner, "", "", 100); err != nil || len(owners) != 0 {
		t.Fatal("the organization's owner lists other people's requests", owners, err)
	}
	if _, err := v.c.SentRequests(ctx, v.erin, v.sender, "", 100); !errors.Is(err, ErrNotFound) {
		t.Fatal("an agent erin does not see", err)
	}
	if _, err := v.c.SentRequests(ctx, v.alice, "agt_missing", "", 100); !errors.Is(err, ErrNotFound) {
		t.Fatal("a missing agent", err)
	}

	one, err := v.c.SentRequest(ctx, v.alice, first)
	if err != nil || one.Brief != "A geography question." || one.BriefStatus != BriefPrivate || one.Reply != nil {
		t.Fatalf("alice reads her own brief %+v %v", one, err)
	}
	// b answers: alice reads the reply on her sent request.
	m := mockStores(t, t.TempDir(), v.sender, v.b)
	m.SetHandler(func(ctx context.Context, target string, event harnessstore.Event, tx harnessstore.SQL) ([]byte, error) {
		return []byte(`{"received":true}`), nil
	})
	rt := &peerRuntime{MockRuntime: m}
	vmB := v.runAgent(t, v.b)
	if err = v.tr.DispatchMailbox(ctx, mailboxFor(t, v.s, first, "request"), time.Minute, rt); err != nil {
		t.Fatal(err)
	}
	if _, err = v.tr.ReplyFromVM(ctx, vmB, first, "answer", capsuleprotocol.Reply{Outcome: "completed", Payload: text("Paris")}); err != nil {
		t.Fatal(err)
	}
	if one, err = v.c.SentRequest(ctx, v.alice, first); err != nil || one.State != "REPLIED" || one.Reply == nil || one.Reply.Content[0].Text != "Paris" {
		t.Fatalf("the reply %+v %v", one, err)
	}

	for name, c := range map[string]struct {
		p  Principal
		id string
	}{"bob": {v.bob, first}, "melvin": {v.melvin, first}, "owner": {v.owner, first}, "alice on bob's": {v.alice, bobs}} {
		if _, err := v.c.SentRequest(ctx, c.p, c.id); !errors.Is(err, ErrNotFound) {
			t.Fatal(name, "reads a request it did not send", err)
		}
	}
	narrow := agentPrincipal(t, v.tenantLab, "alice", "org:read agent:read agent:invoke")
	if _, err := v.c.SentRequest(ctx, narrow, first); !errors.Is(err, ErrForbidden) {
		t.Fatal("a token without agent:content:read", err)
	}
	if _, err := v.c.ShareRequestBrief(ctx, narrow, first, "narrow"); !errors.Is(err, ErrForbidden) {
		t.Fatal("a token without agent:content:read shares", err)
	}
	if list, err := v.c.SentRequests(ctx, narrow, "", "", 10); err != nil || len(list) != 2 {
		t.Fatal("the list is metadata", list, err)
	}

	// Once alice no longer sees a, she reads nothing more about its requests.
	var assignment string
	if err = v.s.pool.QueryRow(ctx, "SELECT id FROM agent_assignments WHERE agent_id=$1 AND principal_id=$2 AND revoked_at IS NULL", v.sender, v.alice.ID).Scan(&assignment); err != nil {
		t.Fatal(err)
	}
	if _, err = v.tenantLab.a.RevokeAgentAssignment(ctx, v.owner, v.sender, assignment, "revoke-alice"); err != nil {
		t.Fatal(err)
	}
	if list, err := v.c.SentRequests(ctx, v.alice, "", "", 10); err != nil || len(list) != 0 {
		t.Fatal("a former assignee lists the requests", list, err)
	}
	if _, err := v.c.SentRequest(ctx, v.alice, first); !errors.Is(err, ErrNotFound) {
		t.Fatal("a former assignee reads a request", err)
	}
	if _, err := v.c.ShareInvocationBriefs(ctx, v.alice, inv, "late-share"); !errors.Is(err, ErrNotFound) {
		t.Fatal("a former assignee shares", err)
	}
}
