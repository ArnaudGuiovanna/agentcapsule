package controlplane

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol"
)

func reviewSteps(run, first, n int) capsuleprotocol.RequestActivity {
	var in capsuleprotocol.RequestActivity
	for i := 0; i < n; i++ {
		in.Steps = append(in.Steps, capsuleprotocol.ActivityStep{Run: run, Seq: first + i, Call: first + i, Tool: "read", Phase: "start", Path: "plan/notes.md"})
	}
	return in
}

func reviewJournal(run int, path string) capsuleprotocol.RequestActivity {
	return capsuleprotocol.RequestActivity{Journal: &capsuleprotocol.WorkJournal{Run: run, Outcome: "completed", Created: 1, Complete: true,
		Changes: []capsuleprotocol.JournalChange{{Change: "created", Path: path, SizeBytes: 42}}}}
}

// Review R3 #1: an accepted request is named by an audit event, which keeps
// its record as long as the audit keeps the event. Its steps and journal,
// paths in clear, still go with the finished-record retention, on their own.
func TestTheActivityOfAnAuditedRequestGoesAfterItsRetention(t *testing.T) {
	serviceRoles(t)
	v := newVisibilityLab(t)
	worker := roleStore(t, v.s, "agentcapsule_worker")
	ctx := t.Context()
	_, mandate := v.invocation(t, v.alice, "inv")
	old := v.send(t, mandate, "r1", "Old question.", "Old brief.")
	live := v.send(t, mandate, "r2", "Live question.", "")
	for _, id := range []string{old, live} {
		if _, err := v.c.DecideHeldRequest(ctx, v.melvin, v.b, id, "accept-"+id, true); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := v.c.ShareRequestBrief(ctx, v.alice, old, "share"); err != nil {
		t.Fatal(err)
	}
	vmB := v.runAgent(t, v.b)
	for _, id := range []string{old, live} {
		for _, in := range []capsuleprotocol.RequestActivity{reviewSteps(1, 1, 3), reviewJournal(1, "summary.md")} {
			if err := v.s.ReportRequestActivityFromVM(ctx, vmB, id, in); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The old request ended long ago; the live one still runs.
	if _, err := v.s.pool.Exec(ctx, `UPDATE agent_requests SET state='EXPIRED',expires_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, old); err != nil {
		t.Fatal(err)
	}
	if _, err := worker.PurgeFinished(ctx, "local", pastRetention(), MinFinishedRetention, 100); err != nil {
		t.Fatal(err)
	}
	if v.count(t, "SELECT count(*) FROM request_activity WHERE request_id=$1", old) != 0 ||
		v.count(t, "SELECT count(*) FROM request_activity_steps WHERE request_id=$1", old) != 0 {
		t.Fatal("an audited request kept its steps and journal past the retention")
	}
	if v.count(t, "SELECT count(*) FROM agent_requests WHERE id=$1", old) != 1 {
		t.Fatal("the audit's request record went before its event")
	}
	if v.count(t, "SELECT count(*) FROM request_activity_steps WHERE request_id=$1", live) != 3 ||
		v.count(t, "SELECT count(*) FROM request_activity WHERE request_id=$1 AND journal IS NOT NULL", live) != 1 {
		t.Fatal("a running request lost its activity")
	}
	// Before the retention, nothing goes.
	if _, err := v.s.pool.Exec(ctx, `UPDATE agent_requests SET state='EXPIRED' WHERE id=$1`, live); err != nil {
		t.Fatal(err)
	}
	if _, err := worker.PurgeFinished(ctx, "local", nil, MinFinishedRetention, 100); err != nil {
		t.Fatal(err)
	}
	if v.count(t, "SELECT count(*) FROM request_activity_steps WHERE request_id=$1", live) != 3 {
		t.Fatal("a request's activity went before its retention")
	}
}

// Review R3 #3: the requester reads the recipient's steps only while the
// recipient agent is live, as ADR 026 says.
func TestTheRequesterReadsNoStepsOnceTheRecipientIsGone(t *testing.T) {
	v := newVisibilityLab(t)
	ctx := t.Context()
	if _, err := v.s.pool.Exec(ctx, "UPDATE agents SET inbound_mode='auto' WHERE id=$1", v.b); err != nil {
		t.Fatal(err)
	}
	_, mandate := v.invocation(t, v.alice, "inv")
	req := v.send(t, mandate, "r1", "Work.", "")
	vmB := v.runAgent(t, v.b)
	if err := v.s.ReportRequestActivityFromVM(ctx, vmB, req, reviewSteps(1, 1, 3)); err != nil {
		t.Fatal(err)
	}
	if got, err := v.c.SentRequestActivity(ctx, v.alice, req, 0, 100); err != nil || len(got.Steps) != 3 {
		t.Fatal("before", got, err)
	}
	if _, err := v.s.pool.Exec(ctx, "UPDATE agents SET phase='DELETING' WHERE id=$1", v.b); err != nil {
		t.Fatal(err)
	}
	got, err := v.c.SentRequestActivity(ctx, v.alice, req, 0, 100)
	if err != nil || len(got.Steps) != 0 || got.StepsTruncated || got.State == "" {
		t.Fatal("the requester read a deleted recipient's steps", got, err)
	}
	list, err := v.c.SentRequests(ctx, v.alice, "", "", 10)
	if err != nil || len(list) != 1 || list[0].Steps != 0 || list[0].LastStepAt != nil {
		t.Fatal("the list counts a deleted recipient's steps", list, err)
	}
	if one, err := v.c.SentRequest(ctx, v.alice, req); err != nil || one.Steps != 0 || one.LastStepAt != nil {
		t.Fatal("the request counts a deleted recipient's steps", one, err)
	}
}

// Review R3 #4: the lists read the shared briefs without locking their
// content: a delivery that holds it does not block them, and two lists
// cannot deadlock.
func TestBriefReadsInListsTakeNoRowLock(t *testing.T) {
	v := newVisibilityLab(t)
	ctx := t.Context()
	_, mandate := v.invocation(t, v.alice, "inv")
	req := v.send(t, mandate, "r1", "Question.", "A shared brief.")
	if _, err := v.c.ShareRequestBrief(ctx, v.alice, req, "share"); err != nil {
		t.Fatal(err)
	}
	var payload string
	if err := v.s.pool.QueryRow(ctx, "SELECT payload_ref FROM agent_requests WHERE id=$1", req).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	held, err := v.s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Rollback(context.Background())
	if _, err = held.Exec(ctx, "SELECT 1 FROM transit_payloads WHERE id=$1 FOR UPDATE", payload); err != nil {
		t.Fatal(err)
	}
	quick, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	items, err := v.c.HeldRequests(quick, v.melvin, v.b, "", 100)
	if err != nil || len(items) != 1 || items[0].Brief != "A shared brief." {
		t.Fatal("the held list waited on, or missed, the brief", items, err)
	}
	received, err := v.c.ReceivedRequests(quick, v.melvin, v.b, "", 100)
	if err != nil || len(received) != 1 || received[0].Brief != "A shared brief." {
		t.Fatal("the received list waited on, or missed, the brief", received, err)
	}
}

// Review R3 #5: the host bounds what a guest reports: one journal per run,
// rewritten a few times at most, and a rate of calls per request, refused
// before the agent's lock.
func TestTheHostBoundsTheActivityCalls(t *testing.T) {
	v := newVisibilityLab(t)
	ctx := t.Context()
	if _, err := v.s.pool.Exec(ctx, "UPDATE agents SET inbound_mode='auto' WHERE id=$1", v.b); err != nil {
		t.Fatal(err)
	}
	_, mandate := v.invocation(t, v.alice, "inv")
	req := v.send(t, mandate, "r1", "Work.", "")
	other := v.send(t, mandate, "r2", "More work.", "")
	vmB := v.runAgent(t, v.b)
	journalPath := func() string {
		t.Helper()
		got, err := v.c.ReceivedRequestActivity(ctx, v.melvin, v.b, req, 0, 10)
		if err != nil || got.Journal == nil {
			t.Fatal(got, err)
		}
		return got.Journal.Changes[0].Path
	}
	for i, path := range []string{"a.md", "b.md", "c.md", "d.md", "e.md"} {
		if err := v.s.ReportRequestActivityFromVM(ctx, vmB, req, reviewJournal(1, path)); err != nil {
			t.Fatal(i, err)
		}
	}
	if got := journalPath(); got != "d.md" {
		t.Fatal("one run's journal was rewritten more than its bound", got)
	}
	if err := v.s.ReportRequestActivityFromVM(ctx, vmB, req, reviewJournal(2, "f.md")); err != nil || journalPath() != "f.md" {
		t.Fatal("a later run's journal", err)
	}
	// The rate: a burst, then refusals.
	refused := 0
	for i := 0; i < 30; i++ {
		err := v.s.ReportRequestActivityFromVM(ctx, vmB, other, reviewSteps(1, i+1, 1))
		if errors.Is(err, ErrRateLimited) {
			refused++
		} else if err != nil {
			t.Fatal(i, err)
		}
	}
	if refused == 0 || refused > 15 {
		t.Fatal("refused calls", refused)
	}
	// A refused call does not wait for the agent's lock.
	held, err := v.s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Rollback(context.Background())
	if _, err = held.Exec(ctx, "SELECT 1 FROM agents WHERE id=$1 FOR UPDATE", v.b); err != nil {
		t.Fatal(err)
	}
	quick, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err = v.s.ReportRequestActivityFromVM(quick, vmB, other, reviewSteps(1, 99, 1)); !errors.Is(err, ErrRateLimited) {
		t.Fatal("a call past the rate", err)
	}
}

// Review R3 #10: the sent list's cursor is one of the caller's requests;
// another's gives an empty page, as the received list does.
func TestTheSentListCursorIsTheCallersOwn(t *testing.T) {
	v := newVisibilityLab(t)
	ctx := t.Context()
	_, mandate := v.invocation(t, v.alice, "inv")
	v.send(t, mandate, "r1", "First.", "")
	second := v.send(t, mandate, "r2", "Second.", "")
	_, bobMandate := v.invocation(t, v.bob, "bob-inv")
	bobs := v.send(t, bobMandate, "r3", "Bob's.", "")
	if page, err := v.c.SentRequests(ctx, v.alice, "", second, 10); err != nil || len(page) != 1 {
		t.Fatal("after her own", page, err)
	}
	if page, err := v.c.SentRequests(ctx, v.alice, "", bobs, 10); err != nil || len(page) != 0 {
		t.Fatal("after bob's request", page, err)
	}
}

// Review R3 #11: a retried batch of steps already stored, at the bound, does
// not mark the steps truncated.
func TestARetriedBatchAtTheBoundIsNotATruncation(t *testing.T) {
	v := newVisibilityLab(t)
	ctx := t.Context()
	if _, err := v.s.pool.Exec(ctx, "UPDATE agents SET inbound_mode='auto' WHERE id=$1", v.b); err != nil {
		t.Fatal(err)
	}
	_, mandate := v.invocation(t, v.alice, "inv")
	req := v.send(t, mandate, "r1", "Work hard.", "")
	vmB := v.runAgent(t, v.b)
	n := capsuleprotocol.MaxActivitySteps
	for first := 1; first <= MaxRequestSteps; first += n {
		if _, err := v.s.pool.Exec(ctx, "UPDATE request_activity SET call_tat=NULL WHERE request_id=$1", req); err != nil {
			t.Fatal(err) // the steps are many; the rate is not what this checks
		}
		if err := v.s.ReportRequestActivityFromVM(ctx, vmB, req, reviewSteps(1, first, n)); err != nil {
			t.Fatal(first, err)
		}
	}
	if err := v.s.ReportRequestActivityFromVM(ctx, vmB, req, reviewSteps(1, MaxRequestSteps-n+1, n)); err != nil {
		t.Fatal(err)
	}
	got, err := v.c.ReceivedRequestActivity(ctx, v.melvin, v.b, req, 0, MaxRequestStepPage)
	if err != nil || len(got.Steps) != MaxRequestSteps || got.StepsTruncated {
		t.Fatal("a retried batch truncated the steps", len(got.Steps), got.StepsTruncated, err)
	}
	if err := v.s.ReportRequestActivityFromVM(ctx, vmB, req, reviewSteps(1, MaxRequestSteps+1, 1)); err != nil {
		t.Fatal(err)
	}
	if got, err = v.c.ReceivedRequestActivity(ctx, v.melvin, v.b, req, 0, 1); err != nil || !got.StepsTruncated {
		t.Fatal("a new step past the bound", got.StepsTruncated, err)
	}
}
