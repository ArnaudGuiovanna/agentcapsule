package capsuleprotocol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// activityFake is the host's side of the activity calls (ADR 026).
type activityFake struct {
	platformFake
	mu        sync.Mutex
	requests  []string
	activity  []RequestActivity
	submitted []Submission
}

func (a *activityFake) ReportRequestActivity(_ context.Context, id string, in RequestActivity) error {
	a.calls.Add(1)
	a.mu.Lock()
	defer a.mu.Unlock()
	switch id {
	case "arq_closed":
		return &PlatformError{Code: "transition"}
	case "arq_broken":
		return errors.New("deadlock on request_activity at 10.0.0.7")
	}
	a.requests = append(a.requests, id)
	a.activity = append(a.activity, in)
	return nil
}

func (a *activityFake) Submit(_ context.Context, _ string, in Submission) (PlatformReceipt, error) {
	a.calls.Add(1)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.submitted = append(a.submitted, in)
	return PlatformReceipt{RequestID: "arq_new", State: "PENDING_APPROVAL"}, nil
}

// The recipient's adapter reports the steps of its run and its journal on the
// request it works on; the call carries nothing else, and the host's errors
// cross as typed codes only.
func TestRequestActivityCrossesThePlatformChannel(t *testing.T) {
	api := &activityFake{}
	c, _, _, _ := platformFixtureFor(t, api)
	steps := RequestActivity{Steps: []ActivityStep{
		{Run: 1, Seq: 1, Call: 1, Tool: "write", Phase: "start", Path: "notes/q3.md"},
		{Run: 1, Seq: 2, Call: 1, Tool: "write", Phase: "end", Status: "ok", DurationMS: 7, Path: "notes/q3.md"},
	}}
	journal := RequestActivity{Journal: &WorkJournal{Run: 1, Outcome: "completed", Created: 1, Complete: true,
		Changes: []JournalChange{{Change: "created", Path: "notes/q3.md", SizeBytes: 120}}}}
	if err := c.ReportRequestActivity(t.Context(), "arq_1", steps); err != nil {
		t.Fatal(err)
	}
	if err := c.ReportRequestActivity(t.Context(), "arq_1", journal); err != nil {
		t.Fatal(err)
	}
	if len(api.activity) != 2 || api.requests[0] != "arq_1" || len(api.activity[0].Steps) != 2 || api.activity[0].Steps[1] != steps.Steps[1] ||
		api.activity[1].Journal == nil || api.activity[1].Journal.Changes[0].Path != "notes/q3.md" {
		t.Fatalf("%+v", api.activity)
	}
	var pe *PlatformError
	if err := c.ReportRequestActivity(t.Context(), "arq_closed", steps); !errors.As(err, &pe) || pe.Code != "transition" {
		t.Fatal(err)
	}
	if err := c.ReportRequestActivity(t.Context(), "arq_broken", steps); !errors.As(err, &pe) || pe.Code != "unavailable" || bytes.Contains([]byte(err.Error()), []byte("10.0.0.7")) {
		t.Fatal("a host error crossed the channel", err)
	}

	calls := api.calls.Load()
	// The client refuses what the host would refuse, before sending it.
	for _, bad := range []RequestActivity{
		{},
		{Steps: []ActivityStep{{Run: 1, Seq: 1, Call: 1, Tool: "bash", Phase: "start", Path: "run.sh"}}},
		{Steps: steps.Steps, Journal: journal.Journal},
	} {
		if err := c.ReportRequestActivity(t.Context(), "arq_1", bad); !errors.Is(err, ErrProtocol) {
			t.Fatal("client accepted", bad, err)
		}
	}
	for _, id := range []string{"", "a/b", string(make([]byte, 101))} {
		if err := c.ReportRequestActivity(t.Context(), id, steps); !errors.Is(err, ErrProtocol) {
			t.Fatalf("request ID %q accepted", id)
		}
	}
	// The host refuses a malformed call, and the activity field on any other
	// route, without reaching the platform.
	for _, bad := range []struct {
		path string
		in   platformRequest
	}{
		{"/v1/agent-requests/arq_1/activity", platformRequest{RequestID: "arq_2", Activity: &steps}},
		{"/v1/agent-requests/arq_1/activity", platformRequest{RequestID: "arq_1"}},
		{"/v1/agent-requests/arq_1/activity", platformRequest{RequestID: "arq_1", Activity: &steps, Key: "k"}},
		{"/v1/agent-requests/arq_1/activity", platformRequest{RequestID: "arq_1", Activity: &steps, Reply: &Reply{Outcome: "declined"}}},
		{"/v1/agent-requests/arq_1/activity", platformRequest{RequestID: "arq_1", Activity: &RequestActivity{Steps: []ActivityStep{{Run: 1, Seq: 1, Call: 1, Tool: "python", Phase: "start"}}}}},
		{"/v1/agent-requests/a/b/activity", platformRequest{RequestID: "a/b", Activity: &steps}},
		{"/v1/agent-requests/arq_1/reply", platformRequest{RequestID: "arq_1", Key: "k", Reply: &Reply{Outcome: "declined"}, Activity: &steps}},
		{"/v1/agent-requests/arq_1/status", platformRequest{RequestID: "arq_1", Activity: &steps}},
		{"/v1/agent-requests", platformRequest{Key: "k", Submission: &Submission{RecipientAgentID: "b"}, Activity: &steps}},
	} {
		in := bad.in
		if _, err := c.call(t.Context(), bad.path, &in); err == nil {
			t.Fatal("accepted", bad.path, bad.in)
		}
	}
	if api.calls.Load() != calls {
		t.Fatal("a refused call reached the platform")
	}
}

// A submission carries the requesting agent's brief to the platform.
func TestSubmissionCarriesTheBrief(t *testing.T) {
	api := &activityFake{}
	c, _, _, _ := platformFixtureFor(t, api)
	in := Submission{RecipientAgentID: "b", MandateID: "m", ExpiresAt: time.Now().Add(time.Hour), Brief: "Check the Q3 figures.",
		Payload: &PeerPayload{Content: []TextContent{{Type: "text", Text: "Please check the attached figures."}}}}
	if _, err := c.Submit(t.Context(), "k", in); err != nil {
		t.Fatal(err)
	}
	if len(api.submitted) != 1 || api.submitted[0].Brief != "Check the Q3 figures." {
		t.Fatalf("%+v", api.submitted)
	}
}

// A host without the activity API answers "unavailable"; an older guest's
// bridge, which does not know the field, refuses the call as "invalid".
func TestRequestActivityWithoutTheAPIIsUnavailable(t *testing.T) {
	id := Identity{Incarnation: 1, AgentID: "a", Generation: 1, VMID: "0123456789abcdef"}
	h := &platformHandler{id: id, api: minimalPlatform{}, slots: make(chan struct{}, 1), localAuth: func(*http.Request) bool { return true }}
	in := platformRequest{Protocol: Version, Identity: id, RequestID: "arq_1",
		Activity: &RequestActivity{Steps: []ActivityStep{{Run: 1, Seq: 1, Call: 1, Tool: "bash", Phase: "start"}}}}
	body, _ := json.Marshal(in)
	rec := httptest.NewRecorder()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/agent-requests/arq_1/activity", bytes.NewReader(body)))
	var out platformResponse
	if rec.Code != http.StatusServiceUnavailable || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.Code != "unavailable" {
		t.Fatal(rec.Code, rec.Body.String())
	}
	var old map[string]any
	if json.Unmarshal(body, &old) != nil || old["activity"] == nil {
		t.Fatal("the activity field is not on the wire")
	}
}
