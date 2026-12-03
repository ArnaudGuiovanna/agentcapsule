//go:build linux && cgo && kvm_integration && kvm_product_integration

package worker

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/llmgateway"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/llmservice"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/pgnotify"
)

// scriptedPiModel answers Pi's chat completions from a script: the run that
// contains marker calls the tools of its script in order, then says done.
type scriptedPiModel struct {
	mu      sync.Mutex
	scripts []piScript
}

type piScript struct {
	marker string
	tools  [][2]string // name, JSON arguments
	done   string
}

func (m *scriptedPiModel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Model    string            `json:"model"`
		Stream   bool              `json:"stream"`
		Messages []json.RawMessage `json:"messages"`
	}
	if r.URL.Path != "/chat/completions" || json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "unexpected request", 400)
		return
	}
	all, tools := "", 0
	for _, raw := range req.Messages {
		var role struct{ Role string }
		_ = json.Unmarshal(raw, &role)
		if role.Role == "tool" {
			tools++
		}
		all += string(raw)
	}
	m.mu.Lock()
	var tool *[2]string
	text := "ok"
	for _, s := range m.scripts {
		if strings.Contains(all, s.marker) {
			if tools < len(s.tools) {
				tool = &s.tools[tools]
			} else {
				text = s.done
			}
			break
		}
	}
	m.mu.Unlock()
	delta := map[string]any{"content": text}
	finish := "stop"
	if tool != nil {
		delta = map[string]any{"tool_calls": []map[string]any{{"index": 0, "id": fmt.Sprintf("call_%d", tools), "type": "function",
			"function": map[string]string{"name": tool[0], "arguments": tool[1]}}}}
		finish = "tool_calls"
	}
	usage := map[string]int{"prompt_tokens": 20, "completion_tokens": 5, "total_tokens": 25}
	if !req.Stream {
		message := map[string]any{"role": "assistant", "content": delta["content"], "tool_calls": delta["tool_calls"]}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "c", "object": "chat.completion", "created": 1, "model": req.Model,
			"choices": []map[string]any{{"index": 0, "message": message, "finish_reason": finish}}, "usage": usage})
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	chunk := func(d map[string]any, reason any, u any) {
		b, _ := json.Marshal(map[string]any{"id": "c", "object": "chat.completion.chunk", "created": 1, "model": req.Model,
			"choices": []map[string]any{{"index": 0, "delta": d, "finish_reason": reason}}, "usage": u})
		fmt.Fprintf(w, "data: %s\n\n", b)
	}
	chunk(map[string]any{"role": "assistant"}, nil, nil)
	chunk(delta, nil, nil)
	chunk(map[string]any{}, finish, usage)
	fmt.Fprint(w, "data: [DONE]\n\n")
}

// Two Pi agents of one organization (ADR 026). Bob asks agent A, which asks
// agent B with agent_ask and a brief. B holds the request for Melvin, its
// owner, who sees the brief only once Bob shares it. Melvin accepts; B
// writes a file and runs a command. Melvin follows B's steps, with the
// file's path, and reads the journal of B's workspace; Bob follows the
// steps without paths and reads the reply. Pi, capsule-adapter, capsule-init's
// bridge and the worker carry the brief, the steps and the journal; the
// model is scripted, so that the run is the same each time.
func TestProductPiAgentsShowARequestsBriefStepsAndJournal(t *testing.T) {
	pkg := os.Getenv("AGENTCAPSULE_KVM_PI_HARNESS")
	if pkg == "" {
		t.Fatal("AGENTCAPSULE_KVM_PI_HARNESS must name the pi-agent package (verify-product-guest.py --pi-harness)")
	}
	l := newRegistryLab(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Minute)
	defer cancel()
	h, err := pgnotify.New(l.store.Connect, "agentcapsule_invocation_stream")
	if err != nil {
		t.Fatal(err)
	}
	hubCtx, stopHub := context.WithCancel(ctx)
	hubDone := make(chan struct{})
	go func() { defer close(hubDone); _ = h.Run(hubCtx) }()
	defer func() { stopHub(); <-hubDone }()
	if err = l.worker.EnableOutputStreams(DefaultOutputStreams, h); err != nil {
		t.Fatal(err)
	}
	if err = l.handler.StartEventStreams(ctx, 8); err != nil {
		t.Fatal(err)
	}

	model := &scriptedPiModel{}
	upstream := httptest.NewServer(model)
	defer upstream.Close()
	svc, err := llmservice.New(l.accounts, llmgateway.NewForTests(llmgateway.Config{MaxAttempts: 1}, llmgateway.TestOptions{Loopback: true}))
	if err != nil {
		t.Fatal(err)
	}
	if err = l.worker.EnableLLM(svc); err != nil {
		t.Fatal(err)
	}
	var provider controlplane.LLMProvider
	l.request(l.owner(), "POST", "/v1/llm/providers", "provider", controlplane.CreateLLMProviderInput{Name: "scripted", Kind: "openai_compatible", BaseURL: upstream.URL, AuthMode: "none"}, 201, &provider)
	l.request(l.owner(), "POST", "/v1/llm/aliases", "alias", controlplane.CreateLLMAliasInput{Alias: "pi-model", ProviderID: provider.ID, UpstreamModel: "scripted"}, 201, nil)

	pi := packageRelease(t, pkg)
	ref := l.importPackage(pkg, "acme/"+pi.Name, pi.Version)
	a := l.createWith("pi-a", pi.Name, pi.Version, 1024).AgentID
	b := l.createWith("pi-b", pi.Name, pi.Version, 1024).AgentID
	l.bootsFrom(a, ref, 2)
	l.bootsFrom(b, ref, 2)
	l.request(l.owner(), "PUT", "/v1/agents/"+b+"/directory", "b-visible", map[string]any{"visible": true, "description": "Finance reviews.", "skills": []int{10301}}, 200, nil)

	// Melvin owns B: read_content on it. Erin is a member without a right.
	var melvinMember, erinMember controlplane.Member
	l.request(l.owner(), "POST", "/v1/members", "melvin", controlplane.CreateMemberInput{Issuer: l.id.trust.Issuer, Subject: "melvin", DisplayName: "Melvin", Role: "agent_user"}, 201, &melvinMember)
	l.request(l.owner(), "POST", "/v1/members", "erin", controlplane.CreateMemberInput{Issuer: l.id.trust.Issuer, Subject: "erin", DisplayName: "Erin", Role: "agent_user"}, 201, &erinMember)
	l.request(l.owner(), "POST", "/v1/agents/"+b+"/assignments", "assign-melvin",
		controlplane.CreateAssignmentInput{PrincipalID: melvinMember.PrincipalID, Permissions: []string{"read_metadata", "invoke", "read_content"}}, 201, nil)
	melvin := func() string { return l.id.token(t, "melvin") }
	erin := func() string { return l.id.token(t, "erin") }

	const question = "Q3 travel lines: line 1 is 320 EUR, line 2 is 1,900 EUR. Check them against the policy."
	const brief = "Check two Q3 travel lines against the policy."
	ask, _ := json.Marshal(map[string]any{"agent_id": b, "question": question, "brief": brief})
	write, _ := json.Marshal(map[string]string{"path": "review/q3.md", "content": "line 2 exceeds the policy"})
	model.mu.Lock()
	model.scripts = []piScript{
		{marker: "finance agent", tools: [][2]string{{"agent_ask", string(ask)}}, done: "I asked the finance agent."},
		{marker: "Q3 travel lines", tools: [][2]string{{"write", string(write)}, {"bash", `{"command":"ls review"}`}}, done: "Reviewed: line 2 exceeds the policy."},
	}
	model.mu.Unlock()

	t.Log("stage: Bob asks A, which asks B with a brief")
	var inv controlplane.Invocation
	l.request(l.user(), "POST", "/v1/agents/"+a+"/invocations", "ask-finance", map[string]any{
		"content": []map[string]string{{"type": "text", "text": "Ask the finance agent " + b + " to check the Q3 travel lines."}}}, 202, &inv)
	l.awaitFor("A's answer", true, 5*time.Minute, func() bool {
		var v controlplane.Invocation
		l.request(l.user(), "GET", "/v1/invocations/"+inv.ID, "", nil, 200, &v)
		if v.State == "failed" || v.State == "canceled" || v.State == "expired" {
			t.Fatal("A's invocation ended without an answer", v.State, v.ErrorCode)
		}
		return v.State == "completed"
	})
	if events := invocationEvents(t, l, ctx, inv.ID); !strings.Contains(events, `"step":"tool.agent_ask"`) || strings.Contains(events, "travel lines: line 1") {
		t.Fatal("A's steps on its event stream", events)
	}

	t.Log("stage: the brief stays private until Bob shares it")
	var sent struct {
		Items []controlplane.SentRequest `json:"items"`
	}
	l.request(l.user(), "GET", "/v1/sent-requests?agent_id="+a, "", nil, 200, &sent)
	if len(sent.Items) != 1 || sent.Items[0].RecipientAgentID != b || sent.Items[0].InvocationID != inv.ID || sent.Items[0].BriefStatus != "private" {
		t.Fatalf("Bob's sent requests %+v", sent.Items)
	}
	request := sent.Items[0].ID
	var held struct {
		Items []controlplane.HeldRequest `json:"items"`
	}
	l.request(melvin(), "GET", "/v1/agents/"+b+"/held-requests", "", nil, 200, &held)
	if len(held.Items) != 1 || held.Items[0].ID != request || held.Items[0].BriefStatus != "private" || held.Items[0].Brief != "" {
		t.Fatalf("Melvin's held requests before sharing %+v", held.Items)
	}
	var mine controlplane.SentRequest
	l.request(l.user(), "GET", "/v1/sent-requests/"+request, "", nil, 200, &mine)
	if mine.Brief != brief {
		t.Fatal("Bob does not read his own brief", mine.Brief)
	}
	l.request(melvin(), "POST", "/v1/sent-requests/"+request+"/share-brief", "melvin-shares", map[string]any{}, 404, nil)
	l.request(l.user(), "POST", "/v1/sent-requests/"+request+"/share-brief", "bob-shares", map[string]any{}, 200, nil)
	l.request(melvin(), "GET", "/v1/agents/"+b+"/held-requests", "", nil, 200, &held)
	if len(held.Items) != 1 || held.Items[0].BriefStatus != "shared" || held.Items[0].Brief != brief {
		t.Fatalf("Melvin's held requests after sharing %+v", held.Items)
	}
	l.request(erin(), "GET", "/v1/agents/"+b+"/received-requests", "", nil, 404, nil)
	l.request(l.owner(), "GET", "/v1/agents/"+b+"/received-requests", "", nil, 403, nil)

	t.Log("stage: Melvin accepts; B works and replies")
	l.request(melvin(), "POST", "/v1/agents/"+b+"/held-requests/"+request+"/accept", "melvin-accepts", map[string]any{}, 200, nil)
	l.awaitFor("B's reply", true, 5*time.Minute, func() bool {
		var v controlplane.SentRequest
		l.request(l.user(), "GET", "/v1/sent-requests/"+request, "", nil, 200, &v)
		if v.State == "FAILED" || v.State == "EXPIRED" || v.State == "CANCELED" || v.State == "DECLINED" {
			t.Fatal("the request ended without a reply", v.State)
		}
		return v.State == "REPLIED"
	})
	var activity controlplane.RequestActivity
	l.awaitFor("B's journal", true, time.Minute, func() bool {
		l.request(melvin(), "GET", "/v1/agents/"+b+"/received-requests/"+request+"/activity", "", nil, 200, &activity)
		return activity.Journal != nil
	})
	var got []string
	for _, s := range activity.Steps {
		got = append(got, s.Tool+":"+s.Phase+":"+s.Status+":"+s.Path)
	}
	want := []string{"write:start::review/q3.md", "write:end:ok:review/q3.md", "bash:start::", "bash:end:ok:"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatal("B's steps for Melvin", got)
	}
	j := activity.Journal
	if j.Outcome != "completed" || j.Created != 1 || j.Modified != 0 || j.Deleted != 0 || !j.Complete || len(j.Changes) != 1 ||
		j.Changes[0].Path != "review/q3.md" || j.Changes[0].Change != "created" || j.Changes[0].SizeBytes != int64(len("line 2 exceeds the policy")) {
		t.Fatalf("B's journal %+v", j)
	}
	raw, _ := json.Marshal(activity)
	for _, secret := range []string{"ls review", "exceeds", "1,900", "travel lines"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("Melvin's view carries content:", secret)
		}
	}

	t.Log("stage: Bob follows B's progress without paths, and reads the reply")
	var progress controlplane.RequestActivity
	l.request(l.user(), "GET", "/v1/sent-requests/"+request+"/activity", "", nil, 200, &progress)
	if len(progress.Steps) != 4 || progress.Journal != nil {
		t.Fatalf("Bob's view of B's progress %+v", progress)
	}
	for _, s := range progress.Steps {
		if s.Path != "" {
			t.Fatal("Bob sees a path of B's workspace", s)
		}
	}
	l.request(l.user(), "GET", "/v1/sent-requests/"+request, "", nil, 200, &mine)
	if mine.Reply == nil || !strings.Contains(fmt.Sprint(mine.Reply.Content), "line 2 exceeds the policy") {
		t.Fatalf("Bob's reply %+v", mine.Reply)
	}
	l.request(melvin(), "GET", "/v1/sent-requests/"+request, "", nil, 404, nil)
}

// invocationEvents reads an invocation's stored events once it ended.
func invocationEvents(t *testing.T, l *registryLab, ctx context.Context, id string) string {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, "GET", l.server.URL+"/v1/invocations/"+id+"/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+l.user())
	c := *l.server.Client()
	c.Timeout = time.Minute
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b strings.Builder
	scan := bufio.NewScanner(resp.Body)
	scan.Buffer(make([]byte, 4096), 1<<20)
	for scan.Scan() {
		b.WriteString(scan.Text() + "\n")
		if scan.Text() == "event: end" {
			scan.Scan()
			b.WriteString(scan.Text() + "\n")
			break
		}
	}
	return b.String()
}
