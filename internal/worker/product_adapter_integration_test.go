//go:build linux && cgo && kvm_integration && kvm_product_integration

package worker

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/llmgateway"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/llmservice"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/telemetry"
)

// An ordinary agent image (Python, the official OpenAI SDK, a tool loop),
// adapted off-host by scripts/build-adapted-harness.py without changing the
// agent, runs in the guest: capsule-adapter answers each invocation by running
// the agent, whose SDK reaches the organization's model through the endpoint on
// the VM's loopback and the platform channel. The host's model sees the
// agent's own request, tools included, under the upstream model and the
// organization's credential; the agent reads an attached file with a tool call.
func TestProductWorkerTenantRunsAnAdaptedAgent(t *testing.T) {
	pkg := os.Getenv("AGENTCAPSULE_KVM_ADAPTED_HARNESS")
	if pkg == "" {
		t.Fatal("AGENTCAPSULE_KVM_ADAPTED_HARNESS must name the adapted-agent package (verify-product-guest.py --adapted-harness)")
	}
	l := newRegistryLab(t)
	var calls, toolCalls atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Model    string `json:"model"`
			Stream   *bool  `json:"stream"`
			Messages []struct {
				Role    string  `json:"role"`
				Content *string `json:"content"`
			} `json:"messages"`
			Tools []json.RawMessage `json:"tools"`
		}
		if r.URL.Path != "/chat/completions" || r.Header.Get("Authorization") != "Bearer kvm-model-secret" ||
			json.NewDecoder(r.Body).Decode(&req) != nil || req.Model != "host-model" || req.Stream != nil || len(req.Tools) != 2 || len(req.Messages) < 2 {
			http.Error(w, "unexpected request", 400)
			return
		}
		calls.Add(1)
		last := req.Messages[len(req.Messages)-1]
		text := ""
		if last.Content != nil {
			text = *last.Content
		}
		reply := func(message string) {
			_, _ = fmt.Fprintf(w, `{"id":"c","object":"chat.completion","created":1,"model":"host-model","choices":[{"index":0,"message":%s,"finish_reason":"stop"}],"usage":{"prompt_tokens":20,"completion_tokens":6}}`, message)
		}
		switch {
		case last.Role == "tool":
			answer, _ := json.Marshal(map[string]string{"role": "assistant", "content": "The file says: " + strings.TrimSpace(text)})
			reply(string(answer))
		case strings.Contains(text, "Attached files:\n- "):
			path := strings.SplitN(strings.SplitN(text, "Attached files:\n- ", 2)[1], " (", 2)[0]
			args, _ := json.Marshal(map[string]string{"path": path})
			call, _ := json.Marshal(map[string]any{"role": "assistant", "content": nil, "tool_calls": []map[string]any{{"id": "call_1", "type": "function",
				"function": map[string]string{"name": "read_file", "arguments": string(args)}}}})
			toolCalls.Add(1)
			reply(string(call))
		default:
			answer, _ := json.Marshal(map[string]string{"role": "assistant", "content": "model answer to: " + strings.TrimSpace(text)})
			reply(string(answer))
		}
	}))
	t.Cleanup(provider.Close)
	svc, err := llmservice.New(l.accounts, llmgateway.NewForTests(llmgateway.Config{Timeout: 30 * time.Second, MaxAttempts: 1}, llmgateway.TestOptions{Loopback: true}))
	if err != nil {
		t.Fatal(err)
	}
	if err = l.worker.EnableLLM(svc); err != nil {
		t.Fatal(err)
	}
	var p controlplane.LLMProvider
	l.request(l.owner(), "POST", "/v1/llm/providers", "provider", controlplane.CreateLLMProviderInput{Name: "host-model", Kind: "openai_compatible",
		BaseURL: provider.URL, Secret: "kvm-model-secret"}, 201, &p)
	// The organization names its alias after the model the agent asks for.
	l.request(l.owner(), "POST", "/v1/llm/aliases", "alias", controlplane.CreateLLMAliasInput{Alias: "gpt-4o", ProviderID: p.ID, UpstreamModel: "host-model"}, 201, nil)

	ref := l.importPackage(pkg, "acme/adapted-agent", "1.0.0")
	agent := l.createOn("adapted", "adapted-agent", "1.0.0").AgentID
	l.bootsFrom(agent, ref, 1)
	if got := l.ask(agent, "ad-1", "hello"); !strings.Contains(got, "model answer to: hello") {
		t.Fatal("the adapted agent did not answer through its model", got)
	}

	file := []byte("The access code of the vault is 4417.\n")
	sum := sha256.Sum256(file)
	var attachment controlplane.Attachment
	l.raw(l.user(), "/v1/agents/"+agent+"/attachments", "vault", map[string]string{
		"Content-Type": "text/plain", "X-Attachment-Name": "vault.txt", "X-Content-SHA256": hex.EncodeToString(sum[:])}, file, 201, &attachment)
	var inv controlplane.Invocation
	l.request(l.user(), "POST", "/v1/agents/"+agent+"/invocations", "ad-file", map[string]any{
		"content": []map[string]string{{"type": "text", "text": "What is the access code of the vault?"}}, "attachments": []string{attachment.ID}}, 202, &inv)
	l.await("adapted invocation with a file", true, func() bool {
		var v controlplane.Invocation
		l.request(l.user(), "GET", "/v1/invocations/"+inv.ID, "", nil, 200, &v)
		if v.State == "failed" || v.State == "canceled" || v.State == "expired" {
			t.Fatal("invocation ended without an answer", v.State, v.ErrorCode)
		}
		return v.State == "completed"
	})
	if got := string(l.request(l.user(), "GET", "/v1/invocations/"+inv.ID+"/result", "", nil, 200, nil)); !strings.Contains(got, "The file says: The access code of the vault is 4417.") {
		t.Fatal("the adapted agent did not read the attached file with its tool", got)
	}
	if toolCalls.Load() != 1 || calls.Load() != 3 {
		t.Fatal("model calls", calls.Load(), "tool calls", toolCalls.Load())
	}

	// Every model call was metered for this agent.
	var usage controlplane.LLMUsageReport
	l.request(l.owner(), "GET", "/v1/llm/usage?period=day", "", nil, 200, &usage)
	if len(usage.Lines) != 1 || usage.Lines[0].AgentID != agent || usage.Lines[0].Calls != 3 || usage.Lines[0].SettledInput != 60 {
		t.Fatal("usage", usage)
	}

	l.lifecycle(agent, "sleep", "ad-sleep")
	l.lifecycle(agent, "wake", "ad-wake")
	if got := l.ask(agent, "ad-2", "again"); !strings.Contains(got, "model answer to: again") {
		t.Fatal("the adapted agent did not answer after sleep and wake", got)
	}
}

// Pi, the coding agent, unmodified (scripts/build-pi-harness.py packs an
// installed release with the Node.js it runs on), runs in a jailed microVM and
// reaches a real model: the organization's provider is the host's model server
// (Ollama) or a hosted OpenAI-compatible provider, whose key the organization
// holds. Pi reads an attached file with its own read tool. It then answers from
// its session alone, in the next invocation and again after sleep and wake: the
// session is on the agent's encrypted volume.
func TestProductWorkerTenantRunsPiOnARealModel(t *testing.T) {
	pkg, url, model := os.Getenv("AGENTCAPSULE_KVM_PI_HARNESS"), os.Getenv("AGENTCAPSULE_KVM_PI_MODEL_URL"), os.Getenv("AGENTCAPSULE_KVM_PI_MODEL")
	if pkg == "" || url == "" || model == "" {
		t.Fatal("AGENTCAPSULE_KVM_PI_HARNESS, AGENTCAPSULE_KVM_PI_MODEL_URL and AGENTCAPSULE_KVM_PI_MODEL are required (verify-product-guest.py --pi-harness)")
	}
	// A local Ollama needs no key; a hosted provider does. The key is sealed in
	// the organization's provider and sent with the warm-up call, never logged.
	key := os.Getenv("AGENTCAPSULE_KVM_PI_API_KEY")
	authMode := "secret"
	if key == "" {
		authMode = "none"
	}
	l := newRegistryLab(t)
	svc, err := llmservice.New(l.accounts, llmgateway.NewForTests(llmgateway.Config{Timeout: 3 * time.Minute, MaxAttempts: 1}, llmgateway.TestOptions{Loopback: true}))
	if err != nil {
		t.Fatal(err)
	}
	if err = l.worker.EnableLLM(svc); err != nil {
		t.Fatal(err)
	}
	// A local model server unloads an idle model and may take minutes to load
	// it again: load it first, so that Pi's answers are timed, not the loading.
	// It also checks the key and the account before anything else, with the
	// provider's own answer (which masks the key). No output cap: OpenAI's
	// reasoning models (gpt-5 and later) refuse max_tokens, and the answer to
	// "hi" is short anyway.
	warm := &http.Client{Timeout: 10 * time.Minute}
	body, _ := json.Marshal(map[string]any{"model": model, "messages": []map[string]string{{"role": "user", "content": "hi"}}})
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, strings.TrimRight(url, "/")+"/chat/completions", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := warm.Do(req)
	if err != nil {
		t.Fatal("the model server did not load the model", err)
	}
	// A refusal (a wrong key answers 401, an account without credits 402 or
	// 429) would otherwise only show later as a failed invocation, without the
	// server's reason.
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the model server refused %s: HTTP %d: %s", model, resp.StatusCode, strings.TrimSpace(string(answer)))
	}

	var p controlplane.LLMProvider
	l.request(l.owner(), "POST", "/v1/llm/providers", "provider", controlplane.CreateLLMProviderInput{Name: "pi-model-server", Kind: "openai_compatible",
		BaseURL: url, AuthMode: authMode, Secret: key}, 201, &p)
	// Pi asks for "pi-model" (its models.json); the organization decides what it is.
	l.request(l.owner(), "POST", "/v1/llm/aliases", "alias", controlplane.CreateLLMAliasInput{Alias: "pi-model", ProviderID: p.ID, UpstreamModel: model}, 201, nil)

	pi := packageRelease(t, pkg)
	ref := l.importPackage(pkg, "acme/"+pi.Name, pi.Version)
	agent := l.createWith("pi", pi.Name, pi.Version, 1024).AgentID
	l.bootsFrom(agent, ref, 1)

	// ask sends bob's text (and files) and waits for Pi's answer: one run of Pi,
	// several calls to a real model.
	ask := func(key, text string, files ...string) string {
		t.Helper()
		var inv controlplane.Invocation
		in := map[string]any{"content": []map[string]string{{"type": "text", "text": text}}}
		if len(files) > 0 {
			in["attachments"] = files
		}
		l.request(l.user(), "POST", "/v1/agents/"+agent+"/invocations", key, in, 202, &inv)
		l.awaitFor("Pi answering "+key, true, 5*time.Minute, func() bool {
			var v controlplane.Invocation
			l.request(l.user(), "GET", "/v1/invocations/"+inv.ID, "", nil, 200, &v)
			if v.State == "failed" || v.State == "canceled" || v.State == "expired" {
				t.Fatal("invocation ended without an answer", v.State, v.ErrorCode)
			}
			return v.State == "completed"
		})
		return string(l.request(l.user(), "GET", "/v1/invocations/"+inv.ID+"/result", "", nil, 200, nil))
	}

	file := []byte("The access code of the vault is 4417.\n")
	sum := sha256.Sum256(file)
	var attachment controlplane.Attachment
	l.raw(l.user(), "/v1/agents/"+agent+"/attachments", "pi-vault", map[string]string{
		"Content-Type": "text/plain", "X-Attachment-Name": "vault.txt", "X-Content-SHA256": hex.EncodeToString(sum[:])}, file, 201, &attachment)
	first := ask("pi-1", "Read the attached file with the read tool, then tell me the access code of the vault.", attachment.ID)
	t.Log("Pi, first answer:", first)
	if !strings.Contains(first, "4417") {
		t.Fatal("Pi did not read the attached file", first)
	}
	var usage controlplane.LLMUsageReport
	l.request(l.owner(), "GET", "/v1/llm/usage?period=day", "", nil, 200, &usage)
	if len(usage.Lines) != 1 || usage.Lines[0].AgentID != agent || usage.Lines[0].Calls < 2 || usage.Lines[0].SettledInput == 0 {
		t.Fatal("Pi's model calls (a tool call, then the answer) were not metered", usage)
	}
	t.Log("model calls so far:", usage.Lines[0].Calls, "input tokens:", usage.Lines[0].SettledInput)

	question := "Without reading any file again, what was the access code of the vault I asked you about?"
	second := ask("pi-2", question)
	t.Log("Pi, second answer:", second)
	if !strings.Contains(second, "4417") {
		t.Fatal("Pi did not keep its session between invocations", second)
	}
	l.lifecycle(agent, "sleep", "pi-sleep")
	l.lifecycle(agent, "wake", "pi-wake")
	third := ask("pi-3", question)
	t.Log("Pi, after sleep and wake:", third)
	if !strings.Contains(third, "4417") {
		t.Fatal("Pi lost its session across sleep and wake", third)
	}
}

// Two agents of one organization, each an A2A server written with the official
// A2A Go SDK (examples/a2a-agent, packed by scripts/build-a2a-harness.py) and
// run unchanged by capsule-adapter, talk over A2A from their own microVMs.
// Asked by bob, agent a resolves b's Agent Card at the adapter's A2A endpoint
// on its loopback and sends b a message: a peer request under the invocation's
// mandate, delivered to b's VM, where b's adapter sends it to b's server as one
// message. b's answer comes back to a as the task's artifact, and a answers
// bob with it. b has no card until the organization makes it discoverable, and
// it accepts requests at once only under the "auto" inbound policy. Asked again
// while b sleeps, the request wakes b.
func TestProductWorkerTenantAgentsTalkOverA2A(t *testing.T) {
	pkg := os.Getenv("AGENTCAPSULE_KVM_A2A_HARNESS")
	if pkg == "" {
		t.Fatal("AGENTCAPSULE_KVM_A2A_HARNESS must name the a2a-agent package (verify-product-guest.py --a2a-harness)")
	}
	l := newRegistryLab(t)
	// The worker's metrics and job events, as its service wires them (OPS-02).
	registry := telemetry.NewRegistry()
	if err := l.worker.EnableTelemetry(registry, l.root, 2); err != nil {
		t.Fatal(err)
	}
	jobLog := &lockedBuffer{}
	vocabulary := map[string][]string{"event": {"job_done", "job_retried"}, "kind": JobKinds(), "reason": RetryReasons()}
	if err := l.worker.EnableJobEvents(telemetry.NewLogger(jobLog, vocabulary), telemetry.NewLogger(jobLog, vocabulary)); err != nil {
		t.Fatal(err)
	}
	ref := l.importPackage(pkg, "acme/a2a-agent", "1.0.0")
	a := l.createOn("a2a-a", "a2a-agent", "1.0.0").AgentID
	b := l.createOn("a2a-b", "a2a-agent", "1.0.0").AgentID
	for _, id := range []string{a, b} {
		l.bootsFrom(id, ref, 2)
	}
	exchanges := func() map[string]int {
		t.Helper()
		rows, err := l.db.Query(t.Context(), "SELECT state,count(*) FROM agent_requests WHERE sender_agent_id=$1 AND recipient_agent_id=$2 GROUP BY state", a, b)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]int{}
		for rows.Next() {
			var state string
			var n int
			if err = rows.Scan(&state, &n); err != nil {
				t.Fatal(err)
			}
			out[state] = n
		}
		return out
	}

	t.Log("stage: the adapter sends an invocation to the agent's own A2A server")
	if got := l.ask(b, "a2a-direct", "hello"); !strings.Contains(got, "echo: hello") {
		t.Fatal("b did not answer through its A2A server", got)
	}

	t.Log("stage: a hidden agent has no card")
	if got := l.ask(a, "a2a-hidden", "ask "+b+" are you there?"); !strings.Contains(got, "could not ask "+b) {
		t.Fatal("a reached an agent that is not discoverable", got)
	}
	if n := exchanges(); len(n) != 0 {
		t.Fatal("a request reached a hidden agent", n)
	}

	t.Log("stage: a asks b over A2A")
	l.request(l.owner(), "PUT", "/v1/agents/"+b+"/directory", "b-visible", map[string]any{"visible": true,
		"description": "Answers with the text it receives.", "skills": []int{10301}}, 200, nil)
	l.request(l.owner(), "PUT", "/v1/agents/"+b+"/inbound", "b-auto", map[string]string{"mode": "auto"}, 200, nil)
	question := "what is the capital of France?"
	got, traced := l.askTraced(a, "a2a-ask", "ask "+b+" "+question)
	if !strings.Contains(got, b+" answered: echo: "+question) {
		t.Fatal("a did not get b's answer over A2A", got)
	}
	if n := exchanges(); len(n) != 1 || n["REPLIED"] != 1 {
		t.Fatal("the exchange is not one replied request", n)
	}

	t.Log("stage: a request wakes the agent it is for")
	l.lifecycle(b, "sleep", "a2a-b-sleep")
	if _, ok := l.runs(1)[a]; !ok {
		t.Fatal("a stopped with b")
	}
	if got := l.ask(a, "a2a-wake", "ask "+b+" are you awake?"); !strings.Contains(got, b+" answered: echo: are you awake?") {
		t.Fatal("a did not get an answer from a sleeping b", got)
	}
	if _, ok := l.runs(2)[b]; !ok {
		t.Fatal("b did not wake for the request")
	}
	if n := exchanges(); len(n) != 1 || n["REPLIED"] != 2 {
		t.Fatal("exchanges", n)
	}

	t.Log("stage: the organization's wake budget holds a request until it allows a wake")
	var queue controlplane.QueueStatus
	l.request(l.owner(), "GET", "/v1/queue", "", nil, 200, &queue)
	if queue.PeerWakesLastHour != 1 {
		t.Fatal("the request that woke b was not counted", queue.PeerWakesLastHour)
	}
	limits := controlplane.QueueLimits{MaxPendingPerAgent: 100, MaxPendingTenant: 1000, MaxPeerWakesPerHour: 1}
	l.request(l.owner(), "POST", "/v1/queue/limits", "one-wake", limits, 200, nil)
	l.lifecycle(b, "sleep", "a2a-b-sleep-again")
	var inv controlplane.Invocation
	l.request(l.user(), "POST", "/v1/agents/"+a+"/invocations", "a2a-budget", map[string]any{
		"content": []map[string]string{{"type": "text", "text": "ask " + b + " still there?"}}}, 202, &inv)
	held := 0
	for deadline := time.Now().Add(2 * time.Minute); held < 5; {
		if time.Now().After(deadline) {
			t.Fatal("the request was never held by the wake budget", exchanges())
		}
		if l.passHeldByWakeBudget("the request waits for a wake") {
			held++
		}
		time.Sleep(200 * time.Millisecond)
	}
	if _, ok := l.runs(1)[a]; !ok {
		t.Fatal("a stopped while its request waited")
	}
	if n := exchanges(); n["DELIVERING"] != 1 || n["REPLIED"] != 2 {
		t.Fatal("the held request is not waiting", n)
	}
	limits.MaxPeerWakesPerHour = 2
	l.request(l.owner(), "POST", "/v1/queue/limits", "two-wakes", limits, 200, nil)
	l.await("the request once the budget allows a wake", true, func() bool {
		var v controlplane.Invocation
		l.request(l.user(), "GET", "/v1/invocations/"+inv.ID, "", nil, 200, &v)
		if v.State == "failed" || v.State == "canceled" || v.State == "expired" {
			t.Fatal("invocation ended without an answer", v.State, v.ErrorCode)
		}
		return v.State == "completed"
	})
	if got := string(l.request(l.user(), "GET", "/v1/invocations/"+inv.ID+"/result", "", nil, 200, nil)); !strings.Contains(got, b+" answered: echo: still there?") {
		t.Fatal("a did not get b's answer once b could wake", got)
	}
	if _, ok := l.runs(2)[b]; !ok {
		t.Fatal("b did not wake within the new budget")
	}
	l.request(l.owner(), "GET", "/v1/queue", "", nil, 200, &queue)
	if queue.PeerWakesLastHour != 2 {
		t.Fatal("wakes counted", queue.PeerWakesLastHour)
	}

	t.Log("stage: the worker's metrics and job events tell what happened, by request ID")
	scrape := httptest.NewRecorder()
	registry.Handler(5*time.Second).ServeHTTP(scrape, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	metrics := scrape.Body.String()
	value := func(series string) float64 {
		t.Helper()
		for _, line := range strings.Split(metrics, "\n") {
			if rest, ok := strings.CutPrefix(line, series+" "); ok {
				v, err := strconv.ParseFloat(rest, 64)
				if err != nil {
					t.Fatal(line, err)
				}
				return v
			}
		}
		t.Fatal("no series", series, metrics)
		return 0
	}
	if value("agentcapsule_worker_vms_running") != 2 || value("agentcapsule_worker_vm_capacity") != 2 ||
		value(`agentcapsule_worker_vm_starts_total{outcome="started"}`) < 3 ||
		value(`agentcapsule_worker_jobs_total{kind="delivery",outcome="done"}`) < 4 ||
		value(`agentcapsule_worker_job_retries_total{kind="delivery",reason="wake_budget"}`) < 1 {
		t.Fatal("worker metrics", metrics)
	}
	if ratio := value("agentcapsule_worker_root_disk_used_ratio"); ratio <= 0 || ratio >= 1 {
		t.Fatal("disk ratio", ratio)
	}
	// The invocation's delivery to a and a's request to b both lead back to
	// bob's API request.
	events := jobLog.String()
	if n := strings.Count(events, `"event":"job_done","kind":"delivery","request_id":"`+traced+`"`); n < 2 {
		t.Fatal("job events carrying the request ID", n, events)
	}
	if !strings.Contains(events, `"event":"job_retried","kind":"delivery"`) || !strings.Contains(events, `"reason":"wake_budget"`) {
		t.Fatal("no job event for the wait at the wake budget", events)
	}
}

// askTraced is ask, and also returns the X-Request-ID of bob's invocation.
func (l *registryLab) askTraced(agentID, key, text string) (string, string) {
	t := l.t
	t.Helper()
	body, _ := json.Marshal(map[string]any{"content": []map[string]string{{"type": "text", "text": text}}})
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, l.server.URL+"/v1/agents/"+agentID+"/invocations", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+l.user())
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", key)
	resp, err := l.server.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	var inv controlplane.Invocation
	err = json.NewDecoder(resp.Body).Decode(&inv)
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted || err != nil || len(resp.Header.Get("X-Request-ID")) != 32 {
		t.Fatal("traced invocation", resp.StatusCode, err)
	}
	l.await("invocation "+key, true, func() bool {
		var v controlplane.Invocation
		l.request(l.user(), "GET", "/v1/invocations/"+inv.ID, "", nil, 200, &v)
		if v.State == "failed" || v.State == "canceled" || v.State == "expired" {
			t.Fatal("invocation ended without an answer", v.State, v.ErrorCode)
		}
		return v.State == "completed"
	})
	return string(l.request(l.user(), "GET", "/v1/invocations/"+inv.ID+"/result", "", nil, 200, nil)), resp.Header.Get("X-Request-ID")
}

// passHeldByWakeBudget runs one dispatch pass and reports whether a delivery
// waited for the organization's wake budget. Any other failure fails the test.
func (l *registryLab) passHeldByWakeBudget(stage string) bool {
	l.t.Helper()
	opts := DispatchOptions{Batch: 4, WorkLease: 3 * time.Minute, DeliveryLease: 30 * time.Second, RetryBase: time.Second, RetryMax: 10 * time.Second}
	err := l.worker.DispatchPass(l.t.Context(), opts, 90*time.Second)
	if err != nil && !onlyWakeBudget(err) {
		l.t.Fatal(stage, "worker dispatch", err)
	}
	return err != nil
}

// onlyWakeBudget accepts a pass whose only failures are deliveries that wait
// for the wake budget, never one that also hides another failure.
func onlyWakeBudget(err error) bool {
	if err == controlplane.ErrWakeBudget {
		return true
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		children := joined.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !onlyWakeBudget(child) {
				return false
			}
		}
		return true
	}
	if wrapped, ok := err.(interface{ Unwrap() error }); ok {
		return onlyWakeBudget(wrapped.Unwrap())
	}
	return false
}
