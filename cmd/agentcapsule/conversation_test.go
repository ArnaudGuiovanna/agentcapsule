package main

import (
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestConversationLabelsTheInvocationAndPiControlTogether(t *testing.T) {
	type part struct {
		Type string                    `json:"type"`
		Text string                    `json:"text"`
		JSON map[string]map[string]any `json:"json"`
	}
	decode := func(b []byte) (string, []part) {
		t.Helper()
		var body struct {
			Conversation *string `json:"conversation_id"`
			Content      []part  `json:"content"`
		}
		if err := json.Unmarshal(b, &body); err != nil {
			t.Fatal(err)
		}
		label := "<none>"
		if body.Conversation != nil {
			label = *body.Conversation
		}
		return label, body.Content
	}
	plain, err := conversationInvocation([]byte(`{"content":[{"type":"text","text":"hello"}],"ttl_seconds":60}`), "conv-1", false)
	if label, content := decode(plain); err != nil || label != "conv-1" || len(content) != 1 || content[0].Text != "hello" || !strings.Contains(string(plain), `"ttl_seconds":60`) {
		t.Fatal("a plain invocation", string(plain), err)
	}
	c := connection{PiProfiles: map[string]piProfile{"pi-model": {Provider: "capsule-openai", ContextWindow: 64000, MaxOutputTokens: 2048}}}
	pi, err := piInvocation([]byte(`{"content":[{"type":"text","text":"read"}]}`), c, "pi-model", false)
	if err != nil {
		t.Fatal(err)
	}
	pi, err = conversationInvocation(pi, "conv-1", false)
	if label, content := decode(pi); err != nil || label != "conv-1" || content[0].JSON["agentcapsule_pi"]["conversation"] != "conv-1" ||
		content[0].JSON["agentcapsule_pi"]["context_window"] != float64(64000) || content[1].Text != "read" {
		t.Fatal("a Pi invocation", string(pi), err)
	}
	status, err := piInvocation([]byte(`{}`), c, "", true)
	if err != nil {
		t.Fatal(err)
	}
	status, err = conversationInvocation(status, "conv-1", true)
	if label, content := decode(status); err != nil || label != "<none>" || len(content) != 1 || content[0].JSON["agentcapsule_pi"]["action"] != "status" || content[0].JSON["agentcapsule_pi"]["conversation"] != "conv-1" {
		t.Fatal("a Pi status query is not a message of the conversation", string(status), err)
	}
	if _, err = conversationInvocation([]byte(`{"content":[{"type":"text","text":"x"}]}`), "conv-1", true); err == nil {
		t.Fatal("a status conversation without a Pi control")
	}
	for _, bad := range []string{"", "a b", strings.Repeat("x", 65), "a/b"} {
		if _, err = conversationInvocation(plain, bad, false); err == nil {
			t.Fatalf("label %q accepted", bad)
		}
	}
}

func TestAgentInvokeSendsTheConversationOnce(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/version":
			io.WriteString(w, `{"api_major":1,"cli_protocol":1}`)
		case "GET /v1/organizations/current":
			io.WriteString(w, `{"organization":{"id":"org1"}}`)
		case "POST /v1/agents/support/invocations":
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			bodies = append(bodies, string(b))
			mu.Unlock()
			w.WriteHeader(202)
			io.WriteString(w, `{"id":"op_1","agent_id":"support","state":"accepted","result_available":false,"conversation_id":"conv-1"}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	t.Setenv("AGENTCAPSULE_CONFIG_DIR", filepath.Join(dir, "config"))
	config, err := configDir()
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	c := connection{URL: srv.URL, Kind: "organization", Organization: "org1", Token: "private", CA: ca,
		PiProfiles: map[string]piProfile{"pi-model": {Provider: "capsule-openai", ContextWindow: 64000, MaxOutputTokens: 2048}}}
	if err = saveContext(config, "org", c); err != nil {
		t.Fatal(err)
	}
	invoke := func(extra ...string) error {
		args := append([]string{"--context", "org", "agent", "invoke", "support", "--file", "-", "--idempotency-key", "k-" + strings.Join(extra, "")}, extra...)
		return run(t.Context(), args, strings.NewReader(`{"content":[{"type":"text","text":"hello"}]}`), io.Discard, io.Discard)
	}
	if err = invoke("--conversation", "conv-1", "--pi-profile", "pi-model"); err != nil {
		t.Fatal(err)
	}
	if err = invoke("--conversation", "conv-1"); err != nil {
		t.Fatal(err)
	}
	if err = invoke("--conversation", "a b"); err == nil {
		t.Fatal("a malformed label was sent")
	}
	if len(bodies) != 2 || !strings.Contains(bodies[0], `"conversation_id":"conv-1"`) || !strings.Contains(bodies[0], `"conversation":"conv-1"`) ||
		!strings.Contains(bodies[1], `"conversation_id":"conv-1"`) || strings.Contains(bodies[1], "agentcapsule_pi") {
		t.Fatal("sent bodies", bodies)
	}
}
