package api

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
)

func TestHTTPConversationLabelsListAndFilterTheRequestersOwn(t *testing.T) {
	l, at, owner := apiAgentsLab(t)
	transit, err := controlplane.NewTransit(l.store, "v1", map[string][]byte{"v1": bytes.Repeat([]byte{0x46}, 32)}, 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err = transit.ActivateKeys(t.Context()); err != nil {
		t.Fatal(err)
	}
	server, err := NewForHostWithTransit(l.store, l.server.accounts, "local", transit)
	if err != nil {
		t.Fatal(err)
	}
	server.SetDelegatedIdentityVerifier(l.verifier)
	l.server = server
	agent := apiActiveTenantAgent(t, l, owner, "conversing")
	bob := apiAddMember(t, l, owner, "bob", "agent_user")
	apiAddMember(t, l, owner, "carol", "agent_user")
	bobToken := l.sign(t, at, "bob-invoke", "bob", invokeScopes)
	carolToken := l.sign(t, at, "carol-invoke", "carol", invokeScopes)
	if r := call(t, l.server, "POST", "/v1/agents/"+agent+"/assignments", owner, "asg", `{"principal_id":"`+bob.PrincipalID+`","permissions":["read_metadata","invoke"]}`); r.Code != 201 {
		t.Fatal("assign", r.Code, r.Body.String())
	}
	res := "/v1/agents/" + agent + "/invocations"
	labelled := `{"conversation_id":"conv_7a-B","content":[{"type":"text","text":"private opening"}]}`
	made := call(t, l.server, "POST", res, bobToken, "c1", labelled)
	var first controlplane.Invocation
	if made.Code != 202 || json.Unmarshal(made.Body.Bytes(), &first) != nil || first.ConversationID != "conv_7a-B" {
		t.Fatal("labelled invocation", made.Code, made.Body.String())
	}
	if r := call(t, l.server, "POST", res, bobToken, "c1", labelled); r.Code != 202 || r.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatal("labelled replay", r.Code)
	}
	if r := call(t, l.server, "POST", res, bobToken, "c1", strings.Replace(labelled, "conv_7a-B", "conv_other", 1)); r.Code != 422 || !strings.Contains(r.Body.String(), "idempotency_key_reused") {
		t.Fatal("the label is not part of the request's fingerprint", r.Code, r.Body.String())
	}
	for i, bad := range []string{`"a b"`, `"` + strings.Repeat("x", 65) + `"`, `""`, `7`} {
		body := `{"conversation_id":` + bad + `,"content":[{"type":"text","text":"x"}]}`
		if r := call(t, l.server, "POST", res, bobToken, "bad-"+string(rune('a'+i)), body); r.Code != 400 {
			t.Fatal("malformed label accepted", bad, r.Code, r.Body.String())
		}
	}
	if r := call(t, l.server, "POST", res, bobToken, "plain", `{"content":[{"type":"text","text":"plain"}]}`); r.Code != 202 || strings.Contains(r.Body.String(), "conversation_id") {
		t.Fatal("unlabelled invocation", r.Code, r.Body.String())
	}

	filtered := call(t, l.server, "GET", res+"?conversation_id=conv_7a-B", bobToken, "", "")
	var page struct {
		Items []controlplane.Invocation `json:"items"`
	}
	if filtered.Code != 200 || json.Unmarshal(filtered.Body.Bytes(), &page) != nil || len(page.Items) != 1 || page.Items[0].ID != first.ID {
		t.Fatal("filtered list", filtered.Code, filtered.Body.String())
	}
	for _, bad := range []string{"", "a%20b", strings.Repeat("x", 65)} {
		if r := call(t, l.server, "GET", res+"?conversation_id="+bad, bobToken, "", ""); r.Code != 400 {
			t.Fatal("malformed filter accepted", bad, r.Code)
		}
	}
	if r := call(t, l.server, "GET", "/v1/invocations/"+first.ID, owner, "", ""); r.Code != 200 || strings.Contains(r.Body.String(), "conv_7a-B") {
		t.Fatal("an administrator read another person's label", r.Code, r.Body.String())
	}

	conversations := "/v1/agents/" + agent + "/conversations"
	listed := call(t, l.server, "GET", conversations, bobToken, "", "")
	var got struct {
		Items []controlplane.Conversation `json:"items"`
	}
	if listed.Code != 200 || json.Unmarshal(listed.Body.Bytes(), &got) != nil || len(got.Items) != 1 {
		t.Fatal("conversations", listed.Code, listed.Body.String())
	}
	if c := got.Items[0]; c.ConversationID != "conv_7a-B" || c.AgentID != agent || c.InvocationCount != 1 || c.FirstInvocationID != first.ID || c.LastInvocationID != first.ID || c.LastState != "accepted" {
		t.Fatalf("conversation %+v", c)
	}
	if strings.Contains(listed.Body.String(), "private opening") {
		t.Fatal("a conversation shows content")
	}
	if r := call(t, l.server, "GET", conversations+"?after=conv_7a-B&limit=1", bobToken, "", ""); r.Code != 200 || strings.TrimSpace(r.Body.String()) != `{"items":[]}` {
		t.Fatal("after the last conversation", r.Code, r.Body.String())
	}
	if r := call(t, l.server, "GET", conversations, owner, "", ""); r.Code != 200 || strings.TrimSpace(r.Body.String()) != `{"items":[]}` {
		t.Fatal("an administrator listed another person's conversations", r.Code, r.Body.String())
	}
	if r := call(t, l.server, "GET", conversations, carolToken, "", ""); r.Code != 404 {
		t.Fatal("a member who does not see the agent listed its conversations", r.Code)
	}
	for _, query := range []string{"?limit=0", "?limit=201", "?limit=x", "?after=a%20b"} {
		if r := call(t, l.server, "GET", conversations+query, bobToken, "", ""); r.Code != 400 {
			t.Fatal("bad query accepted", query, r.Code)
		}
	}
	if r := call(t, l.server, "POST", conversations, bobToken, "post", "{}"); r.Code != 405 {
		t.Fatal("conversations accepted a POST", r.Code)
	}
}
