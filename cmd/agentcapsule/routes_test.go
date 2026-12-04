package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestDeploymentAndConfigurationSyntax(t *testing.T) {
	for _, test := range []struct {
		args        []string
		input, path string
		body        map[string]any
	}{
		{[]string{"deployment", "plan", "--count", "100", "--template", "support@3", "--active-count", "2"}, "", "/v1/deployment-plans", map[string]any{"count": float64(100), "template": "support@3", "active_count": float64(2)}},
		{[]string{"corpus-build", "files", "b", "--status", "failed"}, "", "/v1/corpus-builds/b/review-file?path=report.json", nil},
		{[]string{"corpus-build", "index", "b"}, "", "/v1/corpus-builds/b/review-file?path=INDEX.md", nil},
		{[]string{"corpus-build", "try", "b", "--agent", "a", "--mount", "finance"}, "", "/v1/corpus-builds/b/try", map[string]any{"agent_id": "a", "mount": "finance"}},
		{[]string{"corpus-build", "publish", "b", "--version", "3"}, "", "/v1/corpus-builds/b/publish", map[string]any{"version": float64(3)}},
		{[]string{"corpus", "versions", "finance", "--include-deprecated"}, "", "/v1/corpus-releases?corpus_id=finance&include_deprecated=true", nil},
		{[]string{"operation", "wait", "--type", "corpus-build", "b"}, "", "/v1/corpus-builds/b", nil},
		{[]string{"source-credential", "create", "--kind", "gitlab", "--name", "local", "--host", "gitlab.example.org", "--secret-file", "-"}, "token", "/v1/source-credentials", map[string]any{"host": "gitlab.example.org", "kind": "gitlab", "name": "local", "secret": "token"}},
		{[]string{"agent", "resize", "agt_1", "--vcpus", "2", "--memory-mib", "512"}, "", "/v1/agents/agt_1/resize", map[string]any{"vcpus": float64(2), "memory_mib": float64(512)}},
		{[]string{"deployment", "apply", "--plan", "plan_3"}, "", "/v1/deployment-plans/plan_3/apply", nil},
		{[]string{"app", "register", "monapp", "--config", "-"}, "issuer: https://id.example.org", "/v1/applications", map[string]any{"name": "monapp", "issuer": "https://id.example.org"}},
		{[]string{"organization", "approve-client", "org_1", "--file", "-"}, "issuer: https://id.example.org\nclient_id: monapp", "/v1/organizations/org_1/application-clients", map[string]any{"issuer": "https://id.example.org", "client_id": "monapp"}},
		{[]string{"organization", "clients", "org_1", "--limit", "10"}, "", "/v1/organizations/org_1/application-clients?limit=10", nil},
		{[]string{"organization", "withdraw-client", "org_1", "apc_1"}, "", "/v1/organizations/org_1/application-clients/apc_1/withdraw", nil},
		{[]string{"access", "explain", "--member", "alice", "--agent", "support"}, "", "/v1/access/explain?agent=support&member=alice", nil},
		{[]string{"invocation", "watch", "op_3"}, "", "/v1/invocations/op_3/events", nil},
		{[]string{"invocation", "list", "pi1", "--state", "failed", "--limit", "4"}, "", "/v1/agents/pi1/invocations?limit=4&state=failed", nil},
		{[]string{"invocation", "list", "pi1", "--conversation", "conv_1"}, "", "/v1/agents/pi1/invocations?conversation_id=conv_1", nil},
		{[]string{"conversation", "list", "pi1", "--after", "conv_1", "--limit", "5"}, "", "/v1/agents/pi1/conversations?after=conv_1&limit=5", nil},
		{[]string{"operation", "show", "--type", "revocation", "arv_1"}, "", "/v1/access-revocations/arv_1", nil},
		{[]string{"operation", "wait", "--type", "revocation", "arv_1"}, "", "/v1/access-revocations/arv_1", nil},
		{[]string{"agent", "rename", "agt_1", "Pi de Melvin"}, "", "/v1/agents/agt_1/name", map[string]any{"name": "Pi de Melvin"}},
		{[]string{"agent", "rename", "agt_1", "--name", "Pi de Melvin"}, "", "/v1/agents/agt_1/name", map[string]any{"name": "Pi de Melvin"}},
		{[]string{"directory", "list", "--search", "Melvin", "--limit", "10"}, "", "/v1/directory/agents?limit=10&q=Melvin", nil},
		{[]string{"directory", "list", "--after", "agt_1"}, "", "/v1/directory/agents?after=agt_1", nil},
		{[]string{"directory", "visibility", "agt_1", "--visible", "false"}, "", "/v1/agents/agt_1/visibility", map[string]any{"visible": false}},
		{[]string{"directory", "visibility", "agt_1", "--visible", "true"}, "", "/v1/agents/agt_1/visibility", map[string]any{"visible": true}},
		{[]string{"directory", "visibility", "agt_1", "--file", "-"}, "visible: false", "/v1/agents/agt_1/visibility", map[string]any{"visible": false}},
		{[]string{"app-template", "approve", "app_1", "--template", "support@3", "--max-agents", "20"}, "", "/v1/applications/app_1/template-approvals", map[string]any{"template": "support@3", "max_agents": float64(20)}},
		{[]string{"app-template", "approve", "app_1", "--template", "support@3"}, "", "/v1/applications/app_1/template-approvals", map[string]any{"template": "support@3"}},
		{[]string{"app-template", "list", "app_1", "--limit", "10"}, "", "/v1/applications/app_1/template-approvals?limit=10", nil},
		{[]string{"app-template", "revoke", "app_1", "tpa_1"}, "", "/v1/applications/app_1/template-approvals/tpa_1/revoke", nil},
	} {
		pos, opts, err := parse(test.args)
		if err != nil {
			t.Fatal(err)
		}
		a, err := buildAction(pos, opts, strings.NewReader(test.input))
		if err != nil || a.path != test.path {
			t.Fatal(test.args, a.path, err)
		}
		if len(test.body) > 0 {
			var b map[string]any
			if err = json.Unmarshal(a.body, &b); err != nil {
				t.Fatal(err)
			}
			for k, v := range test.body {
				if b[k] != v {
					t.Fatal(b)
				}
			}
		}
	}
	for _, route := range []string{"https://other/v1/agents", "//other/v1/agents", "/v1/agents/%2e%2e", "/v1/x%2fy"} {
		if validRoute(route) {
			t.Fatal("unsafe path", route)
		}
	}
}

// ADR 028: a visibility is said, never assumed, and a rename takes one name.
func TestDirectoryAndRenameRefuseIncompleteInput(t *testing.T) {
	for _, args := range [][]string{
		{"directory", "visibility", "agt_1"},
		{"directory", "visibility", "agt_1", "--visible", "no"},
		{"directory", "visibility", "agt_1", "--visible", "false", "--file", "-"},
		{"agent", "rename", "agt_1", "Pi", "--name", "Other"},
		{"agent", "rename", "agt_1", "Pi", "extra"},
	} {
		pos, opts, err := parse(args)
		if err != nil {
			t.Fatal(args, err)
		}
		if _, err = buildAction(pos, opts, strings.NewReader("visible: true")); err == nil {
			t.Fatal("accepted", args)
		}
	}
}

func TestOperationStates(t *testing.T) {
	for input, want := range map[string]string{
		`{"state":"REVIEW"}`: "success", `{"state":"PUBLISHED"}`: "success", `{"state":"FAILED"}`: "failure", `{"state":"CANCELED"}`: "failure", `{"state":"EXPIRED"}`: "failure",
		`{"state":"QUEUED"}`: "pending", `{"state":"FETCHING"}`: "pending", `{"state":"SCANNING"}`: "pending", `{"state":"FETCHING_LFS"}`: "pending", `{"state":"CONVERTING"}`: "pending", `{"state":"PACKAGING"}`: "pending",
		`{"status":"SUCCEEDED"}`: "success", `{"state":"completed"}`: "success", `{"state":"READY"}`: "success",
		`{"state":"IMPORTING"}`: "pending", `{"state":"working"}`: "pending", `{"state":"scheduled"}`: "pending",
		`{"state":"REJECTED"}`: "failure", `{"status":"paused"}`: "failure",
		`{"kind":"member","state":"pending"}`: "pending", `{"kind":"member","state":"confirmed"}`: "success",
		`{"state":"lost","result_available":true}`:               "pending",
		`{"state":"lost","error_code":"requester_revoked"}`:      "failure",
		`{"state":"completed","lost_at":"2026-11-19T09:00:00Z"}`: "success",
	} {
		_, got, err := operationState([]byte(input))
		if err != nil || got != want {
			t.Fatal(input, got, err)
		}
	}
	if _, _, err := operationState([]byte(`{"status":"future_state"}`)); err == nil {
		t.Fatal("unknown state")
	}
}

func TestNamedCommandsHavePublishedHTTPContracts(t *testing.T) {
	raw, err := os.ReadFile("../../openapi/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var contract struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err = yaml.Unmarshal(raw, &contract); err != nil {
		t.Fatal(err)
	}
	routes := map[string]bool{}
	for path, verbs := range contract.Paths {
		for verb := range verbs {
			routes[strings.ToUpper(verb)+" "+param.ReplaceAllString(path, "{}")] = true
		}
	}
	for cmd, spec := range commands {
		method, path, _ := strings.Cut(spec, " ")
		if !routes[method+" /v1"+param.ReplaceAllString(path, "{}")] {
			t.Errorf("%s has no published contract for %s", cmd, spec)
		}
	}
}
