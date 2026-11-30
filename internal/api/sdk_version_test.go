package api

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
)

// SDK-06: GET /v1/version names, before any credential, the release the
// server was built for and the version of the contract it implements: the
// contract's info.version. A client refuses an api_major it does not know
// and an operation newer than the release.
func TestVersionNamesTheReleaseAndTheContract(t *testing.T) {
	s, err := New(&controlplane.Store{}, &controlplane.Accounts{})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", "/v1/version", nil))
	var v struct {
		Major      int    `json:"api_major"`
		Protocol   int    `json:"cli_protocol"`
		Release    string `json:"release"`
		APIVersion string `json:"api_version"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil || v.Major != 1 || v.Protocol != 1 {
		t.Fatal(w.Code, w.Body.String())
	}
	if v.Release != Release || Release != "development" {
		t.Fatal("release", v.Release, "unstamped binary", Release)
	}
	doc := loadOpenAPI(t)
	info, _ := doc.root["info"].(map[string]any)
	if contract, _ := info["version"].(string); v.APIVersion != contract || contract == "" {
		t.Fatalf("api_version %q, contract info.version %q", v.APIVersion, info["version"])
	}
	schema := doc.paths()["/v1/version"].(map[string]any)["get"].(map[string]any)["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	properties, _ := schema["properties"].(map[string]any)
	required, _ := schema["required"].([]any)
	// Older servers send neither release nor api_version: a client reads
	// them as optional.
	for _, field := range []string{"api_major", "cli_protocol", "release", "api_version"} {
		if properties[field] == nil || slices.Contains(required, any(field)) != (field == "api_major" || field == "cli_protocol") {
			t.Error("the contract does not describe", field)
		}
	}
}
