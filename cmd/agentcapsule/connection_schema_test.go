package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// validate checks a JSON value against the JSON Schema subset the handoff
// schema uses. An unknown keyword fails, so the schema stays checkable.
func validate(root, schema map[string]any, v any, at string) error {
	if ref, ok := schema["$ref"].(string); ok {
		name := strings.TrimPrefix(ref, "#/$defs/")
		def, found := root["$defs"].(map[string]any)[name].(map[string]any)
		if !found {
			return fmt.Errorf("%s: unknown $ref %s", at, ref)
		}
		return validate(root, def, v, at)
	}
	for key, rule := range schema {
		switch key {
		case "$schema", "$id", "title", "description", "$defs":
		case "type":
			ok := false
			switch rule {
			case "object":
				_, ok = v.(map[string]any)
			case "array":
				_, ok = v.([]any)
			case "string":
				_, ok = v.(string)
			default:
				return fmt.Errorf("%s: unsupported type %v", at, rule)
			}
			if !ok {
				return fmt.Errorf("%s: expected %v", at, rule)
			}
		case "const":
			if fmt.Sprint(v) != fmt.Sprint(rule) {
				return fmt.Errorf("%s: expected %v", at, rule)
			}
		case "enum":
			if !slices.ContainsFunc(rule.([]any), func(e any) bool { return e == v }) {
				return fmt.Errorf("%s: %v is not allowed", at, v)
			}
		case "pattern":
			if s, ok := v.(string); !ok || !regexp.MustCompile(rule.(string)).MatchString(s) {
				return fmt.Errorf("%s: does not match %v", at, rule)
			}
		case "minLength":
			if s, ok := v.(string); !ok || len(s) < int(rule.(float64)) {
				return fmt.Errorf("%s: too short", at)
			}
		case "minItems":
			if a, ok := v.([]any); !ok || len(a) < int(rule.(float64)) {
				return fmt.Errorf("%s: too few items", at)
			}
		case "required":
			for _, name := range rule.([]any) {
				if _, ok := v.(map[string]any)[name.(string)]; !ok {
					return fmt.Errorf("%s: missing %v", at, name)
				}
			}
		case "properties", "additionalProperties":
			object, ok := v.(map[string]any)
			if !ok {
				return fmt.Errorf("%s: expected object", at)
			}
			properties, _ := schema["properties"].(map[string]any)
			for name, value := range object {
				sub, known := properties[name].(map[string]any)
				if !known {
					if schema["additionalProperties"] == false {
						return fmt.Errorf("%s: unexpected %s", at, name)
					}
					continue
				}
				if key == "properties" {
					if err := validate(root, sub, value, at+"."+name); err != nil {
						return err
					}
				}
			}
		case "items":
			for i, item := range v.([]any) {
				if err := validate(root, rule.(map[string]any), item, fmt.Sprintf("%s[%d]", at, i)); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("%s: unsupported keyword %s", at, key)
		}
	}
	return nil
}

func connectionSchema(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("../../docs/api/app-connection.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err = json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	return schema
}

func TestApplicationConnectionMatchesItsPublishedSchema(t *testing.T) {
	schema := connectionSchema(t)
	current := `{"id":"app_1","tenant_id":"org_1","name":"monapp","issuer":"https://id.example.net/realms/agentcapsule","client_id":"monapp",
		"audience":"agentcapsule-api","redirect_uris":["https://monapp.example.net/cb"],"policy_ids":["pol_1"],"status":"active",
		"verification_keys":[],"generation":1,"policies":[{"id":"pol_1","allowed_teams":["team_1"],"manager_ids":["prn_1"]}]}`
	older := `{"id":"app_1","tenant_id":"org_1","issuer":"https://id.example.net/realms/agentcapsule","client_id":"monapp",
		"audience":"agentcapsule-api","redirect_uris":["https://monapp.example.net/cb"],"policy_ids":[],"status":"disabled"}`
	for name, body := range map[string]string{"current API": current, "API without policies": older} {
		var out bytes.Buffer
		cli := console{out: &out, contextName: "acme"}
		err := cli.applicationCommand(t.Context(), action{name: "app connection", path: "/v1/applications/app_1"},
			connection{URL: "https://agents.example.net:9443", Organization: "org_1"}, reply{Data: []byte(body), RequestID: "req_1"}, "")
		if err != nil {
			t.Fatal(name, err)
		}
		var doc map[string]any
		if err = json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if err = validate(schema, schema, doc, "$"); err != nil {
			t.Fatal(name, err, out.String())
		}
		if err = validate(schema, schema["$defs"].(map[string]any)["connection"].(map[string]any), doc["data"], "$.data"); err != nil {
			t.Fatal(name, err)
		}
		data := doc["data"].(map[string]any)
		if name == "current API" && fmt.Sprint(data["policies"]) != "[map[allowed_teams:[team_1] id:pol_1 manager_ids:[prn_1]]]" {
			t.Fatal("policies not handed over", data["policies"])
		}
		if fmt.Sprint(data["scopes"]) != fmt.Sprint(appScopes) {
			t.Fatal("scopes", data["scopes"])
		}
	}
	// The validator rejects what the schema excludes.
	valid := map[string]any{"version": float64(1), "observed_at": "2026-11-30T00:00:00Z", "data": map[string]any{
		"api_url": "https://a", "application_id": "app_1", "organization_id": "org_1", "issuer": "https://i", "discovery_url": "https://i/.well-known/openid-configuration",
		"client_id": "c", "audience": "agentcapsule-api", "redirect_uris": []any{"https://r"}, "policy_ids": []any{}, "status": "active",
		"response_type": "code", "code_challenge_method": "S256", "scopes": []any{"openid"},
		"policies": []any{map[string]any{"id": "pol_1", "allowed_teams": []any{}, "manager_ids": []any{}}}}}
	if err := validate(schema, schema, valid, "$"); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(d map[string]any){
		func(d map[string]any) { delete(d, "scopes") },
		func(d map[string]any) { d["provisioning_token"] = "secret" },
		func(d map[string]any) { d["status"] = "revoked" },
		func(d map[string]any) { d["scopes"] = []any{"team:read"} },
		func(d map[string]any) { d["api_url"] = "http://a" },
		func(d map[string]any) { d["redirect_uris"] = []any{} },
		func(d map[string]any) { delete(d["policies"].([]any)[0].(map[string]any), "manager_ids") },
	} {
		doc, _ := json.Marshal(valid)
		var changed map[string]any
		json.Unmarshal(doc, &changed)
		mutate(changed["data"].(map[string]any))
		if validate(schema, schema, changed, "$") == nil {
			t.Fatalf("schema accepted %v", changed["data"])
		}
	}
	var enum []string
	for _, s := range schema["$defs"].(map[string]any)["connection"].(map[string]any)["properties"].(map[string]any)["scopes"].(map[string]any)["items"].(map[string]any)["enum"].([]any) {
		enum = append(enum, s.(string))
	}
	if !slices.Equal(enum, appScopes) {
		t.Fatal("the schema's scopes differ from the CLI's", enum)
	}
}

func TestApplicationConnectionRefusesIncompletePolicies(t *testing.T) {
	body := `{"id":"app_1","tenant_id":"org_1","issuer":"https://id.example.net","policy_ids":["pol_1"],"policies":[{"id":"pol_1"}]}`
	err := console{out: &bytes.Buffer{}}.applicationCommand(t.Context(), action{name: "app connection", path: "/v1/applications/app_1"},
		connection{Organization: "org_1"}, reply{Data: []byte(body)}, "")
	if err == nil {
		t.Fatal("accepted a policy without teams or managers")
	}
}
