package api

import (
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// The contract is also the input of the TypeScript SDK's generator
// (docs/plan-sdk.md). These tests keep it generable: every operation is
// named, states who may call it and which SDK client wraps it, and the
// legacy owner domain is marked so that the generator leaves it out.

// contractOperation is one operation of openapi/openapi.yaml.
type contractOperation struct {
	method, path string
	op           map[string]any
}

func (o contractOperation) key() string { return strings.ToUpper(o.method) + " " + o.path }

// operations lists the document's operations, sorted by path and method.
func (d *openAPIDoc) operations() []contractOperation {
	var out []contractOperation
	for _, path := range sortedKeys(d.paths()) {
		item, _ := d.paths()[path].(map[string]any)
		for _, method := range openAPIMethods {
			if op, ok := item[method].(map[string]any); ok {
				out = append(out, contractOperation{method, path, op})
			}
		}
	}
	return out
}

var operationIDPattern = regexp.MustCompile(`^[a-z][A-Za-z0-9]+$`)

// SDK-03: every operation has an operationId, the name of its SDK function:
// unique, and an identifier in every language the SDK may target.
func TestOpenAPIOperationsHaveUniqueIDs(t *testing.T) {
	seen := map[string]string{}
	ops := loadOpenAPI(t).operations()
	for _, o := range ops {
		id, _ := o.op["operationId"].(string)
		switch {
		case id == "":
			t.Error(o.key(), "has no operationId")
		case !operationIDPattern.MatchString(id):
			t.Errorf("%s: operationId %q does not match %s", o.key(), id, operationIDPattern)
		case seen[id] != "":
			t.Errorf("%s: operationId %q is already %s's", o.key(), id, seen[id])
		default:
			seen[id] = o.key()
		}
	}
	if len(seen) < 150 {
		t.Fatal("too few named operations:", len(seen), "of", len(ops))
	}
}

// stringList reads a YAML list of strings.
func stringList(v any) []string {
	var out []string
	for _, x := range asList(v) {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// The SDK's two clients (docs/plan-sdk.md) and the RBAC matrix's caller each
// one is: the signed-in person, with an application's OIDC access token,
// and the application's server, with its provisioning token.
var contractClients = map[string]string{"person": "app-member", "server": "app-backend"}

// clientExceptions are the operations whose client marking and matrix cell
// disagree on purpose.
var clientExceptions = map[string]string{
	"GET /v1/health/live":            "a probe of the operator's load balancer, not a client's call",
	"GET /v1/health/ready":           "a probe of the operator's load balancer, not a client's call",
	"GET /v1/operations/{id}":        "the older shape of GET /v1/invocations/{id}, which the person client uses",
	"GET /v1/operations/{id}/result": "the older shape of GET /v1/invocations/{id}/result, which the person client uses",
	"POST /v1/agents/{id}/messages":  "the older shape of POST /v1/agents/{id}/invocations, which the person client uses",
	"GET /v1/downloads/{token}":      "the link is the credential: the person client opens the links it mints; a bearer opens nothing",
}

// delegatedActors are the matrix's callers whose credential is a delegated
// JWT.
var delegatedActors = []string{"owner", "admin", "operator", "auditor", "user", "team", "former", "unassigned", "foreign", "revoked"}

// matrixOperations pairs each row of the RBAC matrix with its documented
// operation.
func matrixOperations(t *testing.T, doc *openAPIDoc) map[string]rbacRoute {
	t.Helper()
	documented := doc.routes()
	out := map[string]rbacRoute{}
	for _, r := range rbacRoutes {
		path, ok := documented[r.Method+" "+rbacPattern(r.Path)]
		if !ok {
			t.Fatal("no documented operation for", r.Method, r.Path)
		}
		out[r.Method+" "+path] = r
	}
	return out
}

// succeeds reports whether the matrix gives actor the route's success.
func (r rbacRoute) succeeds(actor string) bool {
	i := slices.Index(rbacActors, actor)
	cell := strings.Fields(r.Want)[i]
	return cell == rbacOK || cell == rbacFiltered
}

// schemes lists the security schemes an operation accepts; nil when it
// declares none, and empty when it needs no credential.
func schemes(op map[string]any) []string {
	list, ok := op["security"].([]any)
	if !ok {
		return nil
	}
	out := []string{}
	for _, requirement := range list {
		for name := range requirement.(map[string]any) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func legacyOperation(op map[string]any) bool { return op["x-agentcapsule-domain"] == "legacy" }

// SDK-04: each operation states who may call it, as the code serves it. The
// matrix, which TestRBACMatrix runs against PostgreSQL, gives the evidence:
// an application member succeeds exactly where memberOIDC is listed, and
// any caller's success names its scheme. The legacy acp_ bearer, which
// agentcapsule-api refuses, is listed on the legacy domain only.
func TestOpenAPISecurityMatchesTheMatrix(t *testing.T) {
	doc := loadOpenAPI(t)
	declared, _ := doc.root["components"].(map[string]any)["securitySchemes"].(map[string]any)
	if root := schemes(doc.root); slices.Contains(root, "bearer") {
		t.Error("the document's default security names the legacy bearer:", root)
	}
	matrix := matrixOperations(t, doc)
	for _, o := range doc.operations() {
		accepted := schemes(o.op)
		if accepted == nil {
			t.Error(o.key(), "inherits the default security: state it")
			continue
		}
		for _, s := range accepted {
			if declared[s] == nil {
				t.Errorf("%s: unknown security scheme %s", o.key(), s)
			}
		}
		if slices.Contains(accepted, "bearer") != legacyOperation(o.op) {
			t.Errorf("%s: lists the legacy bearer %v, legacy domain %v", o.key(), slices.Contains(accepted, "bearer"), legacyOperation(o.op))
		}
		r, ok := matrix[o.key()]
		if !ok {
			t.Error(o.key(), "has no row in the RBAC matrix")
			continue
		}
		if len(accepted) == 0 {
			continue // no credential needed: every caller may succeed
		}
		if member := r.succeeds("app-member"); member != slices.Contains(accepted, "memberOIDC") {
			t.Errorf("%s: an application member succeeds %v, memberOIDC listed %v", o.key(), member, !member)
		}
		for _, a := range delegatedActors {
			if r.succeeds(a) && !slices.Contains(accepted, "delegatedBearer") {
				t.Errorf("%s: %s succeeds with a delegated JWT; delegatedBearer is not listed", o.key(), a)
			}
		}
		if (r.succeeds("service") || r.succeeds("app-backend")) && !slices.Contains(accepted, "serviceBearer") {
			t.Errorf("%s: an acps_ token succeeds; serviceBearer is not listed", o.key())
		}
		if r.succeeds("platform") && !slices.Contains(accepted, "platformBearer") {
			t.Errorf("%s: the platform operator succeeds; platformBearer is not listed", o.key())
		}
	}
}

// SDK-04: x-agentcapsule-clients names the SDK clients that wrap an
// operation, and the SDK generates only those. An operation marked person
// succeeds for the application member, one marked server for the
// application's backend, and no other operation does, but for the listed
// exceptions.
func TestOpenAPIClientsMatchTheMatrix(t *testing.T) {
	doc := loadOpenAPI(t)
	matrix := matrixOperations(t, doc)
	needed := map[string]bool{}
	marked := map[string][]string{}
	for _, o := range doc.operations() {
		clients := stringList(o.op["x-agentcapsule-clients"])
		if len(clients) != len(asList(o.op["x-agentcapsule-clients"])) {
			t.Errorf("%s: x-agentcapsule-clients %v is not a list of distinct names", o.key(), o.op["x-agentcapsule-clients"])
		}
		accepted := schemes(o.op)
		for _, c := range clients {
			_, ok := contractClients[c]
			switch {
			case !ok:
				t.Errorf("%s: unknown client %q", o.key(), c)
			case len(accepted) > 0 && c == "person" && !slices.Contains(accepted, "memberOIDC"):
				t.Errorf("%s: marked for the person client without memberOIDC", o.key())
			case len(accepted) > 0 && c == "server" && !slices.Contains(accepted, "serviceBearer"):
				t.Errorf("%s: marked for the server client without serviceBearer", o.key())
			}
			if ok {
				marked[c] = append(marked[c], o.key())
			}
		}
		r := matrix[o.key()]
		for c, actor := range contractClients {
			if slices.Contains(clients, c) == r.succeeds(actor) {
				continue
			}
			if clientExceptions[o.key()] != "" {
				needed[o.key()] = true
				continue
			}
			t.Errorf("%s: %s succeeds %v, marked for the %s client %v", o.key(), actor, r.succeeds(actor), c, slices.Contains(clients, c))
		}
	}
	for key := range clientExceptions {
		if !needed[key] {
			t.Error("an exception the contract no longer needs:", key)
		}
	}
	for c := range contractClients {
		if len(marked[c]) == 0 {
			t.Error("no operation for the", c, "client")
		}
		t.Logf("%s: %s", c, strings.Join(marked[c], ", "))
	}
}

// SDK-05: the legacy owner domain, which agentcapsule-api refuses, is
// marked so that the SDK leaves it out: its operations are exactly the
// matrix's legacy rows, deprecated, tagged legacy, named legacy..., wrapped
// by no client; its schemas are those no other operation reaches. No other
// operation reaches the legacy owner field.
func TestOpenAPILegacyDomainIsMarked(t *testing.T) {
	doc := loadOpenAPI(t)
	matrix := matrixOperations(t, doc)
	tags := map[string]bool{}
	for _, tag := range asList(doc.root["tags"]) {
		name, _ := tag.(map[string]any)["name"].(string)
		tags[name] = true
	}
	if !tags["legacy"] {
		t.Error("the document does not declare the legacy tag")
	}
	reached, legacyReached := map[string]bool{}, map[string]bool{}
	for _, o := range doc.operations() {
		legacy := legacyOperation(o.op)
		if want := matrix[o.key()].Want == rbacLegacyOnly; legacy != want {
			t.Errorf("%s: x-agentcapsule-domain legacy %v, legacy-only in the matrix %v", o.key(), legacy, want)
		}
		if legacy {
			id, _ := o.op["operationId"].(string)
			if o.op["deprecated"] != true || !slices.Contains(stringList(o.op["tags"]), "legacy") || !strings.HasPrefix(id, "legacy") {
				t.Errorf("%s: a legacy operation must be deprecated, tagged legacy and named legacy...", o.key())
			}
			if o.op["x-agentcapsule-clients"] != nil {
				t.Errorf("%s: a legacy operation is wrapped by a client", o.key())
			}
			doc.reachSchemas(o.op, legacyReached)
			continue
		}
		if slices.Contains(stringList(o.op["tags"]), "legacy") {
			t.Errorf("%s: tagged legacy outside the legacy domain", o.key())
		}
		doc.reachSchemas(o.op, reached)
	}
	schemas, _ := doc.root["components"].(map[string]any)["schemas"].(map[string]any)
	for _, name := range sortedKeys(schemas) {
		schema, _ := schemas[name].(map[string]any)
		legacy := schema["x-agentcapsule-domain"] == "legacy"
		switch {
		case reached[name] && legacy:
			t.Errorf("schema %s is marked legacy, and a tenant operation reaches it", name)
		case reached[name] && hasProperty(schema, "owner_user_id"):
			t.Errorf("schema %s has the legacy owner_user_id, and a tenant operation reaches it", name)
		case !reached[name] && (!legacy || schema["deprecated"] != true):
			t.Errorf("schema %s is reached only by the legacy domain (%v) or nothing: mark it deprecated and legacy", name, legacyReached[name])
		}
	}
	for _, o := range doc.operations() {
		if !legacyOperation(o.op) && hasProperty(o.op, "owner_user_id") {
			t.Errorf("%s: names the legacy owner_user_id", o.key())
		}
	}
}

// reachSchemas adds to out the component schemas v reaches through $ref,
// directly or through other components.
func (d *openAPIDoc) reachSchemas(v any, out map[string]bool) {
	seen := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, x := range v {
				ref, ok := x.(string)
				if k != "$ref" || !ok {
					walk(x)
					continue
				}
				if seen[ref] {
					continue
				}
				seen[ref] = true
				parts := strings.Split(strings.TrimPrefix(ref, "#/"), "/")
				if len(parts) >= 3 && parts[0] == "components" && parts[1] == "schemas" {
					out[parts[2]] = true
				}
				var cur any = d.root
				for _, p := range parts {
					next, _ := cur.(map[string]any)
					cur = next[p]
				}
				walk(cur)
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(v)
}

// hasProperty reports whether a schema, or one nested in it, declares the
// property, without following references.
func hasProperty(v any, name string) bool {
	switch v := v.(type) {
	case map[string]any:
		if props, ok := v["properties"].(map[string]any); ok {
			if _, ok := props[name]; ok {
				return true
			}
		}
		for _, x := range v {
			if hasProperty(x, name) {
				return true
			}
		}
	case []any:
		for _, x := range v {
			if hasProperty(x, name) {
				return true
			}
		}
	}
	return false
}
