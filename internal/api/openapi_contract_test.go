package api

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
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
		for name := range asMap(requirement) {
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
	declared := asMap(asMap(doc.root["components"])["securitySchemes"])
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
			if contractAhead[o.key()] == "" {
				t.Error(o.key(), "has no row in the RBAC matrix")
			}
			continue
		}
		if len(accepted) == 0 {
			continue // no credential needed: every caller may succeed
		}
		var problems []string
		if member := r.succeeds("app-member"); member != slices.Contains(accepted, "memberOIDC") {
			problems = append(problems, fmt.Sprintf("%s: an application member succeeds %v, memberOIDC listed %v", o.key(), member, !member))
		}
		for _, a := range delegatedActors {
			if r.succeeds(a) && !slices.Contains(accepted, "delegatedBearer") {
				problems = append(problems, fmt.Sprintf("%s: %s succeeds with a delegated JWT; delegatedBearer is not listed", o.key(), a))
			}
		}
		if (r.succeeds("service") || r.succeeds("app-backend")) && !slices.Contains(accepted, "serviceBearer") {
			problems = append(problems, fmt.Sprintf("%s: an acps_ token succeeds; serviceBearer is not listed", o.key()))
		}
		if r.succeeds("platform") && !slices.Contains(accepted, "platformBearer") {
			problems = append(problems, fmt.Sprintf("%s: the platform operator succeeds; platformBearer is not listed", o.key()))
		}
		aheadReport(t, o.key(), problems)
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
		r, ok := matrix[o.key()]
		if !ok {
			if contractAhead[o.key()] == "" {
				t.Error(o.key(), "has no row in the RBAC matrix")
			}
			continue
		}
		var problems []string
		for _, c := range sortedKeys(contractClients) {
			actor := contractClients[c]
			if slices.Contains(clients, c) == r.succeeds(actor) {
				continue
			}
			if clientExceptions[o.key()] != "" {
				needed[o.key()] = true
				continue
			}
			problems = append(problems, fmt.Sprintf("%s: %s succeeds %v, marked for the %s client %v", o.key(), actor, r.succeeds(actor), c, slices.Contains(clients, c)))
		}
		aheadReport(t, o.key(), problems)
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
		name, _ := asMap(tag)["name"].(string)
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
	schemas := asMap(asMap(doc.root["components"])["schemas"])
	for _, name := range sortedKeys(schemas) {
		schema := asMap(schemas[name])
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

// problemWriters are the ways internal/api writes a problem's code: problem
// and quotaProblem with a literal code, and the one body built by hand
// (failure, for deployment_capacity_exceeded).
var problemWriters = []*regexp.Regexp{
	regexp.MustCompile(`\bproblem\(w, [0-9]+, "([a-z_]+)"\)`),
	regexp.MustCompile(`\bquotaProblem\(w, [0-9]+, "([a-z_]+)", `),
	regexp.MustCompile(`"code": "([a-z_]+)"`),
}

var problemCall = regexp.MustCompile(`\bproblem\(w, `)

// writtenProblemCodes scans the API's sources, as TestEveryProblemCodeIsDeclared
// does, for every code a problem can carry. failure() in server.go is where
// the control plane's errors become codes, so the scan covers them.
func writtenProblemCodes(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var codes []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range problemWriters {
			for _, m := range w.FindAllStringSubmatch(string(raw), -1) {
				codes = append(codes, m[1])
			}
		}
		// Any other way of writing a code would escape the scan; problem
		// itself hands its code on to quotaProblem.
		src := strings.ReplaceAll(string(raw), `quotaProblem(w, status, code, "")`, "")
		if len(problemCall.FindAllString(src, -1)) != len(problemWriters[0].FindAllString(src, -1)) ||
			strings.Count(src, "quotaProblem(w, ") != len(problemWriters[1].FindAllString(src, -1)) {
			t.Errorf("%s: a problem whose code is not a literal", name)
		}
	}
	sort.Strings(codes)
	codes = slices.Compact(codes)
	if len(codes) < 50 {
		t.Fatal("the scan found too few problem codes:", codes)
	}
	return codes
}

// SDK-09: an error is a named schema the SDK can type. Problem declares
// every field an answer may carry; its code is a ProblemCode, an open enum
// (x-extensible-enum) of every code the server writes, kept complete by a
// scan of the sources. Every operation a client wraps declares a default
// answer, so that no error is untyped.
func TestOpenAPIProblemModel(t *testing.T) {
	doc := loadOpenAPI(t)
	components := asMap(doc.root["components"])
	schemas := asMap(components["schemas"])
	problem := asMap(schemas["Problem"])
	props := asMap(problem["properties"])
	if got := stringList(problem["required"]); !slices.Equal(got, []string{"code", "status", "title", "type"}) {
		t.Error("Problem requires", got)
	}
	for _, field := range []string{"type", "title", "status", "code", "quota", "resource", "required", "available"} {
		if props[field] == nil {
			t.Error("Problem does not declare", field)
		}
	}
	if ref, _ := asMap(props["code"])["$ref"].(string); ref != "#/components/schemas/ProblemCode" {
		t.Error("Problem.code is not a ProblemCode:", props["code"])
	}
	media := asMap(asMap(asMap(asMap(components["responses"])["Problem"])["content"])["application/problem+json"])
	if ref, _ := asMap(media["schema"])["$ref"].(string); ref != "#/components/schemas/Problem" {
		t.Error("the Problem answer is not the Problem schema:", media["schema"])
	}

	code := asMap(schemas["ProblemCode"])
	if code["type"] != "string" || code["enum"] != nil {
		t.Error("ProblemCode must be an open string, not a closed enum:", code)
	}
	declared, written := stringList(code["x-extensible-enum"]), writtenProblemCodes(t)
	for _, c := range written {
		if !slices.Contains(declared, c) {
			t.Errorf("the server writes %q, which ProblemCode does not list", c)
		}
		if lot := contractAheadCodes[c]; lot != "" {
			t.Errorf("the server writes %q: remove it from contractAheadCodes (%s)", c, lot)
		}
	}
	for _, c := range declared {
		if !slices.Contains(written, c) && contractAheadCodes[c] == "" {
			t.Errorf("ProblemCode lists %q, which the server never writes", c)
		}
	}
	for _, c := range sortedKeys(contractAheadCodes) {
		if !slices.Contains(declared, c) {
			t.Errorf("contractAheadCodes names %q, which ProblemCode does not list", c)
		}
	}
	for _, o := range doc.operations() {
		if o.op["x-agentcapsule-clients"] != nil && asMap(o.op["responses"])["default"] == nil {
			t.Error(o.key(), "is wrapped by a client and declares no default answer")
		}
	}
}

const requestIDRef = "#/components/headers/X-Request-ID"

// SDK-09: every answer carries X-Request-ID (ServeHTTP sets it first), and
// the contract says so once, in components/headers, referenced by every
// response.
func TestOpenAPIResponsesDeclareTheRequestID(t *testing.T) {
	doc := loadOpenAPI(t)
	components := asMap(doc.root["components"])
	header := asMap(asMap(components["headers"])["X-Request-ID"])
	if asMap(header["schema"])["pattern"] != "^[0-9a-f]{32}$" {
		t.Error("components/headers/X-Request-ID does not describe the request ID:", header)
	}
	check := func(where string, response any) {
		headers := asMap(doc.resolve(response)["headers"])
		if ref, _ := asMap(headers["X-Request-ID"])["$ref"].(string); ref != requestIDRef {
			t.Errorf("%s does not reference %s", where, requestIDRef)
		}
	}
	responses := asMap(components["responses"])
	for _, name := range sortedKeys(responses) {
		check("components/responses/"+name, responses[name])
	}
	n := 0
	for _, o := range doc.operations() {
		answers := asMap(o.op["responses"])
		for _, status := range sortedKeys(answers) {
			check(o.key()+" "+status, answers[status])
			n++
		}
	}
	if n < 300 {
		t.Fatal("too few responses:", n)
	}
}

// asMap reads a YAML mapping; nil when v is not one.
func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// successRetryAfter lists the successes that carry Retry-After: the
// accepted commands' first poll (agents.go, instructions.go, messaging.go)
// and an activation still preparing (applications.go). TestRBACMatrix
// checks every success it sees against the contract too.
var successRetryAfter = []string{
	"POST /v1/agents 202",
	"DELETE /v1/agents/{id} 202",
	"POST /v1/agents/{id}/messages 202",
	"POST /v1/agents/{id}/invocations 202",
	"GET /v1/applications/{id}/activations/{activation_id} 200",
	"POST /v1/agent-requests/{id}/cancel 202",
}

// declaresHeader reports whether a documented answer declares a header.
func (d *openAPIDoc) declaresHeader(op map[string]any, status, name string) bool {
	response := d.resolve(asMap(op["responses"])[status])
	_, ok := asMap(response["headers"])[name]
	return ok
}

// closedAllOfMembers lists where a schema of v closes an allOf member with
// additionalProperties: false, which makes every combined body invalid.
func (d *openAPIDoc) closedAllOfMembers(where string, v any, out *[]string) {
	switch v := v.(type) {
	case map[string]any:
		members := asList(v["allOf"])
		for _, member := range members {
			// A lone member only describes its reference; it combines nothing.
			if d.resolve(member)["additionalProperties"] == false && (len(members) > 1 || v["properties"] != nil) {
				*out = append(*out, where)
			}
		}
		for _, k := range sortedKeys(v) {
			d.closedAllOfMembers(where+"/"+k, v[k], out)
		}
	case []any:
		for i, x := range v {
			d.closedAllOfMembers(fmt.Sprintf("%s/%d", where, i), x, out)
		}
	}
}

// SDK-13: shapes a generator turns into the SDK's types. A combined schema
// stays satisfiable; every replayable success declares
// Idempotency-Replayed, and those that carry Retry-After declare it; the
// JSON answers of the operations a client wraps are named schemas; an
// attachment is any media type.
func TestOpenAPISchemaShapes(t *testing.T) {
	doc := loadOpenAPI(t)
	var closed []string
	doc.closedAllOfMembers("#", doc.root, &closed)
	for _, where := range closed {
		t.Error(where, "combines a schema closed by additionalProperties: false: no body can satisfy it")
	}
	ops := map[string]contractOperation{}
	for _, o := range doc.operations() {
		ops[o.key()] = o
		replayable := false
		for _, p := range asList(o.op["parameters"]) {
			replayable = replayable || asMap(p)["$ref"] == "#/components/parameters/IdempotencyKey"
		}
		for _, status := range sortedKeys(asMap(o.op["responses"])) {
			if replayable && strings.HasPrefix(status, "2") && !doc.declaresHeader(o.op, status, "Idempotency-Replayed") {
				t.Errorf("%s %s: takes an Idempotency-Key and does not declare Idempotency-Replayed", o.key(), status)
			}
			if o.op["x-agentcapsule-clients"] == nil || !strings.HasPrefix(status, "2") {
				continue
			}
			media := asMap(asMap(doc.resolve(asMap(o.op["responses"])[status])["content"])["application/json"])
			if media != nil && asMap(media["schema"])["$ref"] == nil {
				t.Errorf("%s %s: a client's answer is an inline schema: name it in components/schemas", o.key(), status)
			}
		}
	}
	for _, answer := range successRetryAfter {
		key, status, _ := strings.Cut(answer[strings.Index(answer, " ")+1:], " ")
		key = answer[:strings.Index(answer, " ")] + " " + key
		if o, ok := ops[key]; !ok || !doc.declaresHeader(o.op, status, "Retry-After") {
			t.Error(answer, "carries Retry-After, which the contract does not declare")
		}
	}
	upload := asMap(asMap(ops["POST /v1/agents/{id}/attachments"].op["requestBody"])["content"])
	if got := sortedKeys(upload); !slices.Equal(got, []string{"*/*"}) {
		t.Error("an attachment is any lowercase type/subtype; the contract declares", got)
	}
}

// sinceBaseline lists the operations of the v0.1.18 contract, the last
// without x-since.
const sinceBaseline = "testdata/openapi-v0.1.18-operations.txt"

var releaseVersion = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)\.([0-9]+)$`)

// compareVersions compares two releases, with or without their v.
func compareVersions(t *testing.T, a, b string) int {
	t.Helper()
	parse := func(v string) [3]int {
		m := releaseVersion.FindStringSubmatch(v)
		if m == nil {
			t.Fatalf("%q is not a release version", v)
		}
		var out [3]int
		for i := range out {
			out[i], _ = strconv.Atoi(m[i+1])
		}
		return out
	}
	x, y := parse(a), parse(b)
	for i := range x {
		if x[i] != y[i] {
			return x[i] - y[i]
		}
	}
	return 0
}

// SDK-06: info.version is the release the contract ships in. Within
// api_major 1 the contract only grows: every operation of v0.1.18 is still
// there, without x-since; every later one carries x-since, the release
// that added it, which the SDK compares with the server's before calling.
func TestOpenAPIVersionAndSince(t *testing.T) {
	doc := loadOpenAPI(t)
	version, _ := asMap(doc.root["info"])["version"].(string)
	// The bound moves with the first release of the next series; the release
	// workflow checks that info.version is the tag's.
	if !releaseVersion.MatchString(version) || strings.HasPrefix(version, "v") || compareVersions(t, version, "0.1.18") <= 0 || compareVersions(t, version, "0.2.0") >= 0 {
		t.Fatalf("info.version %q is not a release of the 0.1 series after v0.1.18", version)
	}
	raw, err := os.ReadFile(sinceBaseline)
	if err != nil {
		t.Fatal(err)
	}
	baseline := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			baseline[line] = true
		}
	}
	if len(baseline) != 173 {
		t.Fatal("the frozen v0.1.18 list has", len(baseline), "operations, not 173")
	}
	// An operation may name the release in preparation, the patch release
	// after info.version, which that release then sets as info.version.
	current := releaseVersion.FindStringSubmatch(version)
	patch, _ := strconv.Atoi(current[3])
	preparing := fmt.Sprintf("%s.%s.%d", current[1], current[2], patch+1)
	documented := map[string]bool{}
	for _, o := range doc.operations() {
		documented[o.key()] = true
		since, marked := o.op["x-since"].(string)
		switch {
		case baseline[o.key()] && o.op["x-since"] != nil:
			t.Errorf("%s: in the v0.1.18 contract, and marked x-since %v", o.key(), o.op["x-since"])
		case baseline[o.key()]:
		case !marked || !strings.HasPrefix(since, "v") || !releaseVersion.MatchString(since):
			t.Errorf("%s: added after v0.1.18 without x-since: \"v<release>\"", o.key())
		case compareVersions(t, since, "v0.1.18") <= 0 || compareVersions(t, since, preparing) > 0:
			t.Errorf("%s: x-since %s is not a release after v0.1.18 and up to %s", o.key(), since, preparing)
		}
	}
	for _, key := range sortedKeys(baseline) {
		if !documented[key] {
			t.Error(key, "was in the v0.1.18 contract: removing it needs api_major 2 (docs/api/README.md)")
		}
	}
}
