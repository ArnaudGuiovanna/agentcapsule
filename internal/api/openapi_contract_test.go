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
