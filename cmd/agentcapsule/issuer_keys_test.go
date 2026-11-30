package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// RFC 7638 section 3.1: this key's SHA-256 thumbprint.
var rfcKey = appKey{Kty: "RSA", Kid: "2011-04-29", E: "AQAB", N: "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMs" +
	"tn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL" +
	"5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}

const rfcThumbprint = "SHA256:NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"

func TestKeyFingerprintFollowsRFC7638(t *testing.T) {
	if got := keyFingerprint(rfcKey); got != rfcThumbprint {
		t.Fatal(got)
	}
}

func jwk(kid string, bits int, extra map[string]any) map[string]any {
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		panic(err)
	}
	k := map[string]any{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}
	for name, v := range extra {
		if v == nil {
			delete(k, name)
		} else {
			k[name] = v
		}
	}
	return k
}

type testIssuer struct {
	url, ca  string
	keys     []map[string]any
	meta     map[string]any
	requests atomic.Int32
}

func newIssuer(t *testing.T, keys ...map[string]any) *testIssuer {
	t.Helper()
	is := &testIssuer{keys: keys, meta: map[string]any{}}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		is.requests.Add(1)
		if r.Method != "GET" || r.Header.Get("Authorization") != "" {
			t.Error("issuer received credentials or a mutation")
		}
		switch r.URL.Path {
		case "/realms/agentcapsule/.well-known/openid-configuration":
			m := map[string]any{"issuer": is.url, "authorization_endpoint": is.url + "/auth", "token_endpoint": is.url + "/token",
				"jwks_uri": is.url + "/certs", "response_types_supported": []string{"code"}, "code_challenge_methods_supported": []string{"S256"}}
			for k, v := range is.meta {
				m[k] = v
			}
			json.NewEncoder(w).Encode(m)
		case "/realms/agentcapsule/certs":
			json.NewEncoder(w).Encode(map[string]any{"keys": is.keys})
		default:
			http.NotFound(w, r)
		}
	}))
	s.StartTLS()
	t.Cleanup(s.Close)
	is.url = "https://" + s.Listener.Addr().String() + "/realms/agentcapsule"
	is.ca = filepath.Join(t.TempDir(), "issuer.pem")
	if err := os.WriteFile(is.ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return is
}

func fingerprintOf(k map[string]any) string {
	return keyFingerprint(appKey{Kty: "RSA", N: k["n"].(string), E: k["e"].(string)})
}

func TestIssuerSigningKeysAreFilteredAndConfirmed(t *testing.T) {
	first, second := jwk("sig-1", 2048, nil), jwk("sig-2", 3072, map[string]any{"alg": nil})
	evenModulus := jwk("even", 2048, nil)
	evenModulus["n"] = base64.RawURLEncoding.EncodeToString(new(big.Int).Lsh(big.NewInt(1), 2047).Bytes())
	is := newIssuer(t, first, second, evenModulus,
		jwk("enc", 2048, map[string]any{"use": "enc", "alg": "RSA-OAEP"}),
		jwk("small", 1024, nil),
		jwk("pss", 2048, map[string]any{"alg": "PS256"}),
		jwk("no-use", 2048, map[string]any{"use": nil}),
		jwk("wrap-only", 2048, map[string]any{"key_ops": []string{"wrapKey"}}),
		map[string]any{"kty": "EC", "kid": "ec", "use": "sig", "crv": "P-256", "x": "x", "y": "y"})
	both := []string{fingerprintOf(second), fingerprintOf(first)}
	for _, tc := range []struct {
		name         string
		fingerprints []string
		prompt       io.Reader
		want         string
	}{
		{"confirmed", both, nil, ""},
		{"interactive yes", nil, strings.NewReader("yes\n"), ""},
		{"one unconfirmed", both[:1], nil, "unconfirmed"},
		{"unpublished", append(both, rfcThumbprint), nil, "not published"},
		{"no confirmation", nil, nil, "--key-fingerprint"},
		{"interactive no", nil, strings.NewReader("no\n"), "not confirmed"},
		{"interactive end", nil, strings.NewReader(""), "not confirmed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var errout bytes.Buffer
			body := map[string]any{"issuer": is.url}
			err := console{errout: &errout}.pinIssuerKeys(t.Context(), body, is.ca, tc.fingerprints, tc.prompt)
			for _, k := range []map[string]any{first, second} {
				if !strings.Contains(errout.String(), "kid="+k["kid"].(string)) || !strings.Contains(errout.String(), fingerprintOf(k)) {
					t.Fatal("key not shown", errout.String())
				}
			}
			for _, kid := range []string{"even", "enc", "small", "pss", "no-use", "wrap-only", "ec"} {
				if strings.Contains(errout.String(), "kid="+kid) {
					t.Fatal("ineligible key shown", kid)
				}
			}
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("expected %q, got %v", tc.want, err)
				}
				if _, set := body["verification_keys"]; set {
					t.Fatal("refused keys were pinned")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := []map[string]string{
				{"kty": "RSA", "kid": "sig-1", "n": first["n"].(string), "e": "AQAB"},
				{"kty": "RSA", "kid": "sig-2", "n": second["n"].(string), "e": "AQAB"},
			}
			got, _ := json.Marshal(body["verification_keys"])
			expected, _ := json.Marshal(want)
			if !bytes.Equal(got, expected) {
				t.Fatalf("pinned %s", got)
			}
		})
	}
}

func TestIssuerWithoutUsableKeysIsRefused(t *testing.T) {
	many := make([]map[string]any, 9)
	for i := range many {
		many[i] = jwk("k"+string(rune('a'+i)), 2048, nil)
	}
	for _, tc := range []struct {
		name string
		keys []map[string]any
		meta map[string]any
		want string
	}{
		{"encryption only", []map[string]any{jwk("enc", 2048, map[string]any{"use": "enc"})}, nil, "no RS256 signing key"},
		{"too many", many, nil, "more than 8"},
		{"duplicate kid", []map[string]any{jwk("same", 2048, nil), jwk("same", 2048, nil)}, nil, "duplicate"},
		{"other issuer", []map[string]any{jwk("k", 2048, nil)}, map[string]any{"issuer": "https://other.example/realms/x"}, "issuer differs"},
		{"plain JWKS", []map[string]any{jwk("k", 2048, nil)}, map[string]any{"jwks_uri": "http://insecure.example/certs"}, "HTTPS"},
		{"no S256", []map[string]any{jwk("k", 2048, nil)}, map[string]any{"code_challenge_methods_supported": []string{"plain"}}, "S256"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			is := newIssuer(t, tc.keys...)
			is.meta = tc.meta
			body := map[string]any{"issuer": is.url}
			err := console{errout: io.Discard}.pinIssuerKeys(t.Context(), body, is.ca, []string{rfcThumbprint}, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
		})
	}
	for _, issuer := range []any{nil, "http://id.example/realms/x", "https://id.example/realms/x?q=1", 3} {
		body := map[string]any{"issuer": issuer}
		if err := (console{errout: io.Discard}).pinIssuerKeys(t.Context(), body, "", nil, nil); err == nil {
			t.Fatal("accepted issuer", issuer)
		}
	}
}

func TestAppRegisterPinsConfirmedIssuerKeys(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AGENTCAPSULE_CONFIG_DIR", filepath.Join(dir, "config"))
	config, err := configDir()
	if err != nil {
		t.Fatal(err)
	}
	key := jwk("realm-key", 2048, nil)
	is := newIssuer(t, key, jwk("enc", 2048, map[string]any{"use": "enc"}))
	var registered atomic.Value
	var posts atomic.Int32
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/version":
			io.WriteString(w, `{"api_major":1,"cli_protocol":1}`)
		case "GET /v1/organizations/current":
			io.WriteString(w, `{"organization":{"id":"org_test"}}`)
		case "POST /v1/applications":
			posts.Add(1)
			b, _ := io.ReadAll(r.Body)
			registered.Store(b)
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, `{"id":"app_1","provisioning_token":"private-backend-token"}`) // gitleaks:allow test fixture, not a credential
		default:
			http.NotFound(w, r)
		}
	}))
	defer api.Close()
	ca := filepath.Join(dir, "api.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := saveContext(config, "test", connection{URL: api.URL, CA: ca, Kind: "organization", Organization: "org_test", Token: "context-token"}); err != nil {
		t.Fatal(err)
	}
	registration := func(extra string) string {
		path := filepath.Join(t.TempDir(), "monapp.yaml")
		doc := "issuer: " + is.url + "\nclient_id: monapp\naudience: agentcapsule-api\nredirect_uris: [https://monapp.example.net/cb]\n" + extra
		if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	register := func(args ...string) (string, error) {
		output := filepath.Join(t.TempDir(), "backend.json")
		var console bytes.Buffer
		err := run(t.Context(), append([]string{"--context", "test", "app", "register", "monapp", "--output-file", output}, args...),
			strings.NewReader(""), &console, &console)
		if _, statErr := os.Lstat(output); (err == nil) != (statErr == nil) {
			t.Fatal("output file state differs from the result", err, statErr)
		}
		return console.String(), err
	}
	fingerprint := fingerprintOf(key)
	out, err := register("--config", registration(""), "--issuer-ca", is.ca, "--key-fingerprint", fingerprint)
	if err != nil {
		t.Fatal(err, out)
	}
	if !strings.Contains(out, "kid=realm-key") || !strings.Contains(out, fingerprint) {
		t.Fatal("fingerprint not shown", out)
	}
	var body struct {
		Name string
		Keys []appKey `json:"verification_keys"`
	}
	if json.Unmarshal(registered.Load().([]byte), &body) != nil || body.Name != "monapp" || len(body.Keys) != 1 ||
		body.Keys[0] != (appKey{Kty: "RSA", Kid: "realm-key", N: key["n"].(string), E: "AQAB"}) {
		t.Fatalf("registered %s", registered.Load())
	}
	for _, args := range [][]string{
		{"--config", registration(""), "--issuer-ca", is.ca, "--key-fingerprint", rfcThumbprint},
		{"--config", registration(""), "--issuer-ca", is.ca},
		{"--config", registration(""), "--issuer-ca", is.ca, "--non-interactive"},
		{"--config", registration(""), "--key-fingerprint", fingerprint},
		{"--config", registration(""), "--issuer-ca", is.ca, "--key-fingerprint", "SHA256:short"},
	} {
		if _, err := register(args...); err == nil {
			t.Fatal("registered without a confirmed key", args)
		}
	}
	if posts.Load() != 1 {
		t.Fatal("a refused registration reached the API")
	}
	// A registration with its keys keeps today's behaviour: no issuer request.
	before := is.requests.Load()
	explicit := registration("verification_keys: [{kty: RSA, kid: given, n: " + key["n"].(string) + ", e: AQAB}]\n")
	if out, err := register("--config", explicit); err != nil || is.requests.Load() != before || strings.Contains(out, "kid=") {
		t.Fatal("explicit keys changed behaviour", err, out)
	}
	if json.Unmarshal(registered.Load().([]byte), &body) != nil || len(body.Keys) != 1 || body.Keys[0].Kid != "given" {
		t.Fatalf("registered %s", registered.Load())
	}
	if _, err := register("--config", explicit, "--key-fingerprint", fingerprint); err == nil {
		t.Fatal("--key-fingerprint accepted with explicit keys")
	}
	var problem usageError
	for _, args := range [][]string{{"--context", "test", "app", "show", "app_1"}, {"context", "use", "test"}, {"identity", "show", "--key-file", "k.pem"}} {
		if err := run(t.Context(), append(args, "--key-fingerprint", fingerprint), nil, io.Discard, io.Discard); !errors.As(err, &problem) {
			t.Fatal("--key-fingerprint accepted outside app register", args, err)
		}
	}
}
