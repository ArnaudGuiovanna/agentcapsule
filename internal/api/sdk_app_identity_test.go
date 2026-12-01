package api

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
	"github.com/golang-jwt/jwt/v5"
)

// signAppTokenWith is signAppToken with claims changed by edit.
func signAppTokenWith(t *testing.T, issuer, subject string, edit map[string]any) string {
	t.Helper()
	now := time.Now().UTC()
	c := jwt.MapClaims{"iss": issuer, "aud": "agentcapsule-api", "sub": subject, "jti": "jti-" + subject, "azp": "monapp", "typ": "Bearer",
		"iat": now.Add(-time.Second).Unix(), "exp": now.Add(5 * time.Minute).Unix(), "scope": "openid email org:read member:accept member:invite agent:read agent:invoke agent:content:read",
		"email": subject + "@example.test", "email_verified": true}
	for k, v := range edit {
		c[k] = v
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	token.Header["kid"] = "test"
	raw, err := token.SignedString(appTestSigningKey())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func expectProblem(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if w.Code != status || code != "" && !strings.Contains(w.Body.String(), `"code":"`+code+`"`) {
		t.Fatal("want", status, code, "got", w.Code, w.Body.String())
	}
}

// SDK-10: a verified application token whose subject never had an
// activation of the application answers 403 activation_required, not the 401
// of a bad credential; it says nothing of any other subject. A departed
// member, a revoked application and a withdrawn client keep their 401.
func TestUnactivatedApplicationSubjectIsAskedToAcceptAnInvitation(t *testing.T) {
	f := newRBACFixture(t)
	v := inviteFixture(t, f)
	const current = "/v1/organizations/current"
	carol := signAppToken(t, v["issuer"], "carol", "agentcapsule-api")
	w := call(t, f.server, "GET", current, carol, "", "")
	expectProblem(t, w, 403, "activation_required")
	if w.Header().Get("WWW-Authenticate") != "" || strings.Contains(w.Body.String(), "carol") {
		t.Fatal("activation_required", w.Header(), w.Body.String())
	}
	expectProblem(t, call(t, f.server, "GET", "/v1/agents", carol, "", ""), 403, "activation_required")
	// An expired token stays a 401.
	expectProblem(t, call(t, f.server, "GET", current, signAppTokenWith(t, v["issuer"], "carol", map[string]any{"iat": time.Now().Add(-time.Minute).Unix(), "exp": time.Now().Add(-time.Second).Unix()}), "", ""), 401, "authentication_required")

	// Alice accepts, with a token issued by a clock 10 s ahead (SDK-18: the
	// verifier and PostgreSQL's time check both allow 30 s for iat and nbf).
	ahead := signAppTokenWith(t, v["issuer"], "alice", map[string]any{"iat": time.Now().Add(10 * time.Second).Unix(), "nbf": time.Now().Add(10 * time.Second).Unix()})
	var a controlplane.Activation
	r := call(t, f.server, "POST", "/v1/applications/"+v["app"]+"/accept", ahead, "accept-ahead", stringify(controlplane.AcceptInvitation{Proof: v["proof"]}))
	if r.Code != 200 {
		t.Fatal("accept", r.Code, r.Body.String())
	}
	if err := json.Unmarshal(r.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	expectProblem(t, call(t, f.server, "GET", current, ahead, "", ""), 200, "")
	expectProblem(t, call(t, f.server, "GET", current, signAppTokenWith(t, v["issuer"], "alice", map[string]any{"iat": time.Now().Add(40 * time.Second).Unix()}), "", ""), 401, "authentication_required")
	// Departed: her activation exists, disabled. 401 as before.
	f.must(t, "owner", "PUT", "/v1/applications/"+v["app"]+"/activations/"+a.ID, `{"version":2,"disabled":true}`, 200, nil)
	expectProblem(t, call(t, f.server, "GET", current, signAppToken(t, v["issuer"], "alice", "agentcapsule-api"), "", ""), 401, "authentication_required")
	expectProblem(t, call(t, f.server, "GET", current, carol, "", ""), 403, "activation_required")
	// A revoked application: 401 for everyone.
	f.must(t, "owner", "POST", "/v1/applications/"+v["app"]+"/revoke", "{}", 200, nil)
	expectProblem(t, call(t, f.server, "GET", current, carol, "", ""), 401, "authentication_required")
	// A withdrawn client: 401 for everyone.
	other := appFixture(t, f)
	dave := signAppToken(t, other["issuer"], "dave", "agentcapsule-api")
	expectProblem(t, call(t, f.server, "GET", current, dave, "", ""), 403, "activation_required")
	f.must(t, "platform", "POST", "/v1/organizations/"+f.ids["org"]+"/application-clients/"+other["approval"]+"/withdraw", "{}", 200, nil)
	expectProblem(t, call(t, f.server, "GET", current, dave, "", ""), 401, "authentication_required")
}

// SDK-10: activation_required is no failed authentication of its source:
// members behind one address who have not accepted their invitation yet do
// not lock the others out. It is charged to the principal the subject will
// be, so it still costs no unbounded SQL.
func TestUnactivatedApplicationSubjectIsNotAFailedAuthentication(t *testing.T) {
	f := newRBACFixture(t)
	v := appFixture(t, f)
	if err := f.server.LimitRequests(RequestLimits{PrincipalRate: 1, PrincipalBurst: 3, OrganizationRate: 100, OrganizationBurst: 1000, FailuresPerMinute: 2}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	f.server.guards.requests.now = func() time.Time { return now }
	const source, path = "198.51.100.7:1234", "/v1/organizations/current"
	carol := signAppToken(t, v["issuer"], "carol", "agentcapsule-api")
	for range 3 {
		expectProblem(t, callFrom(t, f.server, source, "GET", path, carol), 403, "activation_required")
	}
	// Carol's bucket is spent: refused before the database.
	expectProblem(t, callFrom(t, f.server, source, "GET", path, carol), 429, "rate_limited")
	// Another unactivated subject from the same source has its own bucket.
	expectProblem(t, callFrom(t, f.server, source, "GET", path, signAppToken(t, v["issuer"], "erin", "agentcapsule-api")), 403, "activation_required")
	// The source still has its two failures.
	for _, bad := range []string{"acps_" + strings.Repeat("d", 43), "acps_" + strings.Repeat("e", 43)} { // gitleaks:allow test fixture, not a credential
		expectProblem(t, callFrom(t, f.server, source, "GET", path, bad), 401, "authentication_required")
	}
	expectProblem(t, callFrom(t, f.server, source, "GET", path, "acps_"+strings.Repeat("f", 43)), 429, "authentication_rate_limited") // gitleaks:allow test fixture, not a credential
}

// SDK-07: a stream's revoked event says why. The credential expired:
// credential_expired, by PostgreSQL's clock, for an application token, a
// delegated token and a technical account's token. Its rights changed:
// access_changed.
func TestRevokedStreamSaysWhetherTheCredentialExpired(t *testing.T) {
	f := newRBACFixture(t)
	ctx := t.Context()
	v := inviteFixture(t, f)
	f.must(t, "applicant", "POST", "/v1/applications/"+v["app"]+"/accept", stringify(controlplane.AcceptInvitation{Proof: v["proof"]}), 200, nil)
	principal := func(token string) controlplane.Principal {
		t.Helper()
		r := httptest.NewRequest("GET", "/v1/organizations/current", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		p, ok := f.server.principal(httptest.NewRecorder(), r)
		if !ok {
			t.Fatal("no principal")
		}
		return p
	}
	ends := time.Now().Add(3 * time.Second)
	short := signAppTokenWith(t, v["issuer"], "alice", map[string]any{"jti": "short-alice", "exp": ends.Unix()})
	app := principal(short)
	// A delegated token that ends at the same time.
	at := time.Now().UTC().Truncate(time.Second)
	if at.Before(f.minimum) {
		at = f.minimum
	}
	waitAPITenantClock(t, f.l.dsn, at)
	claims := jwt.MapClaims{"iss": f.l.trust.Issuer, "aud": f.l.trust.Audience, "sub": f.subjects["user"], "jti": "short-user", "iat": at.Unix(), "exp": at.Add(3 * time.Second).Unix(), "scope": allAgentScopes, "trust_generation": int64(1)}
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	token.Header["kid"] = "primary"
	raw, err := token.SignedString(f.l.key)
	if err != nil {
		t.Fatal(err)
	}
	delegated := principal(raw)
	service := principal(f.token(t, "service"))
	hash := sha256.Sum256([]byte(f.token(t, "service")))
	if _, err = f.db.Exec(ctx, "UPDATE service_tokens SET expires_at=clock_timestamp()+interval '3 seconds' WHERE token_hash=$1", hash[:]); err != nil {
		t.Fatal(err)
	}
	waitAPITenantClock(t, f.l.dsn, at.Add(4*time.Second))
	time.Sleep(time.Until(ends.Add(time.Second)))
	for name, p := range map[string]controlplane.Principal{"application": app, "delegated": delegated, "service": service} {
		if _, err := f.server.accounts.CurrentOrganization(ctx, p); !errors.Is(err, controlplane.ErrCredentialExpired) || !errors.Is(err, controlplane.ErrAuthentication) {
			t.Fatal(name, "expired:", err)
		}
	}
	// A departure is no expiry.
	member := principal(f.token(t, "user"))
	f.must(t, "owner", "POST", "/v1/members/"+f.ids["user_principal"]+"/revoke", "{}", 200, nil)
	if _, err := f.server.accounts.CurrentOrganization(ctx, member); !errors.Is(err, controlplane.ErrAuthentication) || errors.Is(err, controlplane.ErrCredentialExpired) {
		t.Fatal("revoked member:", err)
	}
}

// The revoked frame of a real stream: an application member's token that
// expires while she follows her pending invocation.
func TestStreamOfAnExpiredApplicationTokenEndsWithCredentialExpired(t *testing.T) {
	f := newRBACFixture(t)
	v := inviteFixture(t, f)
	f.must(t, "applicant", "POST", "/v1/applications/"+v["app"]+"/accept", stringify(controlplane.AcceptInvitation{Proof: v["proof"]}), 200, nil)
	f.static["alice-monapp"] = f.static["applicant"]
	op := f.invoke(t, "alice-monapp")
	short := signAppTokenWith(t, v["issuer"], "alice", map[string]any{"jti": "stream-alice", "exp": time.Now().Add(3 * time.Second).Unix()})
	h := httptest.NewServer(f.server)
	defer h.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	r, _ := http.NewRequestWithContext(ctx, "GET", h.URL+"/v1/invocations/"+op+"/events", nil)
	r.Header.Set("Authorization", "Bearer "+short)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(bufio.NewReader(res.Body))
	if err != nil || res.StatusCode != 200 || !strings.HasPrefix(string(body), "event: state\n") || !strings.HasSuffix(string(body), "event: revoked\ndata: {\"reason\":\"credential_expired\"}\n\n") {
		t.Fatal(res.StatusCode, string(body), err)
	}
}
