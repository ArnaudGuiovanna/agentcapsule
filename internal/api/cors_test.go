package api

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
)

const (
	corsApp      = "https://monapp.example.test"
	corsDevApp   = "https://dev.example.test:8443"
	corsAllowed  = "GET, POST, PUT, DELETE"
	corsRequest  = "Authorization, Content-Type, Idempotency-Key, Last-Event-ID, X-Attachment-Name, X-Content-SHA256"
	corsExposed  = "Retry-After, X-Request-ID, Idempotency-Replayed, WWW-Authenticate, Content-Disposition, X-Content-SHA256"
	corsUnstored = "https://evil.example.test"
)

// corsServer has no database: a request that reached one would panic.
func corsServer(t *testing.T, origins ...string) *Server {
	t.Helper()
	s, err := NewForHost(&controlplane.Store{}, &controlplane.Accounts{}, "local")
	if err != nil {
		t.Fatal(err)
	}
	s.origins.replace(origins)
	return s
}

func corsRequestFrom(s *Server, method, path string, origins []string, header map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = "192.0.2.1:1234"
	for _, o := range origins {
		r.Header.Add("Origin", o)
	}
	for k, v := range header {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func preflight(s *Server, path, origin, method, headers string) *httptest.ResponseRecorder {
	h := map[string]string{"Access-Control-Request-Method": method}
	if headers != "" {
		h["Access-Control-Request-Headers"] = headers
	}
	return corsRequestFrom(s, "OPTIONS", path, []string{origin}, h)
}

// noCORS fails if w carries any Access-Control-* header.
func noCORS(t *testing.T, w *httptest.ResponseRecorder, why string) {
	t.Helper()
	for k := range w.Header() {
		if strings.HasPrefix(k, "Access-Control-") {
			t.Fatal(why, "carries", k, w.Header())
		}
	}
}

// SDK-01: a preflight from the origin of an active application's redirect
// URI is answered before authentication, the request limits and any SQL,
// with the methods and headers the API reads. Any other preflight gets 403
// cors_not_allowed and no CORS header. Bearer tokens only: never
// Access-Control-Allow-Credentials.
func TestPreflightFromAnApplicationOrigin(t *testing.T) {
	s := corsServer(t, corsApp, corsDevApp)
	if err := s.LimitRequests(RequestLimits{PrincipalRate: 1, PrincipalBurst: 1, OrganizationRate: 1, OrganizationBurst: 1, FailuresPerMinute: 1}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ origin, path, method, headers string }{
		{corsApp, "/v1/agents/agt_x/invocations", "POST", "authorization,content-type,idempotency-key"},
		{corsApp, "/v1/invocations/op_x/events", "GET", "authorization,last-event-id"},
		{corsApp, "/v1/agents/agt_x/attachments", "POST", "Authorization, Content-Type, Idempotency-Key, X-Attachment-Name, X-Content-SHA256"},
		{corsApp, "/v1/attachments/att_x", "DELETE", "authorization,idempotency-key"},
		{corsDevApp, "/v1/applications/app_x/activations/act_x", "PUT", "authorization,content-type,idempotency-key"},
		{corsDevApp, "/v1/version", "GET", ""},
		{corsApp, "/v1/no-such-route", "GET", "authorization"},
	} {
		for range 3 {
			w := preflight(s, c.path, c.origin, c.method, c.headers)
			h := w.Header()
			if w.Code != 204 || w.Body.Len() != 0 || h.Get("Access-Control-Allow-Origin") != c.origin || h.Get("Access-Control-Allow-Methods") != corsAllowed ||
				h.Get("Access-Control-Allow-Headers") != corsRequest || h.Get("Access-Control-Max-Age") != "600" || h.Get("Access-Control-Allow-Credentials") != "" ||
				!strings.Contains(strings.Join(h.Values("Vary"), ", "), "Origin") || len(h.Get("X-Request-ID")) != 32 {
				t.Fatal(c, w.Code, h, w.Body.String())
			}
		}
	}
	for _, c := range []struct {
		why, origin, method, headers string
	}{
		{"an unknown origin", corsUnstored, "GET", "authorization"},
		{"another port", "https://monapp.example.test:8443", "GET", "authorization"},
		{"plain http", "http://monapp.example.test", "GET", "authorization"},
		{"another case", "https://MonApp.example.test", "GET", "authorization"},
		{"a path", corsApp + "/", "GET", "authorization"},
		{"an opaque origin", "null", "GET", "authorization"},
		{"no origin", "", "GET", "authorization"},
		{"a method the API does not use", corsApp, "PATCH", "authorization"},
		{"a lowercase method", corsApp, "post", "authorization"},
		{"a header the API does not read", corsApp, "GET", "authorization,x-requested-with"},
		{"a cookie", corsApp, "GET", "cookie"},
	} {
		h := map[string]string{"Access-Control-Request-Method": c.method, "Access-Control-Request-Headers": c.headers}
		var origins []string
		if c.origin != "" {
			origins = []string{c.origin}
		}
		w := corsRequestFrom(s, "OPTIONS", "/v1/agents", origins, h)
		if w.Code != 403 || !strings.Contains(w.Body.String(), `"code":"cors_not_allowed"`) {
			t.Fatal(c.why, w.Code, w.Body.String())
		}
		noCORS(t, w, c.why)
	}
	w := corsRequestFrom(s, "OPTIONS", "/v1/agents", []string{corsApp, corsApp}, map[string]string{"Access-Control-Request-Method": "GET"})
	if w.Code != 403 {
		t.Fatal("two Origin headers", w.Code)
	}
	noCORS(t, w, "two Origin headers")
	// Outside /v1 nothing is served, CORS or not.
	w = preflight(s, "/", corsApp, "GET", "")
	if w.Code != 404 {
		t.Fatal("outside /v1", w.Code)
	}
	noCORS(t, w, "outside /v1")
	// An OPTIONS that is no preflight is the route's 405.
	if w = corsRequestFrom(s, "OPTIONS", "/v1/agents", []string{corsApp}, nil); w.Code != 405 {
		t.Fatal("OPTIONS without Access-Control-Request-Method", w.Code)
	}
	// None of the preflights spent the source's one failed authentication:
	// the first credential-less request is a 401, the next one a 429.
	if w = corsRequestFrom(s, "GET", "/v1/agents", []string{corsApp}, nil); w.Code != 401 {
		t.Fatal("after the preflights", w.Code, w.Body.String())
	}
	if w = corsRequestFrom(s, "GET", "/v1/agents", []string{corsApp}, map[string]string{"Authorization": "Bearer acps_" + strings.Repeat("a", 43)}); w.Code != 429 { // gitleaks:allow test fixture, not a credential
		t.Fatal("the source's limit", w.Code, w.Body.String())
	}
}

// SDK-01: every answer to an allowed origin, success or refusal, carries
// its origin and exposes the headers an SDK reads; another origin's carry no
// CORS header. Before the origins are loaded, none is allowed.
func TestAnswersToAnApplicationOriginCarryCORSHeaders(t *testing.T) {
	s := corsServer(t, corsApp)
	if err := s.LimitRequests(RequestLimits{PrincipalRate: 1, PrincipalBurst: 1, OrganizationRate: 1, OrganizationBurst: 1, FailuresPerMinute: 1}); err != nil {
		t.Fatal(err)
	}
	allowed := func(w *httptest.ResponseRecorder, status int, why string) {
		t.Helper()
		h := w.Header()
		if w.Code != status || h.Get("Access-Control-Allow-Origin") != corsApp || h.Get("Access-Control-Expose-Headers") != corsExposed ||
			h.Get("Access-Control-Allow-Credentials") != "" || !strings.Contains(strings.Join(h.Values("Vary"), ", "), "Origin") {
			t.Fatal(why, w.Code, h, w.Body.String())
		}
	}
	allowed(corsRequestFrom(s, "GET", "/v1/version", []string{corsApp}, nil), 200, "version")
	w := corsRequestFrom(s, "GET", "/v1/agents", []string{corsApp}, nil)
	allowed(w, 401, "a 401")
	if w.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatal("401 without WWW-Authenticate")
	}
	w = corsRequestFrom(s, "GET", "/v1/agents", []string{corsApp}, map[string]string{"Authorization": "Bearer acps_" + strings.Repeat("b", 43)}) // gitleaks:allow test fixture, not a credential
	allowed(w, 429, "a 429")
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("429 without Retry-After")
	}
	allowed(corsRequestFrom(s, "PATCH", "/v1/agents", []string{corsApp}, nil), 405, "a 405")
	allowed(corsRequestFrom(s, "GET", "/v1/agents/", []string{corsApp}, nil), 400, "an invalid path")
	for why, origins := range map[string][]string{"another origin": {corsUnstored}, "no origin": nil, "two origins": {corsApp, corsApp}} {
		w := corsRequestFrom(s, "GET", "/v1/version", origins, nil)
		if w.Code != 200 {
			t.Fatal(why, w.Code)
		}
		noCORS(t, w, why)
	}
	fresh, err := NewForHost(&controlplane.Store{}, &controlplane.Accounts{}, "local")
	if err != nil {
		t.Fatal(err)
	}
	noCORS(t, corsRequestFrom(fresh, "GET", "/v1/version", []string{corsApp}, nil), "before the first load")
	if w := preflight(fresh, "/v1/version", corsApp, "GET", ""); w.Code != 403 {
		t.Fatal("a preflight before the first load", w.Code)
	}
	// The set is replaced whole: an origin taken out is refused at once.
	s.origins.replace([]string{corsDevApp})
	if w := preflight(s, "/v1/version", corsApp, "GET", ""); w.Code != 403 {
		t.Fatal("a withdrawn origin", w.Code)
	}
	if w := preflight(s, "/v1/version", corsDevApp, "GET", ""); w.Code != 204 {
		t.Fatal("a new origin", w.Code)
	}
}
