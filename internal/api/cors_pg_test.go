package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
)

// SDK-01: the origins follow the registrations, from PostgreSQL. An
// application's origin is answered once it is registered, and no longer
// once it is revoked or its client withdrawn: at once on the organization
// policy notification, or at the next periodic reload for an API without a
// listener.
func TestApplicationOriginsFollowRegistrations(t *testing.T) {
	f := newRBACFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := f.server.StartEventStreams(ctx, 100); err != nil {
		t.Fatal(err)
	}
	if err := f.server.AllowApplicationOrigins(ctx); err != nil {
		t.Fatal(err)
	}
	// Another API process, without a listener, that reloads often.
	polled, err := NewForHostWithTransit(f.l.store, f.server.accounts, "local", f.transit)
	if err != nil {
		t.Fatal(err)
	}
	polled.origins.every = 100 * time.Millisecond
	if err = polled.AllowApplicationOrigins(ctx); err != nil {
		t.Fatal(err)
	}
	const a, b = "https://cors-a.example.test:8443", "https://cors-b.example.test"
	answers := func(s *Server, origin string) bool {
		w := preflight(s, "/v1/agents", origin, "GET", "authorization")
		if w.Code != 204 && w.Code != 403 {
			t.Fatal("preflight", origin, w.Code, w.Body.String())
		}
		return w.Code == 204
	}
	// within waits, well under the 30 s reload of f.server: only the
	// notification can bring the change in time.
	within := func(why string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatal(why)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	both := func(origin string, want bool) func() bool {
		return func() bool { return answers(f.server, origin) == want && answers(polled, origin) == want }
	}
	if answers(f.server, a) || answers(polled, a) {
		t.Fatal("an origin before its registration")
	}
	register := func(uris ...string) (controlplane.IssuedApplication, controlplane.ApplicationClient) {
		t.Helper()
		config := appTestConfig(f.next())
		config.RedirectURIs = uris
		approval := approveAppClient(t, f, f.ids["org"], config)
		var app controlplane.IssuedApplication
		f.must(t, "owner", "POST", "/v1/applications", stringify(config), 201, &app)
		return app, approval
	}
	first, _ := register("https://CORS-A.example.test:8443/signin/callback", "https://cors-a.example.test:8443/other")
	within("the registration's origin", both(a, true))

	// Its answers carry the origin, an event stream's included.
	if w := corsRequestFrom(f.server, "GET", "/v1/version", []string{a}, nil); w.Header().Get("Access-Control-Allow-Origin") != a {
		t.Fatal("version", w.Header())
	}
	op := f.invoke(t, "user")
	f.complete(t, op)
	h := httptest.NewServer(f.server)
	defer h.Close()
	r, _ := http.NewRequestWithContext(ctx, "GET", h.URL+"/v1/invocations/"+op+"/events", nil)
	r.Header.Set("Authorization", "Bearer "+f.token(t, "user"))
	r.Header.Set("Origin", a)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil || res.StatusCode != 200 || res.Header.Get("Access-Control-Allow-Origin") != a || res.Header.Get("Access-Control-Expose-Headers") != corsExposed ||
		!strings.Contains(string(body), "event: end\n") {
		t.Fatal("event stream", res.StatusCode, res.Header, string(body), err)
	}

	// Another application shares the origin: revoking the first keeps it.
	_, approval := register("https://cors-a.example.test:8443/second", b+"/callback")
	within("the second registration", both(b, true))
	f.must(t, "owner", "POST", "/v1/applications/"+first.ID+"/revoke", "{}", 200, nil)
	time.Sleep(1500 * time.Millisecond)
	if !answers(f.server, a) || !answers(polled, a) {
		t.Fatal("an origin another active application still holds")
	}
	// Withdrawing the second's client takes both of its origins.
	f.must(t, "platform", "POST", "/v1/organizations/"+f.ids["org"]+"/application-clients/"+approval.ID+"/withdraw", "{}", 200, nil)
	within("the withdrawn client's origins", func() bool { return both(a, false)() && both(b, false)() })
	if w := corsRequestFrom(f.server, "GET", "/v1/version", []string{b}, nil); w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("a withdrawn origin", w.Header())
	}
	// A revocation alone takes the origin too.
	third, _ := register("https://cors-c.example.test/cb")
	within("the third registration", both("https://cors-c.example.test", true))
	f.must(t, "owner", "POST", "/v1/applications/"+third.ID+"/revoke", "{}", 200, nil)
	within("the revoked application's origin", both("https://cors-c.example.test", false))
}
