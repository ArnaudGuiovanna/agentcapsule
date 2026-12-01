package api

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// Browser access (SDK-01; ADR 001, "Changes for the SDK APP"). The API
// answers cross-origin requests from the origins of the redirect URIs of the
// active registered applications, and from no other: an application's pages
// call the API from the site its members sign in to. Credentials are bearer
// tokens, never cookies, so no answer allows credentials.
//
// The origins live in memory: a preflight is answered before
// authentication, before the request limits and without SQL. They are
// loaded at start and again at each organization policy notification
// (registration, rotation, revocation and client withdrawal change the
// organization's policy_version), at most once a second, and every 30
// seconds; a failed reload keeps the origins it had.

const (
	// corsMaxAge is how long a browser may keep a preflight's answer. A
	// revoked application's pages lose the API at their next request
	// anyway: its answer has no Access-Control-Allow-Origin.
	corsMaxAge = "600"
	// corsReload bounds how late a missed notification is caught up, and
	// what an API without a listener waits.
	corsReload = 30 * time.Second
	// corsMinReload spaces the reloads that notifications ask for.
	corsMinReload = time.Second
)

// The methods and request headers the API reads, and the response headers
// an SDK reads beyond the CORS-safelisted ones.
var (
	corsMethods        = []string{"GET", "POST", "PUT", "DELETE"}
	corsRequestHeaders = []string{"Authorization", "Content-Type", "Idempotency-Key", "Last-Event-ID", "X-Attachment-Name", "X-Content-SHA256"}
	corsExposedHeaders = []string{"Retry-After", "X-Request-ID", "Idempotency-Replayed", "WWW-Authenticate", "Content-Disposition", "X-Content-SHA256"}
)

// corsOrigins holds the allowed origins, replaced whole. Before the first
// load it holds none.
type corsOrigins struct {
	set atomic.Pointer[map[string]bool]
	// every is corsReload, shorter in tests.
	every time.Duration
}

func (c *corsOrigins) replace(origins []string) {
	set := make(map[string]bool, len(origins))
	for _, o := range origins {
		set[o] = true
	}
	c.set.Store(&set)
}

func (c *corsOrigins) allows(origin string) bool {
	set := c.set.Load()
	return set != nil && (*set)[origin]
}

// corsHeadersAllowed reports whether every header a preflight names is one
// the API reads.
func corsHeadersAllowed(values []string) bool {
	for _, v := range values {
		for _, name := range strings.Split(v, ",") {
			name = strings.TrimSpace(name)
			if name != "" && !slices.ContainsFunc(corsRequestHeaders, func(h string) bool { return strings.EqualFold(h, name) }) {
				return false
			}
		}
	}
	return true
}

// cors applies to the requests under /v1/. It answers a preflight, and
// reports that it did; to another request from an allowed origin, it adds
// that origin and the exposed headers to the answer, whatever its status.
func (s *Server) cors(w http.ResponseWriter, r *http.Request) (answered bool) {
	if !strings.HasPrefix(r.URL.Path, "/v1/") {
		return false
	}
	h := w.Header()
	origins := r.Header.Values("Origin")
	allowed := len(origins) == 1 && s.origins.allows(origins[0])
	if requested := r.Header.Values("Access-Control-Request-Method"); r.Method == http.MethodOptions && len(requested) > 0 {
		h.Add("Vary", "Origin, Access-Control-Request-Method, Access-Control-Request-Headers")
		if !allowed || len(requested) != 1 || !slices.Contains(corsMethods, requested[0]) || !corsHeadersAllowed(r.Header.Values("Access-Control-Request-Headers")) {
			problem(w, 403, "cors_not_allowed")
			return true
		}
		h.Set("Access-Control-Allow-Origin", origins[0])
		h.Set("Access-Control-Allow-Methods", strings.Join(corsMethods, ", "))
		h.Set("Access-Control-Allow-Headers", strings.Join(corsRequestHeaders, ", "))
		h.Set("Access-Control-Max-Age", corsMaxAge)
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	h.Add("Vary", "Origin")
	if allowed {
		h.Set("Access-Control-Allow-Origin", origins[0])
		h.Set("Access-Control-Expose-Headers", strings.Join(corsExposedHeaders, ", "))
	}
	return false
}

// AllowApplicationOrigins loads the origins of the active applications'
// redirect URIs, then keeps them current until ctx ends: at each
// organization policy notification when StartEventStreams ran before it, and
// every 30 seconds. Without it, the API answers no browser origin. Call it
// before serving.
func (s *Server) AllowApplicationOrigins(ctx context.Context) error {
	if err := s.reloadOrigins(ctx); err != nil {
		return err
	}
	var notified <-chan struct{}
	stop := func() {}
	if s.events.hub != nil {
		notified, stop = s.events.hub.SubscribeAll(policyChannel)
	}
	every := s.origins.every
	if every <= 0 {
		every = corsReload
	}
	go func() {
		defer stop()
		tick := time.NewTicker(every)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			case <-notified:
			}
			// A failure keeps the origins loaded before.
			_ = s.reloadOrigins(ctx)
			select {
			case <-ctx.Done():
				return
			case <-time.After(min(corsMinReload, every)):
			}
		}
	}()
	return nil
}

func (s *Server) reloadOrigins(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	origins, err := s.store.ApplicationOrigins(ctx)
	if err != nil {
		return err
	}
	s.origins.replace(origins)
	return nil
}
