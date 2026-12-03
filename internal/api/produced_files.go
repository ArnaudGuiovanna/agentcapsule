package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
)

// Files an agent returns with an invocation's answer (ADR 025 §7): their
// list and their download links for the invocation's requester, and their
// download as a stream. A file holds up to 1 GiB: the API never holds more
// than one segment of it (512 KiB) per download, and a download may last
// long, so the process bounds how many run at once.

// DefaultMaxDownloads, DefaultMaxOrganizationDownloads and
// DefaultMaxPrincipalDownloads bound the downloads of produced files the
// process, one organization and one principal serve at once: one
// organization never takes more than a quarter of the process's.
const (
	DefaultMaxDownloads             = 64
	DefaultMaxOrganizationDownloads = 16
	DefaultMaxPrincipalDownloads    = 4
)

var (
	// producedDownloadLifetime is the most one download of a produced file
	// lasts: 1 GiB at about 70 KB/s. Past it the answer ends; a client
	// resumes with a Range request on a new link.
	producedDownloadLifetime = 5 * time.Hour
	// producedDownloadWindow and producedDownloadMinimum are a download's
	// minimum throughput: each producedDownloadMinimum bytes of the body
	// leave within producedDownloadWindow of the previous ones, or the
	// download ends. A client that reads a few hundred bytes a second, or
	// stops reading, gives its slot back within a minute. Variables for the
	// tests.
	producedDownloadWindow  = time.Minute
	producedDownloadMinimum = int64(64 << 10)
)

// The produced file security headers (ADR 025 §7): a download never renders
// or runs on the API's origin.
const producedContentSecurityPolicy = "default-src 'none'; sandbox"

func (s *Server) invocationFiles(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET") {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	files, err := s.catalog.InvocationFiles(r.Context(), p, r.PathValue("id"))
	if err != nil {
		failure(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, struct {
		Items []controlplane.ProducedFile `json:"items"`
	}{files})
}

func (s *Server) producedFileLink(w http.ResponseWriter, r *http.Request) {
	s.mintLink(w, r, func(p controlplane.Principal, ttl int) (controlplane.DownloadLink, error) {
		return s.catalog.ProducedFileLink(r.Context(), p, r.PathValue("id"), r.PathValue("file_id"), ttl)
	})
}

// serveProducedFile streams the produced file a link opens, with ranges.
// The rights are checked again as it reads (ADR 025 §7); a refusal there
// ends the answer early, which the client sees as a short body.
func (s *Server) serveProducedFile(w http.ResponseWriter, r *http.Request, token string) {
	holder, err := s.catalog.DownloadHolder(token)
	if err != nil {
		failure(w, err)
		return
	}
	release, refused := s.guards.downloads.acquire(holder.TenantID, principalKey(holder))
	if release == nil {
		s.countLimited(refused)
		w.Header().Set("Retry-After", "5")
		switch refused {
		case "principal_downloads":
			problem(w, 429, "too_many_downloads")
		case "organization_downloads":
			problem(w, 429, "too_many_organization_downloads")
		default:
			problem(w, 503, "download_capacity")
		}
		return
	}
	defer release()
	// A download ends with the process: its next segment is not read, and a
	// write that waits for the client returns at once.
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	end := time.Now().Add(producedDownloadLifetime)
	sw := &steadyWriter{ResponseWriter: w, rc: http.NewResponseController(w), end: end, now: time.Now}
	sw.mark()
	go func() {
		select {
		case <-s.guards.downloads.ended():
			cancel()
			sw.stop()
		case <-ctx.Done():
		}
	}()
	file, err := s.catalog.OpenProducedDownload(ctx, token, end)
	if err != nil {
		failure(w, err)
		return
	}
	defer file.Close()
	f := file.File()
	h := w.Header()
	h.Set("Content-Type", controlplane.ServedMediaType(f.MediaType))
	h.Set("Content-Disposition", attachmentDisposition(f.Name))
	h.Set("Content-Security-Policy", producedContentSecurityPolicy)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-SHA256", f.SHA256)
	h.Set("ETag", `"`+f.SHA256+`"`)
	// One range per request: each range of several would cost a seek, a
	// check of the rights and a segment, for a few bytes. Without it the
	// file comes whole.
	if ranges := r.Header.Values("Range"); len(ranges) > 1 || len(ranges) == 1 && strings.Contains(ranges[0], ",") {
		r.Header.Del("Range")
	}
	http.ServeContent(sw, r, "", time.Time{}, file)
}

// steadyWriter moves the connection's write deadline as the body leaves: the
// server's write timeout is sized for short answers (v0.1.0 audit, L-05). A
// download ends when its client takes fewer than producedDownloadMinimum
// bytes in producedDownloadWindow, or at its end.
type steadyWriter struct {
	http.ResponseWriter
	rc  interface{ SetWriteDeadline(time.Time) error }
	end time.Time
	now func() time.Time
	// mu orders the moves of the deadline with stop, which another
	// goroutine calls.
	mu sync.Mutex
	// marked is when the deadline last moved, and since the bytes written
	// since then.
	marked  time.Time
	since   int64
	stopped bool
}

// mark gives the client producedDownloadWindow from now, up to the end, for
// its next producedDownloadMinimum bytes.
func (w *steadyWriter) mark() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.markLocked()
}

func (w *steadyWriter) markLocked() {
	if w.stopped {
		return
	}
	now := w.now()
	w.marked, w.since = now, 0
	deadline := now.Add(producedDownloadWindow)
	if deadline.After(w.end) {
		deadline = w.end
	}
	_ = w.rc.SetWriteDeadline(deadline)
}

// stop makes the next write, and one that waits for the client, fail at once.
func (w *steadyWriter) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.stopped = true
	_ = w.rc.SetWriteDeadline(time.Now())
}

// Write moves the deadline once the client took the minimum since the last
// move, at most once a second: a write alone moves nothing.
func (w *steadyWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.mu.Lock()
	defer w.mu.Unlock()
	w.since += int64(n)
	if w.since >= producedDownloadMinimum && w.now().Sub(w.marked) >= time.Second {
		w.markLocked()
	}
	return n, err
}

func (w *steadyWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// attachmentDisposition names a file to save: filename* carries the name in
// UTF-8 (RFC 6266, RFC 8187), filename an ASCII fallback for older clients,
// with every other character, quote, backslash and percent sign replaced.
func attachmentDisposition(name string) string {
	var ascii, encoded strings.Builder
	for _, c := range name {
		if c < 0x20 || c > 0x7e || c == '"' || c == '\\' || c == '%' {
			ascii.WriteByte('_')
		} else {
			ascii.WriteRune(c)
		}
	}
	for _, b := range []byte(name) {
		if b < 0x80 && (b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.IndexByte("!#$&+-.^_`|~", b) >= 0) {
			encoded.WriteByte(b)
		} else {
			fmt.Fprintf(&encoded, "%%%02X", b)
		}
	}
	return `attachment; filename="` + ascii.String() + `"; filename*=UTF-8''` + encoded.String()
}

// downloadSlots bounds the downloads of produced files in the process, per
// organization and per principal; past any bound, a download is refused
// before any database work.
type downloadSlots struct {
	mu                                   sync.Mutex
	total, perOrganization, perPrincipal int // 0: the defaults
	active                               int
	organizations, principals            map[string]int
	ending                               chan struct{} // closed by EndDownloads
	endOnce                              sync.Once
}

// EndDownloads ends the downloads of produced files in progress, for the
// server's shutdown (http.Server.RegisterOnShutdown): a download may last
// hours, and its client resumes with a range on a new link.
func (s *Server) EndDownloads() {
	ending := s.guards.downloads.ended()
	s.guards.downloads.endOnce.Do(func() { close(ending) })
}

func (d *downloadSlots) ended() chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ending == nil {
		d.ending = make(chan struct{})
	}
	return d.ending
}

// LimitDownloads sets how many produced files the process, one
// organization and one principal may serve at once: from 1 to 1024, each
// bound at most the one before. Call it before serving.
func (s *Server) LimitDownloads(total, perOrganization, perPrincipal int) error {
	if total < 1 || total > 1024 || perOrganization < 1 || perOrganization > total || perPrincipal < 1 || perPrincipal > perOrganization {
		return controlplane.ErrInput
	}
	s.guards.downloads.mu.Lock()
	defer s.guards.downloads.mu.Unlock()
	s.guards.downloads.total, s.guards.downloads.perOrganization, s.guards.downloads.perPrincipal = total, perOrganization, perPrincipal
	return nil
}

// acquire takes a slot for principal of organization, or names the bound
// that refused.
func (d *downloadSlots) acquire(organization, principal string) (release func(), refused string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	total, perOrganization, perPrincipal := d.total, d.perOrganization, d.perPrincipal
	if total == 0 {
		total, perOrganization, perPrincipal = DefaultMaxDownloads, DefaultMaxOrganizationDownloads, DefaultMaxPrincipalDownloads
	}
	switch {
	case d.principals[principal] >= perPrincipal:
		return nil, "principal_downloads"
	case d.organizations[organization] >= perOrganization:
		return nil, "organization_downloads"
	case d.active >= total:
		return nil, "process_downloads"
	}
	if d.principals == nil {
		d.principals, d.organizations = map[string]int{}, map[string]int{}
	}
	d.principals[principal]++
	d.organizations[organization]++
	d.active++
	return func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.principals[principal]--; d.principals[principal] == 0 {
			delete(d.principals, principal)
		}
		if d.organizations[organization]--; d.organizations[organization] == 0 {
			delete(d.organizations, organization)
		}
		d.active--
	}, ""
}
