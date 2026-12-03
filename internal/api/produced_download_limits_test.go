package api

import (
	"net/http/httptest"
	"testing"
	"time"
)

// Review R1 #1: one organization holds at most its own share of the
// process's download slots, whatever the number of its principals.
func TestDownloadSlotsBoundEachOrganization(t *testing.T) {
	s := &Server{}
	for _, bad := range [][3]int{{0, 1, 1}, {4, 5, 1}, {4, 2, 3}, {4, 0, 1}, {1025, 16, 4}} {
		if err := s.LimitDownloads(bad[0], bad[1], bad[2]); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	if err := s.LimitDownloads(5, 3, 2); err != nil {
		t.Fatal(err)
	}
	d := &s.guards.downloads
	var releases []func()
	take := func(organization, principal, want string) {
		t.Helper()
		release, refused := d.acquire(organization, principal)
		if refused != want || (want == "") != (release != nil) {
			t.Fatal(organization, principal, "refused", refused, "want", want)
		}
		if release != nil {
			releases = append(releases, release)
		}
	}
	take("org_a", "alice", "")
	take("org_a", "alice", "")
	take("org_a", "alice", "principal_downloads")
	take("org_a", "bob", "")
	// A third principal of the organization gets nothing more.
	take("org_a", "carol", "organization_downloads")
	take("org_b", "dave", "")
	take("org_b", "dave", "")
	take("org_c", "erin", "process_downloads")
	releases[0]()
	take("org_a", "carol", "")
	for _, release := range releases[1:] {
		release()
	}
	if d.active != 0 || len(d.principals) != 0 || len(d.organizations) != 0 {
		t.Fatal("slots left after every release", d.active, d.principals, d.organizations)
	}
	if DefaultMaxPrincipalDownloads > DefaultMaxOrganizationDownloads || DefaultMaxOrganizationDownloads*4 > DefaultMaxDownloads {
		t.Fatal("the default bounds do not leave room for four organizations")
	}
}

// deadlines records the write deadlines a steadyWriter sets.
type deadlines struct{ last time.Time }

func (d *deadlines) SetWriteDeadline(t time.Time) error { d.last = t; return nil }

// Review R1 #1: a client that reads a few hundred bytes a second no longer
// holds a slot for hours: each 64 KiB must leave within a minute of the
// previous ones, and a write alone does not move the deadline.
func TestSteadyWriterRequiresAMinimumThroughput(t *testing.T) {
	start := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	now := start
	d := &deadlines{}
	w := &steadyWriter{ResponseWriter: httptest.NewRecorder(), rc: d, end: start.Add(5 * time.Hour), now: func() time.Time { return now }}
	w.mark()
	if !d.last.Equal(start.Add(producedDownloadWindow)) {
		t.Fatal("first deadline", d.last)
	}
	// A slow client: 1 KiB every 20 seconds keeps nothing alive.
	for i := 1; i <= 5; i++ {
		now = start.Add(time.Duration(i) * 20 * time.Second)
		if _, err := w.Write(make([]byte, 1<<10)); err != nil {
			t.Fatal(err)
		}
		if !d.last.Equal(start.Add(producedDownloadWindow)) {
			t.Fatal("a slow write moved the deadline to", d.last.Sub(start))
		}
	}
	// 64 KiB within the window move it a window past the write that
	// completed them.
	w = &steadyWriter{ResponseWriter: httptest.NewRecorder(), rc: d, end: start.Add(5 * time.Hour), now: func() time.Time { return now }}
	now = start
	w.mark()
	now = start.Add(30 * time.Second)
	if _, err := w.Write(make([]byte, 32<<10)); err != nil {
		t.Fatal(err)
	}
	if !d.last.Equal(start.Add(producedDownloadWindow)) {
		t.Fatal("half the minimum moved the deadline", d.last.Sub(start))
	}
	now = start.Add(50 * time.Second)
	if _, err := w.Write(make([]byte, 32<<10)); err != nil {
		t.Fatal(err)
	}
	if !d.last.Equal(now.Add(producedDownloadWindow)) {
		t.Fatal("the minimum did not move the deadline", d.last.Sub(start))
	}
	// Never past the download's end.
	w.end = now.Add(10 * time.Second)
	now = now.Add(5 * time.Second)
	if _, err := w.Write(make([]byte, 64<<10)); err != nil {
		t.Fatal(err)
	}
	if !d.last.Equal(w.end) {
		t.Fatal("the deadline passed the end", d.last.Sub(w.end))
	}
	// Once stopped, nothing moves it again.
	w.stop()
	stopped := d.last
	now = now.Add(2 * time.Second)
	_, _ = w.Write(make([]byte, 128<<10))
	if !d.last.Equal(stopped) {
		t.Fatal("a stopped download's deadline moved")
	}
}
