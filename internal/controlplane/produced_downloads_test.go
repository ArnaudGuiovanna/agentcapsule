package controlplane

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol/wire"
)

// returnedFile has the agent return data as name with a new invocation of
// p, and gives the invocation and the file.
func (il *invocationLab) returnedFile(t *testing.T, vm VMCaller, p Principal, key, name string, data []byte) (string, string) {
	t.Helper()
	op := il.working(t, p, key)
	r := il.sendProduced(t, vm, producedDecl(op, 0, name, data), data)
	done := answer(op, "here it is")
	done.Files = []string{r.FileID}
	if _, err := il.tr.CompleteInvocationFromVM(t.Context(), vm, "done-"+key, done); err != nil {
		t.Fatal(err)
	}
	return op, r.FileID
}

func linkToken(link DownloadLink) string { return strings.TrimPrefix(link.URL, "/v1/downloads/") }

// A link to a produced file is minted under the result's rule, for one file
// of one invocation, and opens as a stream, never in memory.
func TestProducedFileLinkFollowsTheReadersRule(t *testing.T) {
	il := newInvocationLab(t)
	alice := il.invoker(t, "alice")
	bob := il.invoker(t, "bob")
	vm := il.vm(t)
	data := randomBytes(t, wire.ProducedSegmentBytes+10)
	op, id := il.returnedFile(t, vm, alice, "w", "report.pdf", data)
	other, _ := il.returnedFile(t, vm, alice, "w2", "other.pdf", data)

	for name, try := range map[string]func() error{
		"another member":     func() error { _, err := il.c.ProducedFileLink(t.Context(), bob, op, id, 0); return err },
		"the owner":          func() error { _, err := il.c.ProducedFileLink(t.Context(), il.owner, op, id, 0); return err },
		"another invocation": func() error { _, err := il.c.ProducedFileLink(t.Context(), alice, other, id, 0); return err },
		"an unknown file": func() error {
			_, err := il.c.ProducedFileLink(t.Context(), alice, op, "file_"+strings.Repeat("0", 32), 0)
			return err
		},
		"a malformed file":      func() error { _, err := il.c.ProducedFileLink(t.Context(), alice, op, "att_x", 0); return err },
		"a malformed operation": func() error { _, err := il.c.ProducedFileLink(t.Context(), alice, "", id, 0); return err },
	} {
		if err := try(); !errors.Is(err, ErrNotFound) {
			t.Fatal(name, "got a link", err)
		}
	}
	for _, ttl := range []int{-1, 5, 3600} {
		if _, err := il.c.ProducedFileLink(t.Context(), alice, op, id, ttl); !errors.Is(err, ErrInput) {
			t.Fatal("ttl accepted", ttl, err)
		}
	}
	link, err := il.c.ProducedFileLink(t.Context(), alice, op, id, 120)
	if err != nil || !strings.HasPrefix(link.URL, "/v1/downloads/dl_") || strings.Contains(link.URL, id) || strings.Contains(link.URL, op) ||
		link.ExpiresAt.Before(time.Now().Add(100*time.Second)) || link.ExpiresAt.After(time.Now().Add(130*time.Second)) {
		t.Fatal("link", link, err)
	}
	token := linkToken(link)
	if !il.c.StreamsDownload(token) {
		t.Fatal("a produced file's link is not served as a stream")
	}
	// It opens nothing from its expiry on.
	if _, _, err = il.c.accounts.open(token, link.ExpiresAt); !errors.Is(err, ErrNotFound) {
		t.Fatal("a link opened at its expiry", err)
	}
	if _, claims, err := il.c.accounts.open(token, link.ExpiresAt.Add(-time.Second)); err != nil || claims.Purpose != "produced_file" || claims.Resource != id {
		t.Fatal("a link before its expiry", claims.Purpose, err)
	}
	// The in-memory path never serves a produced file.
	if _, err = il.c.OpenDownload(t.Context(), token); !errors.Is(err, ErrNotFound) {
		t.Fatal("a produced file opened in memory", err)
	}
	r, err := il.c.OpenProducedDownload(t.Context(), token, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	r.Close()
	if err != nil || !bytes.Equal(got, data) || r.File().ID != id || r.File().Name != "report.pdf" {
		t.Fatal("download", len(got), err)
	}
	// Another purpose never opens as a stream.
	result, err := il.c.ResultLink(t.Context(), alice, op, 0)
	if err != nil {
		t.Fatal(err)
	}
	if il.c.StreamsDownload(linkToken(result)) || il.c.StreamsDownload("dl_x") {
		t.Fatal("another link is served as a stream")
	}
	if _, err = il.c.OpenProducedDownload(t.Context(), linkToken(result), time.Now().Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatal("a result link opened a file", err)
	}
	tampered := []byte(token)
	tampered[len(tampered)-3] ^= 1
	if _, err = il.c.OpenProducedDownload(t.Context(), string(tampered), time.Now().Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatal("a changed link opened", err)
	}
	// A purged file opens nothing, through a link minted before.
	if _, err = il.s.pool.Exec(t.Context(), "UPDATE produced_files SET status='purged',purged_at=clock_timestamp() WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	if _, err = il.c.OpenProducedDownload(t.Context(), token, time.Now().Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatal("a purged file opened", err)
	}
}

// A download in progress is not cut by its credential's own expiry, up to
// the bound the API gives; a revocation still ends it at the next check. A
// new request needs a credential that has not expired.
func TestProducedDownloadOutlivesItsCredentialsExpiryNotItsRevocation(t *testing.T) {
	il := newInvocationLab(t)
	m, alice := il.person(t, "alice")
	grant := assign(t, il.tenantLab, il.owner, il.agent, CreateAssignmentInput{PrincipalID: m.PrincipalID,
		Permissions: []string{"read_metadata", "invoke", "read_content"}}, "assign-alice")
	vm := il.vm(t)
	data := randomBytes(t, (producedRecheckSegments+2)*wire.ProducedSegmentBytes) // a check of the rights on the way
	sum := sha256.Sum256(data)
	op, id := il.returnedFile(t, vm, alice, "w", "big.bin", data)
	first := producedRecheckSegments * wire.ProducedSegmentBytes

	expiring := func(d time.Duration) Principal {
		p := alice
		v := *alice.delegation
		v.ExpiresAt = time.Now().Add(d)
		p.delegation = &v
		return p
	}
	soon := expiring(1500 * time.Millisecond)
	link, err := il.c.ProducedFileLink(t.Context(), soon, op, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	held, err := il.c.OpenProducedDownload(t.Context(), linkToken(link), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	plain, err := il.c.OpenProducedFile(t.Context(), soon, id)
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	bounded, err := il.c.OpenProducedDownload(t.Context(), linkToken(link), time.Now().Add(1500*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	defer bounded.Close()
	got := make([]byte, len(data))
	for _, r := range []*ProducedFileReader{held, plain, bounded} {
		if _, err = io.ReadFull(r, got[:first]); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(time.Until(soon.delegation.ExpiresAt) + 500*time.Millisecond)
	if _, err = io.ReadFull(held, got[first:]); err != nil {
		t.Fatal("the credential's expiry cut a download in progress", err)
	}
	if s := sha256.Sum256(got); s != sum {
		t.Fatal("download differs")
	}
	if _, err = plain.Read(got[first:]); !errors.Is(err, ErrNotFound) {
		t.Fatal("a reader outlived its credential without a download's bound", err)
	}
	if _, err = bounded.Read(got[first:]); !errors.Is(err, ErrNotFound) {
		t.Fatal("a download outlived its bound", err)
	}
	if _, err = il.c.OpenProducedDownload(t.Context(), linkToken(link), time.Now().Add(time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatal("a link opened after its credential expired", err)
	}

	// read_content withdrawn during a download: the next check ends it.
	link, err = il.c.ProducedFileLink(t.Context(), alice, op, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	r, err := il.c.OpenProducedDownload(t.Context(), linkToken(link), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err = io.ReadFull(r, got[:first]); err != nil {
		t.Fatal(err)
	}
	if _, err = il.a.ReplaceAgentAssignment(t.Context(), il.owner, il.agent, grant.ID, "narrow", []string{"read_metadata", "invoke"}); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(r, got[first:]); !errors.Is(err, ErrNotFound) {
		t.Fatal("a download went on after read_content was withdrawn", err)
	}
}
