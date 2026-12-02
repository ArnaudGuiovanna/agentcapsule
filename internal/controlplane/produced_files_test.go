package controlplane

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol/wire"
)

func producedDecl(op string, position int, name string, data []byte) wire.ProducedFile {
	sum := sha256.Sum256(data)
	return wire.ProducedFile{OperationID: op, Position: position, Name: name, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}
}

// sendProduced declares data at position and sends every segment, as the
// adapter does.
func (il *invocationLab) sendProduced(t *testing.T, vm VMCaller, decl wire.ProducedFile, data []byte) wire.ProducedReceipt {
	t.Helper()
	r, err := il.tr.DeclareProducedFileFromVM(t.Context(), vm, decl)
	if err != nil {
		t.Fatal("declaration", err)
	}
	for i := r.Received; i < r.Segments; i++ {
		if r, err = il.tr.WriteProducedSegmentFromVM(t.Context(), vm, producedSegment(r.FileID, i, data)); err != nil {
			t.Fatal("segment", i, err)
		}
	}
	return r
}

func producedSegment(id string, i int, data []byte) wire.ProducedSegment {
	return wire.ProducedSegment{FileID: id, Index: i, Data: data[i*wire.ProducedSegmentBytes : min((i+1)*wire.ProducedSegmentBytes, len(data))]}
}

// working creates an invocation by p and has the agent acknowledge it.
func (il *invocationLab) working(t *testing.T, p Principal, key string) string {
	t.Helper()
	v, _, err := il.create(t, p, key, "make a file")
	if err != nil {
		t.Fatal(err)
	}
	il.ackWorking(t, v.ID)
	return v.ID
}

func (il *invocationLab) readProduced(t *testing.T, p Principal, id string) ([]byte, error) {
	t.Helper()
	r, err := il.c.OpenProducedFile(t.Context(), p, id)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

func TestProducedFileIsSentInSegmentsAndReadBackAsAStream(t *testing.T) {
	il := newInvocationLab(t)
	alice := il.invoker(t, "alice")
	vm := il.vm(t)
	op := il.working(t, alice, "w")
	data := randomBytes(t, 2*wire.ProducedSegmentBytes+777) // three segments
	decl := producedDecl(op, 0, "Rapport final.pdf", data)
	first, err := il.tr.DeclareProducedFileFromVM(t.Context(), vm, decl)
	if err != nil || first.Segments != 3 || first.Received != 0 || first.State != wire.ProducedUploading {
		t.Fatal("declaration", first, err)
	}
	// The same declaration, after a lost answer, finds the same file.
	if again, err := il.tr.DeclareProducedFileFromVM(t.Context(), vm, decl); err != nil || again != first {
		t.Fatal("declaration replay", again, err)
	}
	other := decl
	other.Name = "other.pdf"
	if _, err = il.tr.DeclareProducedFileFromVM(t.Context(), vm, other); !errors.Is(err, ErrConflict) {
		t.Fatal("another file at the same position", err)
	}
	// Segments go in order; one sent again is acknowledged unchanged.
	if _, err = il.tr.WriteProducedSegmentFromVM(t.Context(), vm, producedSegment(first.FileID, 1, data)); !errors.Is(err, ErrInput) {
		t.Fatal("a segment out of order was stored", err)
	}
	r, err := il.tr.WriteProducedSegmentFromVM(t.Context(), vm, producedSegment(first.FileID, 0, data))
	if err != nil || r.Received != 1 {
		t.Fatal("first segment", r, err)
	}
	if again, err := il.tr.WriteProducedSegmentFromVM(t.Context(), vm, producedSegment(first.FileID, 0, data)); err != nil || again != r {
		t.Fatal("segment replay", again, err)
	}
	short := producedSegment(first.FileID, 1, data)
	short.Data = short.Data[:10]
	if _, err = il.tr.WriteProducedSegmentFromVM(t.Context(), vm, short); !errors.Is(err, ErrInput) {
		t.Fatal("a short middle segment was stored", err)
	}
	for i := 1; i < 3; i++ {
		if r, err = il.tr.WriteProducedSegmentFromVM(t.Context(), vm, producedSegment(first.FileID, i, data)); err != nil {
			t.Fatal(i, err)
		}
	}
	if r.State != wire.ProducedStored || r.Received != 3 {
		t.Fatal("whole file not stored", r)
	}
	if found, err := il.tr.DeclareProducedFileFromVM(t.Context(), vm, decl); err != nil || found != r {
		t.Fatal("a stored file declared again", found, err)
	}
	// Only ciphertext is stored, and the running hash state is gone.
	rows, err := il.s.pool.Query(t.Context(), "SELECT idx,ciphertext FROM produced_file_segments WHERE file_id=$1 ORDER BY idx", r.FileID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var i int
		var c []byte
		if err = rows.Scan(&i, &c); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(c, data[i*wire.ProducedSegmentBytes:i*wire.ProducedSegmentBytes+64]) {
			t.Fatal("plaintext stored", i)
		}
	}
	rows.Close()
	if il.count(t, "SELECT count(*) FROM produced_files WHERE id=$1 AND hash_state IS NULL AND media_type='application/pdf'", r.FileID) != 1 {
		t.Fatal("a stored file keeps its hash state, or its type is not the platform's")
	}
	// Nothing is readable before the outcome names the file.
	if files, err := il.c.InvocationFiles(t.Context(), alice, op); err != nil || len(files) != 0 {
		t.Fatal("a file listed before the outcome", files, err)
	}
	if _, err = il.c.OpenProducedFile(t.Context(), alice, r.FileID); !errors.Is(err, ErrNotFound) {
		t.Fatal("a file readable before the outcome", err)
	}
	done := answer(op, "here is the report")
	done.Files = []string{r.FileID}
	if _, err = il.tr.CompleteInvocationFromVM(t.Context(), vm, "done", done); err != nil {
		t.Fatal(err)
	}
	if got, err := il.tr.CompleteInvocationFromVM(t.Context(), vm, "done", done); err != nil || !got.Replayed {
		t.Fatal("completion replay", got, err)
	}
	files, err := il.c.InvocationFiles(t.Context(), alice, op)
	sum := sha256.Sum256(data)
	if err != nil || len(files) != 1 || files[0].ID != r.FileID || files[0].Name != "Rapport final.pdf" || files[0].Size != int64(len(data)) ||
		files[0].SHA256 != hex.EncodeToString(sum[:]) || files[0].MediaType != "application/pdf" || files[0].OperationID != op ||
		time.Until(files[0].ExpiresAt) < ProducedFileRetention-time.Hour {
		t.Fatal("listed files", files, err)
	}
	if got, err := il.readProduced(t, alice, r.FileID); err != nil || !bytes.Equal(got, data) {
		t.Fatal("whole read", len(got), err)
	}
	// Ranges: http.ServeContent seeks and reads a part only.
	reader, err := il.c.OpenProducedFile(t.Context(), alice, r.FileID)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	req := httptest.NewRequest("GET", "/download", nil)
	from := wire.ProducedSegmentBytes - 10
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", from, from+29))
	w := httptest.NewRecorder()
	http.ServeContent(w, req, reader.File().Name, time.Time{}, reader)
	if w.Code != http.StatusPartialContent || !bytes.Equal(w.Body.Bytes(), data[from:from+30]) {
		t.Fatal("range across two segments", w.Code, w.Body.Len())
	}
	// A segment moved to another position does not open.
	if _, err = il.s.pool.Exec(t.Context(), `UPDATE produced_file_segments SET ciphertext=(SELECT ciphertext FROM produced_file_segments
        WHERE file_id=$1 AND idx=0) WHERE file_id=$1 AND idx=1`, r.FileID); err != nil {
		t.Fatal(err)
	}
	if _, err = il.readProduced(t, alice, r.FileID); !errors.Is(err, ErrTransitPayload) {
		t.Fatal("a moved segment was read", err)
	}
}

// A file whose bytes changed while they were sent is refused at its last
// segment and kept nowhere.
func TestProducedFileWhoseDigestDiffersIsRefused(t *testing.T) {
	il := newInvocationLab(t)
	alice := il.invoker(t, "alice")
	vm := il.vm(t)
	op := il.working(t, alice, "w")
	data := randomBytes(t, wire.ProducedSegmentBytes+5)
	decl := producedDecl(op, 0, "a.bin", data)
	changed := bytes.Clone(data)
	changed[len(changed)-1] ^= 1
	r, err := il.tr.DeclareProducedFileFromVM(t.Context(), vm, decl)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = il.tr.WriteProducedSegmentFromVM(t.Context(), vm, producedSegment(r.FileID, 0, changed)); err != nil {
		t.Fatal(err)
	}
	if _, err = il.tr.WriteProducedSegmentFromVM(t.Context(), vm, producedSegment(r.FileID, 1, changed)); !errors.Is(err, ErrConflict) {
		t.Fatal("a changed file was stored", err)
	}
	if il.count(t, "SELECT count(*) FROM produced_files WHERE id=$1 AND status='purged'", r.FileID) != 1 {
		t.Fatal("a refused file is still live")
	}
	if _, err = il.tr.DeclareProducedFileFromVM(t.Context(), vm, decl); !errors.Is(err, ErrConflict) {
		t.Fatal("a refused file declared again", err)
	}
	done := answer(op, "x")
	done.Files = []string{r.FileID}
	if _, err = il.tr.CompleteInvocationFromVM(t.Context(), vm, "done", done); !errors.Is(err, ErrInput) {
		t.Fatal("an outcome named a refused file", err)
	}
}

// Files are sent only by the invocation's agent, from its current boot, while
// the invocation works; the outcome settles them all.
func TestProducedFilesBelongToTheWorkingInvocation(t *testing.T) {
	il := newInvocationLab(t)
	alice := il.invoker(t, "alice")
	vm := il.vm(t)
	data := []byte("hello")
	queued, _, err := il.create(t, alice, "queued", "not yet")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = il.tr.DeclareProducedFileFromVM(t.Context(), vm, producedDecl(queued.ID, 0, "a.txt", data)); !errors.Is(err, ErrTransition) {
		t.Fatal("a file for an invocation not working", err)
	}
	il.ackWorking(t, queued.ID)
	op := queued.ID
	stale := vm
	stale.Generation++
	if _, err = il.tr.DeclareProducedFileFromVM(t.Context(), stale, producedDecl(op, 0, "a.txt", data)); !errors.Is(err, ErrPlacement) {
		t.Fatal("a stale boot declared a file", err)
	}
	if _, err = il.tr.DeclareProducedFileFromVM(t.Context(), vm, producedDecl("op-unknown", 0, "a.txt", data)); !errors.Is(err, ErrNotFound) {
		t.Fatal("unknown invocation", err)
	}
	named := il.sendProduced(t, vm, producedDecl(op, 0, "named.txt", data), data)
	unnamed := il.sendProduced(t, vm, producedDecl(op, 1, "unnamed.txt", data), data)
	partial, err := il.tr.DeclareProducedFileFromVM(t.Context(), vm, producedDecl(op, 2, "partial.bin", make([]byte, wire.ProducedSegmentBytes+1)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = il.tr.WriteProducedSegmentFromVM(t.Context(), stale, producedSegment(partial.FileID, 0, make([]byte, wire.ProducedSegmentBytes+1))); !errors.Is(err, ErrPlacement) {
		t.Fatal("a stale boot sent a segment", err)
	}
	for name, files := range map[string][]string{"unfinished": {named.FileID, partial.FileID}, "unknown": {"file_00000000000000000000000000000000"}} {
		done := answer(op, "x")
		done.Files = files
		if _, err = il.tr.CompleteInvocationFromVM(t.Context(), vm, "bad-"+name, done); !errors.Is(err, ErrInput) {
			t.Fatal("an outcome named a file it cannot return", name, err)
		}
	}
	done := answer(op, "one file")
	done.Files = []string{named.FileID}
	if _, err = il.tr.CompleteInvocationFromVM(t.Context(), vm, "done", done); err != nil {
		t.Fatal(err)
	}
	if il.count(t, "SELECT count(*) FROM produced_files WHERE operation_id=$1 AND status='purged'", op) != 2 ||
		il.count(t, "SELECT count(*) FROM produced_files WHERE id=$1 AND status='ready'", named.FileID) != 1 {
		t.Fatal("the outcome did not settle the files", unnamed.FileID)
	}
	if _, err = il.tr.DeclareProducedFileFromVM(t.Context(), vm, producedDecl(op, 3, "late.txt", data)); !errors.Is(err, ErrTransition) {
		t.Fatal("a file after the outcome", err)
	}
	if _, err = il.tr.WriteProducedSegmentFromVM(t.Context(), vm, producedSegment(partial.FileID, 1, make([]byte, wire.ProducedSegmentBytes+1))); !errors.Is(err, ErrTransition) {
		t.Fatal("a segment after the outcome", err)
	}
	// A failed outcome returns nothing.
	failed := il.working(t, alice, "failing")
	lost := il.sendProduced(t, vm, producedDecl(failed, 0, "lost.txt", data), data)
	if _, err = il.tr.CompleteInvocationFromVM(t.Context(), vm, "fail", wire.InvocationCompletion{OperationID: failed, Outcome: "failed"}); err != nil {
		t.Fatal(err)
	}
	if il.count(t, "SELECT count(*) FROM produced_files WHERE id=$1 AND status='purged'", lost.FileID) != 1 {
		t.Fatal("a failed outcome kept its file")
	}
}

func TestProducedFilesRespectTheLimitsAndTheQuota(t *testing.T) {
	il := newInvocationLab(t)
	alice := il.invoker(t, "alice")
	vm := il.vm(t)
	op := il.working(t, alice, "w")
	big := wire.ProducedFile{OperationID: op, Name: "big.bin", Size: wire.MaxProducedFileBytes, SHA256: hex.EncodeToString(make([]byte, 32))}
	for i := 0; i < 2; i++ {
		big.Position = i
		if _, err := il.tr.DeclareProducedFileFromVM(t.Context(), vm, big); err != nil {
			t.Fatal("a 1 GiB declaration refused", i, err)
		}
	}
	big.Position = 2
	if _, err := il.tr.DeclareProducedFileFromVM(t.Context(), vm, big); !errors.Is(err, ErrInput) {
		t.Fatal("more than 2 GiB for one invocation", err)
	}
	// The organization's storage: its declared sizes, purged files aside.
	second := il.working(t, alice, "w2")
	if _, err := il.s.pool.Exec(t.Context(), `INSERT INTO queue_limits(tenant_id,max_pending_per_agent,max_pending_tenant,updated_by,max_produced_file_bytes)
        VALUES($1,100,1000,$2,$3)`, alice.TenantID, alice.ID, int64(wire.MaxProducedBytes)+(4<<20)); err != nil {
		t.Fatal(err)
	}
	small := producedDecl(second, 0, "small.bin", make([]byte, 3<<20))
	if _, err := il.tr.DeclareProducedFileFromVM(t.Context(), vm, small); err != nil {
		t.Fatal(err)
	}
	small.Position = 1
	if _, err := il.tr.DeclareProducedFileFromVM(t.Context(), vm, small); !errors.Is(err, ErrStorageQuota) {
		t.Fatal("the organization's storage was exceeded", err)
	}
	// The first invocation ends without them: once a purge pass erased
	// them, its files no longer count.
	if _, err := il.tr.CompleteInvocationFromVM(t.Context(), vm, "done", answer(op, "none")); err != nil {
		t.Fatal(err)
	}
	if _, err := il.s.PurgeProducedFiles(t.Context(), nil, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := il.tr.DeclareProducedFileFromVM(t.Context(), vm, small); err != nil {
		t.Fatal("purged files still count", err)
	}
}

// Only the invocation's requester reads its files, while they hold
// read_content on the agent: the result's rule (D-02).
func TestProducedFilesAreReadOnlyByTheRequester(t *testing.T) {
	il := newInvocationLab(t)
	m, alice := il.person(t, "alice")
	grant := assign(t, il.tenantLab, il.owner, il.agent, CreateAssignmentInput{PrincipalID: m.PrincipalID,
		Permissions: []string{"read_metadata", "invoke", "read_content"}}, "assign-alice")
	bob := il.invoker(t, "bob")
	vm := il.vm(t)
	op := il.working(t, alice, "w")
	data := randomBytes(t, 3*wire.ProducedSegmentBytes)
	r := il.sendProduced(t, vm, producedDecl(op, 0, "secret.csv", data), data)
	done := answer(op, "done")
	done.Files = []string{r.FileID}
	if _, err := il.tr.CompleteInvocationFromVM(t.Context(), vm, "done", done); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]Principal{"another member": bob, "the owner": il.owner} {
		if _, err := il.c.InvocationFiles(t.Context(), p, op); !errors.Is(err, ErrNotFound) {
			t.Fatal(name, "listed the files", err)
		}
		if _, err := il.c.OpenProducedFile(t.Context(), p, r.FileID); !errors.Is(err, ErrNotFound) {
			t.Fatal(name, "opened the file", err)
		}
	}
	reader, err := il.c.OpenProducedFile(t.Context(), alice, r.FileID)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	first := make([]byte, 10)
	if _, err = io.ReadFull(reader, first); err != nil || !bytes.Equal(first, data[:10]) {
		t.Fatal(err)
	}
	// read_content withdrawn: the next listing, opening, and the open reader's
	// next check refuse.
	if _, err = il.a.ReplaceAgentAssignment(t.Context(), il.owner, il.agent, grant.ID, "narrow", []string{"read_metadata", "invoke"}); err != nil {
		t.Fatal(err)
	}
	if _, err = il.c.InvocationFiles(t.Context(), alice, op); !errors.Is(err, ErrNotFound) {
		t.Fatal("listed without read_content", err)
	}
	if _, err = il.c.OpenProducedFile(t.Context(), alice, r.FileID); !errors.Is(err, ErrNotFound) {
		t.Fatal("opened without read_content", err)
	}
	if _, err = reader.Seek(int64(2*wire.ProducedSegmentBytes), io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if _, err = reader.Read(first); !errors.Is(err, ErrNotFound) {
		t.Fatal("an open reader read on after read_content was withdrawn", err)
	}
}

// Files go at their expiry, with their invocation's end without them, and
// with their agent; their segments are erased in bounded passes, and their
// rows with the invocation's record.
func TestProducedFilesArePurgedAndErased(t *testing.T) {
	serviceRoles(t)
	il := newInvocationLab(t)
	worker := roleStore(t, il.s, "agentcapsule_worker")
	alice := il.invoker(t, "alice")
	vm := il.vm(t)
	data := randomBytes(t, wire.ProducedSegmentBytes+1)
	returned := il.working(t, alice, "returned")
	kept := il.sendProduced(t, vm, producedDecl(returned, 0, "kept.bin", data), data)
	done := answer(returned, "done")
	done.Files = []string{kept.FileID}
	if _, err := il.tr.CompleteInvocationFromVM(t.Context(), vm, "done", done); err != nil {
		t.Fatal(err)
	}
	slow, err := il.c.CreateInvocation(t.Context(), alice, il.agent, "slow", InvocationInput{OwnerInstruction: privateInstruction("slow"), WorkTimeoutSeconds: 120})
	if err != nil {
		t.Fatal(err)
	}
	expired := decodeInvocation(t, slow).ID
	il.ackWorking(t, expired)
	stranded := il.sendProduced(t, vm, producedDecl(expired, 0, "stranded.bin", data), data)
	if n, err := worker.PurgeProducedFiles(t.Context(), nil, 100); err != nil || n != 0 {
		t.Fatal("a purge before anything is due", n, err)
	}
	later := time.Now().Add(3 * time.Minute)
	if n, err := il.s.ExpireWorkingInvocations(t.Context(), &later, 10); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if n, err := worker.PurgeProducedFiles(t.Context(), nil, 100); err != nil || n != 1 {
		t.Fatal("a stored file of an expired invocation stayed", n, err)
	}
	if il.count(t, "SELECT count(*) FROM produced_file_segments WHERE file_id=$1", stranded.FileID) != 0 ||
		il.count(t, "SELECT count(*) FROM produced_files WHERE id=$1 AND erased", stranded.FileID) != 1 {
		t.Fatal("a purged file's segments stayed")
	}
	expiry := time.Now().Add(ProducedFileRetention + time.Hour)
	if n, err := worker.PurgeProducedFiles(t.Context(), &expiry, 100); err != nil || n != 1 {
		t.Fatal("an expired file stayed", n, err)
	}
	if files, err := il.c.InvocationFiles(t.Context(), alice, returned); err != nil || len(files) != 0 {
		t.Fatal("a purged file listed", files, err)
	}
	// The key of a live file stays in the configuration until it is purged.
	again := il.working(t, alice, "again")
	live := il.sendProduced(t, vm, producedDecl(again, 0, "live.bin", data), data)
	rotated, err := NewTransit(il.s, "v2", map[string][]byte{"v2": bytes.Repeat([]byte{0x74}, 32)}, 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err = rotated.ActivateKeys(t.Context()); !errors.Is(err, ErrTransitKey) {
		t.Fatal("a rotation dropped the key of a live produced file", err)
	}
	usage, err := il.s.TransitKeyUsage(t.Context())
	if err != nil || len(usage) != 1 || usage[0].ProducedFiles != 1 || usage[0].Undated < 1 {
		t.Fatal("key usage", usage, err)
	}
	// Deleting the agent makes its files unreadable in the same commit.
	if _, err = il.c.Delete(t.Context(), il.owner, il.agent, "delete"); err != nil {
		t.Fatal(err)
	}
	if il.count(t, "SELECT count(*) FROM produced_files WHERE id=$1 AND status='purged'", live.FileID) != 1 {
		t.Fatal("a deleted agent's file stayed live")
	}
	if _, err = worker.PurgeProducedFiles(t.Context(), nil, 100); err != nil {
		t.Fatal(err)
	}
	if il.count(t, "SELECT count(*) FROM produced_file_segments") != 0 {
		t.Fatal("segments left after the purges")
	}
}

// One purge pass erases a bounded number of segments; the next ones go on.
func TestProducedSegmentsAreErasedInBoundedPasses(t *testing.T) {
	il := newInvocationLab(t)
	alice := il.invoker(t, "alice")
	vm := il.vm(t)
	op := il.working(t, alice, "w")
	r, err := il.tr.DeclareProducedFileFromVM(t.Context(), vm, wire.ProducedFile{OperationID: op, Name: "big.bin",
		Size: int64(producedEraseSegments+10) * wire.ProducedSegmentBytes, SHA256: hex.EncodeToString(make([]byte, 32))})
	if err != nil {
		t.Fatal(err)
	}
	// Segments are written directly: their content does not matter here.
	if _, err = il.s.pool.Exec(t.Context(), `INSERT INTO produced_file_segments(file_id,idx,ciphertext)
        SELECT $1,g,'\x00'::bytea FROM generate_series(0,$2::int-1) g`, r.FileID, producedEraseSegments+10); err != nil {
		t.Fatal(err)
	}
	if _, err = il.tr.CompleteInvocationFromVM(t.Context(), vm, "done", answer(op, "none")); err != nil {
		t.Fatal(err)
	}
	if _, err = il.s.PurgeProducedFiles(t.Context(), nil, 10); err != nil {
		t.Fatal(err)
	}
	if n := il.count(t, "SELECT count(*) FROM produced_file_segments WHERE file_id=$1", r.FileID); n != 10 {
		t.Fatal("one pass erased", producedEraseSegments+10-n)
	}
	if _, err = il.s.PurgeProducedFiles(t.Context(), nil, 10); err != nil {
		t.Fatal(err)
	}
	if il.count(t, "SELECT count(*) FROM produced_files WHERE id=$1 AND erased", r.FileID) != 1 {
		t.Fatal("not erased after the second pass")
	}
	// The record of a finished invocation goes with its erased files.
	if _, err = il.s.pool.Exec(t.Context(), `UPDATE transit_payloads SET ciphertext=NULL,purged_at=clock_timestamp()
        WHERE id IN (SELECT input_payload_id FROM owner_instructions WHERE operation_id=$1
            UNION SELECT result_payload_id FROM owner_instructions WHERE operation_id=$1)`, op); err != nil {
		t.Fatal(err)
	}
	if n, err := il.s.PurgeFinished(t.Context(), "local", pastRetention(), MinFinishedRetention, 100); err != nil || n.Invocations != 1 {
		t.Fatal("the finished invocation stayed", n, err)
	}
	if il.count(t, "SELECT count(*) FROM produced_files WHERE operation_id=$1", op) != 0 {
		t.Fatal("a produced file's row outlived its invocation")
	}
}

func TestProducedMediaTypesComeFromTheTable(t *testing.T) {
	for name, want := range map[string]string{
		"deck.PPTX": "application/vnd.openxmlformats-officedocument.presentationml.presentation", "a.pdf": "application/pdf",
		"clip.mp4": "video/mp4", "notes": "application/octet-stream", "x.unknown": "application/octet-stream", "page.html": "text/html",
		".bashrc": "application/octet-stream",
	} {
		if got := ProducedMediaType(name); got != want {
			t.Error(name, got)
		}
		if !wire.ValidAttachmentType(ProducedMediaType(name)) {
			t.Error("not a valid media type", name)
		}
	}
	for _, typ := range producedMediaTypes {
		if !wire.ValidAttachmentType(typ) {
			t.Error("table entry", typ)
		}
	}
	if ServedMediaType("text/html") != "application/octet-stream" || ServedMediaType("image/svg+xml") != "application/octet-stream" ||
		ServedMediaType("application/pdf") != "application/pdf" {
		t.Fatal("active content served as itself")
	}
}
