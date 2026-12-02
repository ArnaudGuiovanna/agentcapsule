package controlplane

import (
	"errors"
	"testing"
)

// Review R1 #5: a purged file's segments stay on the host's disk until a
// purge pass erases them, a bounded number at a time. Until then the file
// still counts against its organization's storage, so that churn cannot
// hold more than the quota on the host.
func TestPurgedFilesCountAgainstTheQuotaUntilErased(t *testing.T) {
	il := newInvocationLab(t)
	alice := il.invoker(t, "alice")
	vm := il.vm(t)
	if _, err := il.s.pool.Exec(t.Context(), `INSERT INTO queue_limits(tenant_id,max_pending_per_agent,max_pending_tenant,updated_by,max_produced_file_bytes)
        VALUES($1,100,1000,$2,$3)`, alice.TenantID, alice.ID, int64(4<<20)); err != nil {
		t.Fatal(err)
	}
	first := il.working(t, alice, "w1")
	decl := producedDecl(first, 0, "a.bin", make([]byte, 3<<20))
	r, err := il.tr.DeclareProducedFileFromVM(t.Context(), vm, decl)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err = il.tr.WriteProducedSegmentFromVM(t.Context(), vm, producedSegment(r.FileID, i, make([]byte, 3<<20))); err != nil {
			t.Fatal(err)
		}
	}
	// The invocation ends without naming the file: it is purged at once,
	// its segments not yet erased.
	if _, err = il.tr.CompleteInvocationFromVM(t.Context(), vm, "done", answer(first, "none")); err != nil {
		t.Fatal(err)
	}
	if il.count(t, "SELECT count(*) FROM produced_files WHERE id=$1 AND status='purged' AND NOT erased", r.FileID) != 1 ||
		il.count(t, "SELECT count(*) FROM produced_file_segments WHERE file_id=$1", r.FileID) != 3 {
		t.Fatal("the file is not purged with its segments kept")
	}
	second := il.working(t, alice, "w2")
	again := producedDecl(second, 0, "b.bin", make([]byte, 3<<20))
	if _, err = il.tr.DeclareProducedFileFromVM(t.Context(), vm, again); !errors.Is(err, ErrStorageQuota) {
		t.Fatal("a purged file's unerased segments did not count", err)
	}
	// Once a pass erased them, the storage is free again.
	if _, err = il.s.PurgeProducedFiles(t.Context(), nil, 10); err != nil {
		t.Fatal(err)
	}
	if il.count(t, "SELECT count(*) FROM produced_files WHERE id=$1 AND erased", r.FileID) != 1 {
		t.Fatal("not erased")
	}
	if _, err = il.tr.DeclareProducedFileFromVM(t.Context(), vm, again); err != nil {
		t.Fatal("erased files still count", err)
	}
}
