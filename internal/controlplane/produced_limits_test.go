package controlplane

import (
	"errors"
	"testing"
)

// The organization's produced file storage is one of its queue limits, read
// and set like max_attachment_bytes, and the declarations count against it.
func TestProducedFileLimitIsAQueueLimit(t *testing.T) {
	il := newInvocationLab(t)
	alice := il.invoker(t, "alice")
	vm := il.vm(t)
	status, err := il.a.QueueStatus(t.Context(), il.owner)
	if err != nil || status.Limits.MaxProducedFileBytes != 10<<30 {
		t.Fatal("default", status.Limits, err)
	}
	for _, bad := range []int64{-1, 1<<20 - 1, 1<<40 + 1} {
		in := QueueLimits{MaxPendingPerAgent: 10, MaxPendingTenant: 10, MaxProducedFileBytes: bad}
		if _, err = il.a.SetQueueLimits(t.Context(), il.owner, "bad", in); !errors.Is(err, ErrInput) {
			t.Fatal("accepted", bad, err)
		}
	}
	if _, err = il.a.SetQueueLimits(t.Context(), alice, "member", QueueLimits{MaxPendingPerAgent: 10, MaxPendingTenant: 10, MaxProducedFileBytes: 4 << 20}); !errors.Is(err, ErrForbidden) {
		t.Fatal("a member set the limit", err)
	}
	// 0 keeps the default, as for the other limits.
	if _, err = il.a.SetQueueLimits(t.Context(), il.owner, "default", QueueLimits{MaxPendingPerAgent: 10, MaxPendingTenant: 10}); err != nil {
		t.Fatal(err)
	}
	if status, err = il.a.QueueStatus(t.Context(), il.owner); err != nil || status.Limits.MaxProducedFileBytes != 10<<30 || status.Limits.Default {
		t.Fatal("0 did not keep the default", status.Limits, err)
	}
	if _, err = il.a.SetQueueLimits(t.Context(), il.owner, "small", QueueLimits{MaxPendingPerAgent: 10, MaxPendingTenant: 10, MaxProducedFileBytes: 4 << 20}); err != nil {
		t.Fatal(err)
	}
	if status, err = il.a.QueueStatus(t.Context(), il.owner); err != nil || status.Limits.MaxProducedFileBytes != 4<<20 || status.Limits.MaxAttachmentBytes != 512<<20 {
		t.Fatal("limits", status.Limits, err)
	}
	op := il.working(t, alice, "w")
	decl := producedDecl(op, 0, "a.bin", make([]byte, 3<<20))
	if _, err = il.tr.DeclareProducedFileFromVM(t.Context(), vm, decl); err != nil {
		t.Fatal(err)
	}
	decl.Position = 1
	if _, err = il.tr.DeclareProducedFileFromVM(t.Context(), vm, decl); !errors.Is(err, ErrStorageQuota) {
		t.Fatal("the organization's limit did not hold", err)
	}
}
