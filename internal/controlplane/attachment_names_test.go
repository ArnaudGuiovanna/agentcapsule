package controlplane

import (
	"errors"
	"testing"
)

// A new attachment's name follows the rule of a file a person will see
// (wire.ValidFileName): no character that changes how the name shows, no
// trailing dot or space, no Windows device name. Both the upload and its
// admission check refuse it before any storage.
func TestNewAttachmentNamesRefuseDeceptiveCharacters(t *testing.T) {
	il := newInvocationLab(t)
	alice := il.invoker(t, "alice")
	body := []byte("hello")
	for _, name := range []string{"invoice‮fdp.exe", "a​b.txt", "report.pdf ", "x\u0085y.txt", "notes.", "notes ", "CON", "lpt1.txt"} {
		if _, _, err := il.upload(t, alice, "bad", name, body, 0); !errors.Is(err, ErrInput) {
			t.Fatalf("upload of %q: %v", name, err)
		}
		if err := il.c.CheckAttachmentUpload(t.Context(), alice, il.agent, "bad", AttachmentUpload{Name: name, MediaType: "text/plain"}, int64(len(body))); !errors.Is(err, ErrInput) {
			t.Fatalf("admission of %q: %v", name, err)
		}
	}
	if il.count(t, "SELECT count(*) FROM attachments") != 0 {
		t.Fatal("a refused name left a row")
	}
	if _, _, err := il.upload(t, alice, "good", "Rapport été 2026.pdf", body, 0); err != nil {
		t.Fatal(err)
	}
}
