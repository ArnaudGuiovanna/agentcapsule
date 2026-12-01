//go:build linux

package controlplane

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/agentadapter"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/harnessstore"
)

// vmPlatform is the host's side of the platform channel for one boot, as the
// worker serves it, on the control plane's transit.
type vmPlatform struct {
	tr *Transit
	vm VMCaller
}

func vmCode(err error) error {
	if err == nil {
		return nil
	}
	code := "unavailable"
	for target, c := range map[error]string{ErrInput: "invalid", ErrNotFound: "not_found", ErrConflict: "conflict", ErrExpired: "expired",
		ErrTransition: "transition", ErrStorageQuota: "quota_exceeded", ErrPlacement: "unauthorized"} {
		if errors.Is(err, target) {
			code = c
		}
	}
	return &capsuleprotocol.PlatformError{Code: code}
}

func (p vmPlatform) Validate(context.Context) error { return nil }
func (p vmPlatform) Submit(context.Context, string, capsuleprotocol.Submission) (capsuleprotocol.PlatformReceipt, error) {
	return capsuleprotocol.PlatformReceipt{}, vmCode(ErrInput)
}
func (p vmPlatform) Reply(context.Context, string, string, capsuleprotocol.Reply) (capsuleprotocol.PlatformReceipt, error) {
	return capsuleprotocol.PlatformReceipt{}, vmCode(ErrInput)
}
func (p vmPlatform) Search(context.Context, []string) ([]string, error) { return nil, nil }
func (p vmPlatform) CompleteInvocation(ctx context.Context, key string, in capsuleprotocol.InvocationCompletion) (capsuleprotocol.CompletionReceipt, error) {
	r, err := p.tr.CompleteInvocationFromVM(ctx, p.vm, key, in)
	return r, vmCode(err)
}
func (p vmPlatform) DeclareProducedFile(ctx context.Context, in capsuleprotocol.ProducedFile) (capsuleprotocol.ProducedReceipt, error) {
	r, err := p.tr.DeclareProducedFileFromVM(ctx, p.vm, in)
	return r, vmCode(err)
}
func (p vmPlatform) WriteProducedSegment(ctx context.Context, in capsuleprotocol.ProducedSegment) (capsuleprotocol.ProducedReceipt, error) {
	r, err := p.tr.WriteProducedSegmentFromVM(ctx, p.vm, in)
	return r, vmCode(err)
}

// From a command that writes files to the stored, decryptable bytes: the
// invocation is delivered to capsule-adapter, which acknowledges it
// "working", runs the command, sends its files over the authenticated
// platform channel to the transit, and posts the outcome naming them; the
// requester then reads them back (ADR 025).
func TestACommandsFilesReachItsRequesterThroughTheAdapter(t *testing.T) {
	il := newInvocationLab(t)
	alice := il.invoker(t, "alice")
	vm := il.vm(t)
	host, guest, err := capsuleprotocol.NewBootCredentials(capsuleprotocol.Identity{Incarnation: 1, AgentID: il.agent, Generation: vm.Generation, VMID: vm.VMID},
		time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := capsuleprotocol.NewPlatformHandler(host.Identity, vmPlatform{il.tr, vm})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() { served <- capsuleprotocol.ServeAuthenticated(ctx, l, *host.Platform, handler) }()
	t.Cleanup(func() { cancel(); <-served })
	channel, err := capsuleprotocol.NewPlatformClient(*guest.Platform, func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", l.Addr().String())
	})
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := agentadapter.ParseConfig([]byte(`{"version":1,"timeout_seconds":60,"command":["/bin/sh","-c",` +
		`"yes 'agentcapsule produced file' | head -c 1300000 > \"$AGENTCAPSULE_OUTPUTS_DIR/data.txt\"; printf chart > \"$AGENTCAPSULE_OUTPUTS_DIR/chart.png\"; mkdir \"$AGENTCAPSULE_OUTPUTS_DIR/site\"; echo made"]}`))
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	store, err := harnessstore.Open(t.Context(), filepath.Join(t.TempDir(), "adapter.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	engine, err := agentadapter.New(il.agent, home, store, channel, agentadapter.CommandRunner(cfg, home))
	if err != nil {
		t.Fatal(err)
	}

	v, _, err := il.create(t, alice, "files", "make the data")
	if err != nil {
		t.Fatal(err)
	}
	var mbx string
	if err = il.s.pool.QueryRow(t.Context(), "SELECT id FROM agent_mailboxes WHERE instruction_id=$1", v.ID).Scan(&mbx); err != nil {
		t.Fatal(err)
	}
	attempt, envelope := claimInstruction(t, il.tr, mbx)
	receipt, err := store.Apply(t.Context(), envelope, func(ctx context.Context, tx harnessstore.SQL) ([]byte, error) {
		return engine.Handle(ctx, envelope, tx)
	})
	if err != nil || !capsuleprotocol.IsWorkingResult(receipt.Result) {
		t.Fatal("not acknowledged working", err)
	}
	if err = il.tr.AcknowledgeInstruction(t.Context(), mbx, attempt.Token, receipt.Result); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(time.Minute); mustGet(t, il, alice, v.ID).State != "completed"; {
		if time.Now().After(deadline) {
			t.Fatal("the adapter did not complete the invocation", mustGet(t, il, alice, v.ID))
		}
		if worked, err := engine.Step(t.Context()); err != nil {
			t.Fatal(err)
		} else if !worked {
			time.Sleep(100 * time.Millisecond)
		}
	}
	result, err := il.c.InstructionResult(t.Context(), alice, v.ID)
	if err != nil || !strings.Contains(string(result), "made") || !strings.Contains(string(result), "- site: a folder (archive it to return it)") {
		t.Fatal("the answer", string(result), err)
	}
	files, err := il.c.InvocationFiles(t.Context(), alice, v.ID)
	if err != nil || len(files) != 2 || files[0].Name != "chart.png" || files[0].MediaType != "image/png" || files[1].Name != "data.txt" {
		t.Fatal("returned files", files, err)
	}
	want := bytes.Repeat([]byte("agentcapsule produced file\n"), 1300000/27+1)[:1300000]
	r, err := il.c.OpenProducedFile(t.Context(), alice, files[1].ID)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("the stored bytes are not the command's", len(got), err)
	}
	if il.count(t, "SELECT count(*) FROM produced_file_segments WHERE file_id=$1", files[1].ID) != 3 {
		t.Fatal("not stored as three segments")
	}
}
