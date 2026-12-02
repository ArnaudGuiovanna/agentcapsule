//go:build linux

package agentadapter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/harnessstore"
)

// producing is a platform that stores returned files in memory, as the host
// does: in order, a stored segment acknowledged again, the digest checked at
// the last one.
type producing struct {
	*platform
	files    map[string]*producedCopy
	declared int
	writes   map[string][]int // segment indexes received per file, replays included
	// loseAnswer stores a segment of that index but answers unavailable, once.
	loseAnswer int
	// code refuses every declaration of a file named refuseName.
	refuseName, refuseCode string
	// onDeclare runs before a declaration is answered.
	onDeclare func(capsuleprotocol.ProducedFile)
	// stop makes the declarations and segments fail with a transport error.
	stop bool
}

type producedCopy struct {
	decl capsuleprotocol.ProducedFile
	data []byte
	n    int
}

func newProducing() *producing {
	return &producing{platform: &platform{}, files: map[string]*producedCopy{}, writes: map[string][]int{}, loseAnswer: -1}
}

func (p *producing) receipt(id string, f *producedCopy) capsuleprotocol.ProducedReceipt {
	total := capsuleprotocol.ProducedSegments(f.decl.Size)
	state := capsuleprotocol.ProducedUploading
	if f.n == total {
		state = capsuleprotocol.ProducedStored
	}
	return capsuleprotocol.ProducedReceipt{FileID: id, Segments: total, Received: f.n, State: state}
}

func (p *producing) DeclareProducedFile(_ context.Context, in capsuleprotocol.ProducedFile) (capsuleprotocol.ProducedReceipt, error) {
	if p.onDeclare != nil {
		p.onDeclare(in)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stop {
		return capsuleprotocol.ProducedReceipt{}, capsuleprotocol.ErrTransport
	}
	if err := in.Validate(); err != nil {
		return capsuleprotocol.ProducedReceipt{}, &capsuleprotocol.PlatformError{Code: "invalid"}
	}
	if in.Name == p.refuseName {
		return capsuleprotocol.ProducedReceipt{}, &capsuleprotocol.PlatformError{Code: p.refuseCode}
	}
	p.declared++
	id := fmt.Sprintf("file_%032x", sha256.Sum256([]byte(in.OperationID+"/"+fmt.Sprint(in.Position))))[:37]
	f, ok := p.files[id]
	if !ok {
		f = &producedCopy{decl: in}
		p.files[id] = f
	} else if f.decl != in {
		return capsuleprotocol.ProducedReceipt{}, &capsuleprotocol.PlatformError{Code: "conflict"}
	}
	return p.receipt(id, f), nil
}

func (p *producing) WriteProducedSegment(_ context.Context, in capsuleprotocol.ProducedSegment) (capsuleprotocol.ProducedReceipt, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stop {
		return capsuleprotocol.ProducedReceipt{}, capsuleprotocol.ErrTransport
	}
	f, ok := p.files[in.FileID]
	if !ok || in.Validate() != nil || in.Index > f.n {
		return capsuleprotocol.ProducedReceipt{}, &capsuleprotocol.PlatformError{Code: "invalid"}
	}
	p.writes[in.FileID] = append(p.writes[in.FileID], in.Index)
	if in.Index == f.n {
		f.data = append(f.data, in.Data...)
		f.n++
		if f.n == capsuleprotocol.ProducedSegments(f.decl.Size) {
			sum := sha256.Sum256(f.data)
			if hex.EncodeToString(sum[:]) != f.decl.SHA256 {
				f.n = -1 << 20
				return capsuleprotocol.ProducedReceipt{}, &capsuleprotocol.PlatformError{Code: "conflict"}
			}
		}
		if in.Index == p.loseAnswer {
			p.loseAnswer = -1
			return capsuleprotocol.ProducedReceipt{}, capsuleprotocol.ErrTransport
		}
	}
	return p.receipt(in.FileID, f), nil
}

func (p *producing) stored(name string) []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, f := range p.files {
		if f.decl.Name == name && f.n == capsuleprotocol.ProducedSegments(f.decl.Size) {
			return f.data
		}
	}
	return nil
}

func newProducingLab(t *testing.T, p *producing, run Runner) *lab {
	t.Helper()
	l := &lab{t: t, p: p.platform, home: t.TempDir()}
	s, err := harnessstore.Open(t.Context(), filepath.Join(t.TempDir(), "adapter.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	l.store = s
	if l.engine, err = New("a", l.home, s, p, run); err != nil {
		t.Fatal(err)
	}
	return l
}

// writing is a runner that leaves files in its outputs directory.
func writing(t *testing.T, seen *[]Job, files map[string][]byte, extra func(dir string)) Runner {
	return func(_ context.Context, j Job) Output {
		*seen = append(*seen, j)
		if j.Outputs == "" {
			return Output{Completed: true, Text: "no directory"}
		}
		if entries, err := os.ReadDir(j.Outputs); err != nil || len(entries) != 0 {
			t.Error("the outputs directory is not new and empty", err, len(entries))
		}
		for name, data := range files {
			if err := os.WriteFile(filepath.Join(j.Outputs, name), data, 0o600); err != nil {
				t.Error(err)
			}
		}
		if extra != nil {
			extra(j.Outputs)
		}
		return Output{Completed: true, Text: "made the files"}
	}
}

func TestOutputsAreCollectedByTheRulesAndReturned(t *testing.T) {
	p := newProducing()
	report := bytes.Repeat([]byte("report-"), (2*capsuleprotocol.ProducedSegmentBytes+10)/7)
	var seen []Job
	l := newProducingLab(t, p, writing(t, &seen, map[string][]byte{
		"Rapport été.pdf":    report,
		".~lock.report.odt#": []byte("lock"),
		"empty.txt":          nil,
		"bad\x01name.txt":    []byte("x"),
		"bad\xffname.txt":    []byte("x"),
		"z-notes.md":         []byte("# notes\n"),
	}, func(dir string) {
		_ = os.Symlink(filepath.Join(dir, "z-notes.md"), filepath.Join(dir, "link.md"))
		_ = os.MkdirAll(filepath.Join(dir, "site", "css"), 0o700)
		_ = syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o600)
	}))
	l.deliver(invocation(t, "e1", "make a report"))
	l.drain()
	if len(seen) != 1 || seen[0].Outputs != filepath.Join(l.home, ".agentcapsule", "outputs", "op-e1") {
		t.Fatal("outputs directory", seen)
	}
	if len(p.completions) != 1 {
		t.Fatal("completions", p.completions)
	}
	done := p.completions[0]
	if done.Outcome != "completed" || len(done.Files) != 2 || done.Content[0].Text != "made the files" {
		t.Fatal("outcome", done)
	}
	if !bytes.Equal(p.stored("Rapport été.pdf"), report) || string(p.stored("z-notes.md")) != "# notes\n" {
		t.Fatal("the files were not stored whole")
	}
	note := done.Content[len(done.Content)-1].Text
	for _, want := range []string{"Files not returned:", "- bad?name.txt: a name the platform does not accept", "- empty.txt: empty",
		"- link.md: not a regular file", "- pipe: not a regular file", "- site: a folder (archive it to return it)"} {
		if !strings.Contains(note, want) {
			t.Fatal("the answer does not say", want, note)
		}
	}
	if strings.Contains(note, "lock") || strings.Contains(note, "Rapport") {
		t.Fatal("the note names a hidden or a returned file", note)
	}
	if _, err := os.Stat(seen[0].Outputs); !os.IsNotExist(err) {
		t.Fatal("the outputs directory outlived its outcome", err)
	}
	// Files go in byte order of their names, at positions 0 and 1.
	var positions []string
	for _, f := range p.files {
		positions = append(positions, fmt.Sprint(f.decl.Position, f.decl.Name))
	}
	slices.Sort(positions)
	if strings.Join(positions, ",") != "0Rapport été.pdf,1z-notes.md" {
		t.Fatal(positions)
	}
}

func TestOutputsBeyondTheLimitsAreReported(t *testing.T) {
	limits := outputLimits
	t.Cleanup(func() { outputLimits = limits })
	outputLimits.file, outputLimits.total, outputLimits.count = 100, 250, 3
	p := newProducing()
	files := map[string][]byte{"a": make([]byte, 100), "b": make([]byte, 101), "c": make([]byte, 100), "d": make([]byte, 60), "e": make([]byte, 1), "f": make([]byte, 1)}
	var seen []Job
	l := newProducingLab(t, p, writing(t, &seen, files, nil))
	l.deliver(invocation(t, "e1", "many"))
	l.drain()
	done := p.completions[0]
	note := done.Content[len(done.Content)-1].Text
	// a, c and e fit (two more would pass 250 bytes or 3 files).
	for _, want := range []string{"- b: larger than 1 GiB", "- d: more than 2 GiB in all", "- f: more than 20 files"} {
		if !strings.Contains(note, want) {
			t.Fatal(want, note)
		}
	}
	if len(done.Files) != 3 {
		t.Fatal(done.Files)
	}
}

// A lost answer, then a stop of the adapter during the upload: the command
// runs once; the files are sent on from where the platform stopped.
func TestOutputsResumeAfterALostAnswerAndARestart(t *testing.T) {
	p := newProducing()
	p.loseAnswer = 1
	data := bytes.Repeat([]byte{7}, 4*capsuleprotocol.ProducedSegmentBytes)
	var seen []Job
	l := newProducingLab(t, p, writing(t, &seen, map[string][]byte{"big.bin": data}, nil))
	l.deliver(invocation(t, "e1", "big"))
	if worked, err := l.engine.Step(t.Context()); !worked || err != nil || len(p.completions) != 0 {
		t.Fatal("the first step should stop at the lost answer", worked, err)
	}
	// The adapter restarts: a new engine on the same store and home.
	engine, err := New("a", l.home, l.store, p, writing(t, &seen, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	l.engine = engine
	if err = engine.sweepOutputs(t.Context()); err != nil {
		t.Fatal(err)
	}
	l.drain()
	if len(seen) != 1 || len(p.completions) != 1 || len(p.completions[0].Files) != 1 || !bytes.Equal(p.stored("big.bin"), data) {
		t.Fatal("not resumed", len(seen), p.completions)
	}
	var id string
	for k := range p.files {
		id = k
	}
	if got := fmt.Sprint(p.writes[id]); got != "[0 1 2 3]" {
		t.Fatal("segments sent again from the start", got)
	}
	if p.declared != 2 {
		t.Fatal("declared", p.declared)
	}
}

func TestOutputsRefusedOrUnsupportedAreReported(t *testing.T) {
	t.Run("quota", func(t *testing.T) {
		p := newProducing()
		p.refuseName, p.refuseCode = "big.bin", "quota_exceeded"
		var seen []Job
		l := newProducingLab(t, p, writing(t, &seen, map[string][]byte{"big.bin": []byte("big"), "small.txt": []byte("small")}, nil))
		l.deliver(invocation(t, "e1", "x"))
		l.drain()
		done := p.completions[0]
		if len(done.Files) != 1 || !strings.Contains(done.Content[1].Text, "- big.bin: the organization's storage for returned files is full") {
			t.Fatal(done)
		}
	})
	t.Run("unsupported", func(t *testing.T) {
		p := newProducing()
		p.refuseName, p.refuseCode = "a.txt", "not_found"
		var seen []Job
		l := newProducingLab(t, p, writing(t, &seen, map[string][]byte{"a.txt": []byte("a"), "b.txt": []byte("b")}, nil))
		l.deliver(invocation(t, "e1", "x"))
		l.drain()
		done := p.completions[0]
		if len(done.Files) != 0 || p.declared != 0 || !strings.Contains(done.Content[1].Text, "- b.txt: this platform does not accept files from agents yet") {
			t.Fatal(done, p.declared)
		}
	})
	t.Run("older platform", func(t *testing.T) {
		var seen []Job
		l := newLab(t, writing(t, &seen, map[string][]byte{"a.txt": []byte("a")}, nil))
		l.deliver(invocation(t, "e1", "x"))
		l.drain()
		done := l.p.completions[0]
		if len(done.Files) != 0 || !strings.Contains(done.Content[1].Text, "- a.txt: this platform does not accept files from agents yet") {
			t.Fatal(done)
		}
	})
	t.Run("changed", func(t *testing.T) {
		p := newProducing()
		var seen []Job
		l := newProducingLab(t, p, writing(t, &seen, map[string][]byte{"a.txt": []byte("first"), "b.txt": []byte("second")}, nil))
		// a.txt changes once it is open; b.txt is gone before it is.
		p.onDeclare = func(f capsuleprotocol.ProducedFile) {
			if f.Name == "a.txt" {
				_ = os.WriteFile(filepath.Join(seen[0].Outputs, "a.txt"), []byte("FIRST"), 0o600)
				_ = os.Remove(filepath.Join(seen[0].Outputs, "b.txt"))
			}
		}
		l.deliver(invocation(t, "e1", "x"))
		l.drain()
		done := p.completions[0]
		if len(done.Files) != 0 || !strings.Contains(done.Content[1].Text, "- a.txt: changed while it was sent\n- b.txt: changed while it was sent") {
			t.Fatal(done)
		}
	})
	t.Run("ended", func(t *testing.T) {
		p := newProducing()
		p.refuseName, p.refuseCode = "a.txt", "transition"
		var seen []Job
		l := newProducingLab(t, p, writing(t, &seen, map[string][]byte{"a.txt": []byte("a")}, nil))
		l.deliver(invocation(t, "e1", "x"))
		l.drain()
		if len(p.completions) != 0 || len(seen) != 1 {
			t.Fatal("an ended invocation was answered", p.completions)
		}
		if _, err := os.Stat(seen[0].Outputs); !os.IsNotExist(err) {
			t.Fatal("the outputs directory outlived its work", err)
		}
	})
}

// A failed run returns nothing; a request from another agent gets no
// directory; an answer that does not fit with the note is posted as text.
func TestOutputsOnlyComeFromASuccessfulInvocation(t *testing.T) {
	p := newProducing()
	var dirs []string
	l := newProducingLab(t, p, func(_ context.Context, j Job) Output {
		dirs = append(dirs, j.Outputs)
		if j.Outputs != "" {
			_ = os.WriteFile(filepath.Join(j.Outputs, "a.txt"), []byte("a"), 0o600)
			_ = os.WriteFile(filepath.Join(j.Outputs, "b.txt"), nil, 0o600)
		}
		if strings.Contains(j.Text, "fail") {
			return Output{Text: "failed"}
		}
		// An answer with a JSON part that fits alone, but not with a note.
		long := strings.Repeat("a", capsuleprotocol.MaxMessageContentBytes-17)
		return Output{Completed: true, Text: long, Content: []capsuleprotocol.ContentPart{{Type: "text", Text: long}, {Type: "json", JSON: capsuleprotocol.JSONValue(`{"n":1}`)}}}
	})
	l.deliver(invocation(t, "e1", "please fail"))
	b, _ := json.Marshal(capsuleprotocol.PeerEvent{Kind: "request", RequestID: "arq_1", SenderAgentID: "b", RecipientAgentID: "a", Sequence: 1,
		Payload: capsuleprotocol.PeerPayload{Content: []capsuleprotocol.TextContent{{Type: "text", Text: "a request"}}}})
	l.deliver(harnessstore.Event{ID: "p1", Subjects: []string{"agent/a", "agent/b", "request/arq_1", "event/p1"}, Body: b})
	l.deliver(invocation(t, "e2", "long"))
	l.drain()
	if len(dirs) != 3 || dirs[0] == "" || dirs[1] != "" || dirs[2] == "" {
		t.Fatal("outputs directories", dirs)
	}
	if p.declared != 1 || len(p.completions) != 2 || p.completions[0].Outcome != "failed" || len(p.completions[0].Files) != 0 {
		t.Fatal("a failed run returned files", p.declared, p.completions)
	}
	if _, err := os.Stat(dirs[0]); !os.IsNotExist(err) {
		t.Fatal("a failed run's directory stayed", err)
	}
	done := p.completions[1]
	if len(done.Files) != 1 || len(done.Content) != 2 || done.Content[0].Type != "text" || !strings.HasSuffix(done.Content[1].Text, "- b.txt: empty") ||
		(capsuleprotocol.OwnerMessage{Content: done.Content}).Validate() != nil {
		t.Fatal("the answer with its note", len(done.Content), done.Files)
	}
}

// A run interrupted by a stop starts again with an empty directory, and the
// directories of work no longer pending are removed at start.
func TestOutputsOfAnInterruptedRunAreNotKept(t *testing.T) {
	p := newProducing()
	ctx, cancel := context.WithCancel(t.Context())
	var dirs []string
	l := newProducingLab(t, p, func(_ context.Context, j Job) Output {
		dirs = append(dirs, j.Outputs)
		entries, _ := os.ReadDir(j.Outputs)
		_ = os.WriteFile(filepath.Join(j.Outputs, fmt.Sprintf("run-%d.txt", len(dirs))), []byte("x"), 0o600)
		if len(entries) != 0 {
			t.Error("a run saw the files of an interrupted one")
		}
		if len(dirs) == 1 {
			cancel()
		}
		return Output{Completed: true, Text: "ok"}
	})
	l.deliver(invocation(t, "e1", "x"))
	if _, err := l.engine.Step(ctx); err == nil {
		t.Fatal("an interrupted run was taken as an outcome")
	}
	l.drain()
	if len(dirs) != 2 || len(p.completions) != 1 || len(p.completions[0].Files) != 1 || string(p.stored("run-2.txt")) != "x" {
		t.Fatal("run again", dirs, p.completions)
	}
	stale := filepath.Join(l.home, ".agentcapsule", "outputs", "op-gone")
	if err := os.MkdirAll(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := l.engine.sweepOutputs(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("a stale outputs directory stayed", err)
	}
}

// The real command runner names the directory in AGENTCAPSULE_OUTPUTS_DIR.
func TestTheCommandSeesItsOutputsDirectory(t *testing.T) {
	cfg, err := ParseConfig([]byte(`{"version":1,"command":["/bin/sh","-c","printf '%s' \"$AGENTCAPSULE_OUTPUTS_DIR\" && printf made > \"$AGENTCAPSULE_OUTPUTS_DIR/made.txt\""],"timeout_seconds":10}`))
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	dir := filepath.Join(home, "out")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	out := CommandRunner(cfg, home)(t.Context(), Job{Kind: "invocation", ID: "op-1", Outputs: dir})
	if !out.Completed || out.Text != dir {
		t.Fatal(out)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "made.txt")); err != nil || string(b) != "made" {
		t.Fatal(string(b), err)
	}
	if out = CommandRunner(cfg, home)(t.Context(), Job{Kind: "request", ID: "arq"}); out.Completed {
		t.Fatal("a job without a directory could write one", out)
	}
}

// An outputs directory the adapter cannot read returns no file, and the
// command does not run again for it.
func TestAnUnreadableOutputsDirectoryIsReportedNotRunAgain(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("root reads any directory: nothing to check")
		return
	}
	p := newProducing()
	runs := 0
	l := newProducingLab(t, p, func(_ context.Context, j Job) Output {
		runs++
		_ = os.WriteFile(filepath.Join(j.Outputs, "a.txt"), []byte("a"), 0o600)
		_ = os.Chmod(j.Outputs, 0)
		return Output{Completed: true, Text: "done"}
	})
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(l.home, ".agentcapsule", "outputs", "op-e1"), 0o700) })
	l.deliver(invocation(t, "e1", "x"))
	l.drain()
	if runs != 1 || len(p.completions) != 1 || len(p.completions[0].Files) != 0 ||
		p.completions[0].Content[1].Text != "Files not returned:\n- outputs directory: unreadable" {
		t.Fatal(runs, p.completions)
	}
}

// A name that hides what the file is (a bidi override, a zero-width or C1
// character, a trailing dot, a device name of Windows) is not returned: the
// answer reports it, with what cannot be seen shown as "?".
func TestOutputsWithDeceptiveNamesAreReported(t *testing.T) {
	p := newProducing()
	var seen []Job
	l := newProducingLab(t, p, writing(t, &seen, map[string][]byte{
		"invoice\u202efdp.exe": []byte("x"),
		"zero\u200bwidth.md":   []byte("x"),
		"csi\u009bname.txt":    []byte("x"),
		"trailing.":            []byte("x"),
		"CON.txt":              []byte("x"),
		"ok.txt":               []byte("ok"),
	}, nil))
	l.deliver(invocation(t, "e1", "x"))
	l.drain()
	done := p.completions[0]
	if len(done.Files) != 1 || string(p.stored("ok.txt")) != "ok" || p.declared != 1 {
		t.Fatal("returned", done.Files, p.declared)
	}
	note := done.Content[len(done.Content)-1].Text
	for _, want := range []string{"- CON.txt: a name the platform does not accept", "- csi?name.txt: a name the platform does not accept",
		"- invoice?fdp.exe: a name the platform does not accept", "- trailing.: a name the platform does not accept",
		"- zero?width.md: a name the platform does not accept"} {
		if !strings.Contains(note, want) {
			t.Fatal("the answer does not say", want, note)
		}
	}
	if strings.ContainsFunc(strings.ReplaceAll(note, "\n", ""), capsuleprotocol.DeceptiveRune) {
		t.Fatalf("the note shows a deceptive character: %q", note)
	}
}

// A FIFO put in place of a recorded file never blocks the adapter: opening
// it does not wait for a writer, and the file is reported as changed.
func TestAFIFOSwappedForAnOutputDoesNotHoldTheAdapter(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "a.bin")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	// Whatever happens, a writer releases a blocked open at the end.
	t.Cleanup(func() {
		if f, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			f.Close()
		}
	})
	opened := make(chan error, 1)
	go func() {
		f, _, err := openRegular(fifo)
		if err == nil {
			f.Close()
		}
		opened <- err
	}()
	select {
	case err := <-opened:
		if err == nil {
			t.Fatal("a FIFO opened as a regular file")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("opening a FIFO waited for a writer")
	}

	p := newProducing()
	p.stop = true
	var seen []Job
	l := newProducingLab(t, p, writing(t, &seen, map[string][]byte{"a.bin": []byte("data"), "b.txt": []byte("b")}, nil))
	l.deliver(invocation(t, "e1", "x"))
	if worked, err := l.engine.Step(t.Context()); !worked || err != nil || len(p.completions) != 0 {
		t.Fatal("the first step should stop at the platform", worked, err)
	}
	swapped := filepath.Join(seen[0].Outputs, "a.bin")
	if err := os.Remove(swapped); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(swapped, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if f, err := os.OpenFile(swapped, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			f.Close()
		}
	})
	p.mu.Lock()
	p.stop = false
	p.mu.Unlock()
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		l.drain()
	}()
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
		if f, err := os.OpenFile(swapped, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			f.Close()
		}
		<-drained
		t.Fatal("the adapter waited on a FIFO")
	}
	done := p.completions[0]
	if len(done.Files) != 1 || !strings.Contains(done.Content[1].Text, "- a.bin: changed while it was sent") {
		t.Fatal(done)
	}
}

// The entries a run leaves that are not returned are recorded within a
// bound: the first names the answer lists, then a count. The records go
// once the work ends.
func TestSkippedOutputsAreBoundedAndForgotten(t *testing.T) {
	p := newProducing()
	p.stop = true
	var seen []Job
	l := newProducingLab(t, p, writing(t, &seen, map[string][]byte{"z.txt": []byte("z")}, func(dir string) {
		for i := range 200 {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("empty-%03d", i)), nil, 0o600); err != nil {
				t.Error(err)
			}
		}
	}))
	rows := func() int {
		var n int
		if err := l.store.Local(t.Context(), []string{"agent/a"}, func(tx harnessstore.SQL) error {
			return tx.QueryRowContext(t.Context(), `SELECT count(*) FROM adapter_files`).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	l.deliver(invocation(t, "e1", "x"))
	if worked, err := l.engine.Step(t.Context()); !worked || err != nil || len(p.completions) != 0 {
		t.Fatal("the first step should stop at the platform", worked, err)
	}
	if n := rows(); n > maxNotedNames+2 {
		t.Fatal("recorded entries", n)
	}
	p.mu.Lock()
	p.stop = false
	p.mu.Unlock()
	l.drain()
	done := p.completions[0]
	note := done.Content[len(done.Content)-1].Text
	if len(done.Files) != 1 || !strings.Contains(note, "- empty-000: empty") || !strings.Contains(note, "- empty-009: empty\n- and 190 more") ||
		strings.Contains(note, "empty-010") {
		t.Fatal(done.Files, note)
	}
	if n := rows(); n != 0 {
		t.Fatal("entries kept after the work ended", n)
	}
}
