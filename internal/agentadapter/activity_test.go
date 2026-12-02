//go:build linux

package agentadapter

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol/wire"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/harnessstore"
)

// A reader's line keeps the step's form only: no argument, command or
// content crosses, a tool outside the list is "other", and a path outside
// the workspace or on a tool that is not a file tool is dropped.
func TestAStepKeepsItsFormOnly(t *testing.T) {
	for line, want := range map[string]Step{
		`{"call":1,"tool":"write","phase":"start","path":"notes/q3.md","content":"salary: 1"}`:               {Call: 1, Tool: "write", Phase: "start", Path: "notes/q3.md"},
		`{"call":1,"tool":"write","phase":"end","status":"ok","duration_ms":7,"path":"notes/q3.md"}`:         {Call: 1, Tool: "write", Phase: "end", Status: "ok", DurationMS: 7, Path: "notes/q3.md"},
		`{"call":2,"tool":"bash","phase":"start","command":"curl secret","path":"run.sh"}`:                   {Call: 2, Tool: "bash", Phase: "start"},
		`{"call":2,"tool":"bash","phase":"end","status":"weird","duration_ms":-4}`:                           {Call: 2, Tool: "bash", Phase: "end", Status: "error"},
		`{"call":3,"tool":"python_exec","phase":"start","args":{"code":"x"}}`:                                {Call: 3, Tool: "other", Phase: "start"},
		`{"call":4,"tool":"read","phase":"start","path":"/etc/passwd"}`:                                      {Call: 4, Tool: "read", Phase: "start"},
		`{"call":5,"tool":"edit","phase":"start","path":"../outside"}`:                                       {Call: 5, Tool: "edit", Phase: "start"},
		`{"call":6,"tool":"read","phase":"end","status":"ok","duration_ms":999999999999,"path":"a"}`:         {Call: 6, Tool: "read", Phase: "end", Status: "ok", DurationMS: wire.MaxStepDurationMS, Path: "a"},
		`{"call":7,"tool":"agent_ask","phase":"start","path":"q.md","question":"what is the merger price?"}`: {Call: 7, Tool: "agent_ask", Phase: "start"},
	} {
		got, ok := parseStep([]byte(line))
		if !ok || got != want {
			t.Fatalf("%s: %+v %v", line, got, ok)
		}
		encoded, _ := json.Marshal(got)
		for _, secret := range []string{"salary", "curl", "secret", "code", "merger", "passwd"} {
			if strings.Contains(string(encoded), secret) {
				t.Fatal("a step carries", secret, string(encoded))
			}
		}
	}
	for _, bad := range []string{``, `not json`, `{"tool":"read","phase":"start"}`, `{"call":1,"tool":"read","phase":"update"}`,
		`{"call":1,"tool":"read"}`, `{"call":-1,"tool":"read","phase":"start"}`, `{"call":1,"tool":"read","phase":"start","path":"` + strings.Repeat("x", 1100) + `"}`} {
		if s, ok := parseStep([]byte(bad)); ok {
			t.Fatalf("%q: %+v", bad, s)
		}
	}
}

// The reader's descriptor is read line by line: a line too long is dropped
// whole, and a run gives at most maxRunStepLines lines.
func TestStepsAreReadWithinTheirBounds(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"call":1,"tool":"read","phase":"start"}` + "\n")
	b.WriteString(`{"call":2,"tool":"read","phase":"start","path":"` + strings.Repeat("y", 4000) + `"}` + "\n")
	for i := range maxRunStepLines + 10 {
		fmt.Fprintf(&b, `{"call":%d,"tool":"bash","phase":"start"}`+"\n", i+3)
	}
	var got []Step
	scanSteps(strings.NewReader(b.String()), func(s Step) { got = append(got, s) })
	if len(got) != maxRunStepLines || got[0].Call != 1 || got[1].Call != 3 {
		t.Fatal(len(got), got[:2])
	}
}

// The journal compares the workspace before and after: created, modified
// and deleted files, by path, sorted, skipping the adapter's own directory
// and never following a link.
func TestTheJournalComparesTheWorkspace(t *testing.T) {
	root := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("keep.md", "same")
	write("edit.md", "before")
	write("gone/old.txt", "bye")
	write(".agentcapsule/files/x/in.pdf", "attachment")
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	skip := filepath.Join(root, ".agentcapsule")
	before := takeSnapshot(root, skip)
	write("edit.md", "after, longer")
	write("reports/q3/summary.md", "new")
	write(".agentcapsule/files/x/out.pdf", "adapter")
	if err := os.RemoveAll(filepath.Join(root, "gone")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret2.txt"), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	j := compareSnapshots(before, takeSnapshot(root, skip))
	want := []wire.JournalChange{{Change: "modified", Path: "edit.md", SizeBytes: 13}, {Change: "deleted", Path: "gone/old.txt", SizeBytes: 3},
		{Change: "created", Path: "reports/q3/summary.md", SizeBytes: 3}}
	if !slices.Equal(j.Changes, want) || j.Created != 1 || j.Modified != 1 || j.Deleted != 1 || !j.Complete {
		t.Fatalf("%+v", j)
	}
	j.Run, j.Outcome = 1, "completed"
	if err := j.Validate(); err != nil {
		t.Fatal(err)
	}
	// A missing workspace is an empty one.
	if s := takeSnapshot(filepath.Join(root, "missing"), skip); len(s.Files) != 0 || !s.Complete {
		t.Fatal(s)
	}
}

// Past its bounds, the journal counts every change compared, lists the
// first ones, and says it is not complete; a name it cannot carry is
// counted, not listed.
func TestTheJournalStaysWithinItsBounds(t *testing.T) {
	root := t.TempDir()
	before := takeSnapshot(root, "")
	for i := range wire.MaxJournalChanges + 5 {
		if err := os.WriteFile(filepath.Join(root, fmt.Sprintf("f%04d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "bad\nname"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	j := compareSnapshots(before, takeSnapshot(root, ""))
	if j.Created != wire.MaxJournalChanges+6 || len(j.Changes) != wire.MaxJournalChanges || j.Complete || j.Changes[0].Path != "f0000" {
		t.Fatal(j.Created, len(j.Changes), j.Complete)
	}
	j.Run, j.Outcome = 1, "completed"
	if err := j.Validate(); err != nil {
		t.Fatal(err)
	}
	// Snapshots that stopped at their bound compare only what both visited.
	a := workspaceSnapshot{Files: map[string]fileState{"a": {1, 1}, "b/x": {1, 1}}, Last: "b/x"}
	b := workspaceSnapshot{Files: map[string]fileState{"a": {2, 1}, "b/x": {1, 1}, "b/y": {1, 1}, "c": {1, 1}}, Complete: true}
	if j := compareSnapshots(a, b); j.Modified != 1 || j.Created != 0 || j.Complete {
		t.Fatalf("%+v", j)
	}
	for _, c := range []struct {
		a, b string
		want bool
	}{{"a/b", "a.txt", true}, {"a.txt", "a/b", false}, {"a", "a/b", true}, {"a/b", "b", true}} {
		if walkBefore(c.a, c.b) != c.want {
			t.Fatal(c)
		}
	}
}

// activityPlatform is the engine tests' platform with the activity call.
type activityPlatform struct {
	*platform
	mu       sync.Mutex
	activity []capsuleprotocol.RequestActivity
	code     string // a refusal of every activity call
	order    []string
}

func (p *activityPlatform) ReportRequestActivity(_ context.Context, id string, in capsuleprotocol.RequestActivity) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := in.Validate(); err != nil || id != "arq_1" {
		return &capsuleprotocol.PlatformError{Code: "invalid"}
	}
	if p.code != "" {
		p.order = append(p.order, "refused")
		return &capsuleprotocol.PlatformError{Code: p.code}
	}
	p.activity = append(p.activity, in)
	if in.Journal != nil {
		p.order = append(p.order, "journal")
	}
	return nil
}

func (p *activityPlatform) Reply(ctx context.Context, id, key string, in capsuleprotocol.Reply) (capsuleprotocol.PlatformReceipt, error) {
	p.mu.Lock()
	p.order = append(p.order, "reply")
	p.mu.Unlock()
	return p.platform.Reply(ctx, id, key, in)
}

func (p *activityPlatform) steps() []capsuleprotocol.ActivityStep {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []capsuleprotocol.ActivityStep
	for _, a := range p.activity {
		out = append(out, a.Steps...)
	}
	return out
}

func (p *activityPlatform) journals() []capsuleprotocol.WorkJournal {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []capsuleprotocol.WorkJournal
	for _, a := range p.activity {
		if a.Journal != nil {
			out = append(out, *a.Journal)
		}
	}
	return out
}

// activityLab runs requests from another agent with a shell script, whose
// steps descriptor and workspace the adapter reports.
func activityLab(t *testing.T, script string, workspace string) (*Engine, *activityPlatform, *harnessstore.Store, string) {
	t.Helper()
	p := &activityPlatform{platform: &platform{}}
	s, err := harnessstore.Open(t.Context(), filepath.Join(t.TempDir(), "adapter.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	home := t.TempDir()
	cfg := Config{TimeoutSeconds: 30, Command: []string{"/bin/sh", "-c", script}, Workspace: workspace}
	engine, err := New("a", home, s, p, CommandRunner(cfg, home))
	if err != nil {
		t.Fatal(err)
	}
	engine.WatchWorkspace(cfg.WorkspaceDir(home))
	return engine, p, s, home
}

func deliverRequest(t *testing.T, e *Engine, s *harnessstore.Store) {
	t.Helper()
	b, _ := json.Marshal(capsuleprotocol.PeerEvent{Kind: "request", RequestID: "arq_1", SenderAgentID: "b", RecipientAgentID: "a", Sequence: 1,
		Payload: capsuleprotocol.PeerPayload{Content: []capsuleprotocol.TextContent{{Type: "text", Text: "write the summary"}}}})
	ev := harnessstore.Event{ID: "p1", Subjects: []string{"agent/a", "agent/b", "request/arq_1", "event/p1"}, Body: b}
	if _, err := s.Apply(t.Context(), ev, func(ctx context.Context, tx harnessstore.SQL) ([]byte, error) { return e.Handle(ctx, ev, tx) }); err != nil {
		t.Fatal(err)
	}
}

const stepScript = `fd=$AGENTCAPSULE_STEPS_FD
echo '{"call":1,"tool":"write","phase":"start","path":"reports/summary.md","content":"private"}' >&$fd
mkdir -p reports && echo done > reports/summary.md && rm -f old.txt
echo '{"call":1,"tool":"write","phase":"end","status":"ok","duration_ms":3,"path":"reports/summary.md"}' >&$fd
echo '{"call":2,"tool":"bash","phase":"start","command":"rm -f old.txt"}' >&$fd
echo '{"call":2,"tool":"bash","phase":"end","status":"ok","duration_ms":1}' >&$fd
printf 'Summary written.'`

// The recipient's run reports its steps as they come and the journal of its
// workspace before the reply; the reply carries neither.
func TestARequestsRunReportsItsStepsAndJournalBeforeItsReply(t *testing.T) {
	engine, p, s, home := activityLab(t, stepScript, "work")
	if err := os.MkdirAll(filepath.Join(home, "work"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "work", "old.txt"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The command runs in the home: the workspace setting moves only the
	// journal, so the script's files land outside "work" except old.txt.
	engine.workspace = home
	deliverRequest(t, engine, s)
	if _, err := engine.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	steps := p.steps()
	want := []capsuleprotocol.ActivityStep{
		{Run: 1, Seq: 1, Call: 1, Tool: "write", Phase: "start", Path: "reports/summary.md"},
		{Run: 1, Seq: 2, Call: 1, Tool: "write", Phase: "end", Status: "ok", DurationMS: 3, Path: "reports/summary.md"},
		{Run: 1, Seq: 3, Call: 2, Tool: "bash", Phase: "start"},
		{Run: 1, Seq: 4, Call: 2, Tool: "bash", Phase: "end", Status: "ok", DurationMS: 1},
	}
	if !slices.Equal(steps, want) {
		t.Fatalf("%+v", steps)
	}
	journals := p.journals()
	if len(journals) != 1 || journals[0].Run != 1 || journals[0].Outcome != "completed" || !journals[0].Complete ||
		!slices.Equal(journals[0].Changes, []wire.JournalChange{{Change: "created", Path: "reports/summary.md", SizeBytes: 5}}) {
		t.Fatalf("%+v", journals)
	}
	if !slices.Equal(p.order, []string{"journal", "reply"}) {
		t.Fatal("order", p.order)
	}
	reply, _ := json.Marshal(p.replies[0])
	if strings.Contains(string(reply), "summary.md") || strings.Contains(string(reply), "private") || !strings.Contains(string(reply), "Summary written.") {
		t.Fatal("reply", string(reply))
	}
}

// The workspace setting is the journal's root: the adapter's files and the
// rest of the home are not in it.
func TestTheJournalCoversTheWorkspaceSetting(t *testing.T) {
	engine, p, s, _ := activityLab(t, `mkdir -p work && echo x > work/a.md && echo y > outside.md`, "work")
	deliverRequest(t, engine, s)
	if _, err := engine.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	j := p.journals()
	if len(j) != 1 || !slices.Equal(j[0].Changes, []wire.JournalChange{{Change: "created", Path: "a.md", SizeBytes: 2}}) {
		t.Fatalf("%+v", j)
	}
	for _, bad := range []string{"/abs", "../up", "a/../b", "./a", strings.Repeat("w", 201)} {
		if _, err := ParseConfig([]byte(`{"version":1,"command":["/bin/true"],"workspace":"` + bad + `"}`)); err == nil {
			t.Fatal("workspace", bad)
		}
	}
	if c, err := ParseConfig([]byte(`{"version":1,"command":["/bin/true"],"workspace":"workspace"}`)); err != nil || c.WorkspaceDir("/h") != "/h/workspace" {
		t.Fatal(c, err)
	}
}

// A platform or a guest without the activity call refuses it: the run
// stops reporting, and the reply goes as before.
func TestAnOlderPlatformRefusingActivityDoesNotHoldTheReply(t *testing.T) {
	engine, p, s, _ := activityLab(t, stepScript, "")
	p.code = "invalid"
	deliverRequest(t, engine, s)
	start := time.Now()
	if _, err := engine.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(p.replies) != 1 || time.Since(start) > 5*time.Second {
		t.Fatal("reply", len(p.replies), time.Since(start))
	}
	if refusals := slices.Index(p.order, "reply"); refusals != 1 {
		t.Fatal("the run kept calling after a refusal", p.order)
	}
}

// A run stopped before its end (a sleep, a restart) starts again from the
// start: the journal still compares with the workspace before the first
// run, and the steps of each run are told apart.
func TestARunStartedAgainKeepsItsFirstBase(t *testing.T) {
	script := `fd=$AGENTCAPSULE_STEPS_FD
if [ -e first.txt ]; then echo again > second.txt; echo '{"call":1,"tool":"write","phase":"start","path":"second.txt"}' >&$fd; exit 0; fi
echo once > first.txt
echo '{"call":1,"tool":"write","phase":"start","path":"first.txt"}' >&$fd
sleep 30`
	engine, p, s, home := activityLab(t, script, "")
	deliverRequest(t, engine, s)
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		waitUntil(t, "the first run's step", func() bool { return len(p.steps()) == 1 })
		cancel()
	}()
	if _, err := engine.Step(ctx); err == nil {
		t.Fatal("the stopped run was an outcome")
	}
	if len(p.journals()) != 0 || len(p.replies) != 0 {
		t.Fatal("a stopped run posted its journal or its reply")
	}
	if err := s.Local(t.Context(), []string{"agent/a"}, func(tx harnessstore.SQL) error {
		_, err := tx.ExecContext(t.Context(), `UPDATE adapter_work SET next_ns=0`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	steps := p.steps()
	if len(steps) != 2 || steps[0].Run != 1 || steps[1].Run != 2 || steps[1].Seq != 1 || steps[1].Path != "second.txt" {
		t.Fatalf("%+v", steps)
	}
	j := p.journals()
	if len(j) != 1 || j[0].Run != 2 || j[0].Created != 2 || j[0].Changes[0].Path != "first.txt" || j[0].Changes[1].Path != "second.txt" {
		t.Fatalf("%+v", j)
	}
	// The base goes once the work ended.
	deliverRequest(t, engine, s)
	var bases int
	_ = s.Local(t.Context(), []string{"agent/a"}, func(tx harnessstore.SQL) error {
		return tx.QueryRowContext(t.Context(), `SELECT count(*) FROM adapter_journal_bases`).Scan(&bases)
	})
	if bases != 1 {
		t.Fatal("bases", bases)
	}
	_ = home
}

// An invocation's steps go on its output stream as step frames, in order
// with its text: the path as the label, never an argument.
func TestAnInvocationsStepsGoOnItsOutputStream(t *testing.T) {
	h := &streamHost{}
	done := runStreamed(t, h, `fd=$AGENTCAPSULE_STEPS_FD
printf 'Reading'; sleep 0.2
echo '{"call":1,"tool":"read","phase":"start","path":"notes.md"}' >&$fd; sleep 0.2
echo '{"call":1,"tool":"read","phase":"end","status":"ok","duration_ms":2,"path":"notes.md"}' >&$fd; sleep 0.2
echo '{"call":2,"tool":"bash","phase":"start","command":"cat /etc/shadow"}' >&$fd; sleep 0.2
echo '{"call":2,"tool":"bash","phase":"end","status":"error","duration_ms":9}' >&$fd; sleep 0.2
printf ' done'`, nil)
	if done.Outcome != "completed" || done.Content[0].Text != "Reading done" {
		t.Fatal(done)
	}
	var got []string
	for _, f := range h.stored() {
		if f.step == nil {
			got = append(got, "text:"+f.text)
		} else {
			got = append(got, f.step.Step+":"+f.step.State+":"+f.step.Label)
		}
	}
	want := []string{"text:Reading", "tool.read:started:notes.md", "tool.read:done:notes.md", "tool.bash:started:", "tool.bash:failed:", "text: done"}
	if !slices.Equal(got, want) {
		t.Fatal(got)
	}
}

// A run's step frames are bounded, so that they never take the text's
// budget; a quick tool whose end comes before its start was sent costs one
// frame. Each start taken keeps room for its end.
func TestAnInvocationsStepFramesAreBounded(t *testing.T) {
	o := &liveOutput{wake: make(chan struct{}, 1)}
	o.step(Step{Call: 1, Tool: "read", Phase: "start", Path: "a"})
	o.step(Step{Call: 1, Tool: "read", Phase: "end", Status: "ok", Path: "a"})
	if len(o.written) != 1 || o.written[0].step.state != capsuleprotocol.StepDone || o.steps != 1 {
		t.Fatalf("%+v", o.written)
	}
	for i := range maxStepFrames * 2 {
		o.step(Step{Call: i + 2, Tool: "bash", Phase: "start"})
		o.write("x")
	}
	steps := 0
	for _, item := range o.written {
		if item.step != nil {
			steps++
		}
	}
	// The first step and 255 starts, with room for their 255 ends.
	if steps != 1+(maxStepFrames-1)/2 || o.steps != steps || o.reserved != steps-1 || o.steps+o.reserved > maxStepFrames {
		t.Fatal(steps, o.steps, o.reserved)
	}
}

// unavailableActivity answers every activity call with a transient error,
// as a host whose worker restarts.
type unavailableActivity struct{ calls atomic.Int64 }

func (u *unavailableActivity) ReportRequestActivity(context.Context, string, capsuleprotocol.RequestActivity) error {
	u.calls.Add(1)
	return &capsuleprotocol.PlatformError{Code: "unavailable"}
}

// A platform that fails for a while is not called in a loop, even once the
// run ended: the sender spaces its calls, and it stops with the run's close.
func TestActivityBacksOffAndEndsWithItsRun(t *testing.T) {
	api := &unavailableActivity{}
	a := startActivity(t.Context(), api, "arq_1", 1)
	a.step(Step{Call: 1, Tool: "bash", Phase: "start"})
	time.Sleep(300 * time.Millisecond)
	closing, stop := context.WithTimeout(t.Context(), 500*time.Millisecond)
	a.close(closing)
	stop()
	select {
	case <-a.done:
	default:
		t.Fatal("the sender outlived its run's close")
	}
	calls := api.calls.Load()
	if calls < 1 || calls > 3 {
		t.Fatal("calls during the run and its close", calls)
	}
	time.Sleep(300 * time.Millisecond)
	if after := api.calls.Load(); after != calls {
		t.Fatal("calls after the close", after-calls)
	}
}

// A path that would show other than it is (a bidi override, a zero-width
// character, a line separator) never reaches the owner: a step keeps its
// tool without the path, and the journal counts the change without listing
// it.
func TestDeceptivePathsAreCountedNotShown(t *testing.T) {
	for _, line := range []string{`{"call":1,"tool":"write","phase":"start","path":"report\u202etxt.exe"}`,
		`{"call":1,"tool":"read","phase":"end","status":"ok","path":"a\u200bb.md"}`, `{"call":1,"tool":"edit","phase":"start","path":"\u2028x"}`} {
		s, ok := parseStep([]byte(line))
		if !ok || s.Path != "" || s.Tool == "other" {
			t.Fatalf("%s: %+v %v", line, s, ok)
		}
	}
	root := t.TempDir()
	before := takeSnapshot(root, "")
	for _, name := range []string{"ok.md", "invoice\u202efdp.exe", "zero\u200bwidth.md", "line\u2028sep.md"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	j := compareSnapshots(before, takeSnapshot(root, ""))
	if j.Created != 4 || j.Complete || !slices.Equal(j.Changes, []wire.JournalChange{{Change: "created", Path: "ok.md", SizeBytes: 1}}) {
		t.Fatalf("%+v", j)
	}
}

// A directory wider than the snapshot's bound is not read past the bound:
// the snapshot stops at it, keeps what came before, and is not complete;
// the journal compares only what both snapshots visited. A root that wide
// gives nothing to compare.
func TestASnapshotStopsAtAWideDirectory(t *testing.T) {
	fill := func(dir string, n int) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for i := range n {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%05d", i)), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	root := t.TempDir()
	for _, name := range []string{"a.md", "z.md"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fill(filepath.Join(root, "wide"), maxSnapshotEntries+50)
	// The entries read are counted: the bound, and the one entry that tells
	// a directory is wider than it.
	read := 0
	chunk := readDirChunk
	t.Cleanup(func() { readDirChunk = chunk })
	readDirChunk = func(f *os.File, n int) ([]fs.DirEntry, error) {
		if n > snapshotChunk {
			t.Errorf("a chunk of %d entries", n)
		}
		entries, err := chunk(f, n)
		read += len(entries)
		return entries, err
	}
	before := takeSnapshot(root, "")
	if read > maxSnapshotEntries+1 {
		t.Fatal("entries read", read)
	}
	if before.Complete || before.Last != "wide" || len(before.Files) != 1 || before.Files["a.md"].Size != 1 {
		t.Fatalf("complete %v, last %q, %d files", before.Complete, before.Last, len(before.Files))
	}
	for _, name := range []string{"a.md", "z.md", "wide/new"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("changed"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	j := compareSnapshots(before, takeSnapshot(root, ""))
	if j.Complete || j.Created != 0 || j.Modified != 1 || !slices.Equal(j.Changes, []wire.JournalChange{{Change: "modified", Path: "a.md", SizeBytes: 7}}) {
		t.Fatalf("%+v", j)
	}

	wide := t.TempDir()
	fill(wide, maxSnapshotEntries+50)
	read = 0
	s := takeSnapshot(wide, "")
	if read > maxSnapshotEntries+1 {
		t.Fatal("entries read", read)
	}
	if s.Complete || s.Last != "" || len(s.Files) != 0 {
		t.Fatalf("complete %v, last %q, %d files", s.Complete, s.Last, len(s.Files))
	}
	if j := compareSnapshots(s, workspaceSnapshot{Files: map[string]fileState{"f00000": {1, 1}}, Complete: true}); j.Created+j.Modified+j.Deleted != 0 || j.Complete {
		t.Fatalf("%+v", j)
	}
}

// Past its step budget, a run stops sending starts while it still has room
// for the end of each start it sent: no step stays "started" after its end.
// A start's end replaces it only when both are of the same call.
func TestAStepsEndIsNeverDroppedOnceItsStartWent(t *testing.T) {
	o := &liveOutput{wake: make(chan struct{}, 1)}
	for i := range maxStepFrames * 2 {
		o.step(Step{Call: i + 1, Tool: "bash", Phase: "start"})
		o.write("x") // text between: no start is replaced by its end
	}
	for i := range maxStepFrames * 2 {
		o.step(Step{Call: i + 1, Tool: "bash", Phase: "end", Status: "ok"})
		o.write("x")
	}
	states := map[string]int{}
	for _, item := range o.written {
		if item.step != nil {
			states[item.step.state]++
		}
	}
	if states[capsuleprotocol.StepStarted] == 0 || states[capsuleprotocol.StepStarted] != states[capsuleprotocol.StepDone] ||
		states[capsuleprotocol.StepStarted]+states[capsuleprotocol.StepDone] > maxStepFrames {
		t.Fatal(states)
	}

	o = &liveOutput{wake: make(chan struct{}, 1)}
	o.step(Step{Call: 1, Tool: "read", Phase: "start", Path: "a"})
	o.step(Step{Call: 2, Tool: "read", Phase: "start", Path: "a"})
	o.step(Step{Call: 1, Tool: "read", Phase: "end", Status: "ok", Path: "a"})
	var got []string
	for _, item := range o.written {
		got = append(got, item.step.state)
	}
	if !slices.Equal(got, []string{capsuleprotocol.StepStarted, capsuleprotocol.StepStarted, capsuleprotocol.StepDone}) {
		t.Fatal(got)
	}
}

// openFDs counts the process's open descriptors.
func openFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// A run whose input cannot be encoded never starts; its steps descriptor
// is still closed, and its reader ends.
func TestARunThatCannotStartClosesItsStepsDescriptor(t *testing.T) {
	cfg := Config{TimeoutSeconds: 5, Command: []string{"/bin/true"}, Input: "job-json"}
	run := CommandRunner(cfg, t.TempDir())
	job := Job{Kind: "invocation", ID: "op-1", Content: []capsuleprotocol.ContentPart{{Type: "json", JSON: "{not json"}}, Step: func(Step) {}}
	openFDs(t)
	before := openFDs(t)
	if out := run(t.Context(), job); out.Completed {
		t.Fatal(out)
	}
	if after := openFDs(t); after != before {
		t.Fatal("open descriptors", before, "then", after)
	}
}
