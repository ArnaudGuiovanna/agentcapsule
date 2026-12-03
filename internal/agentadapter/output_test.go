//go:build linux

package agentadapter

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/harnessstore"
)

// streamHost is the host's end of a boot's platform channel: capsuleprotocol's
// own handler (its framing, coalescing, acknowledgments and closed frames)
// over an authenticated connection, with a store that records each frame and
// when it was stored.
type streamHost struct {
	mu        sync.Mutex
	frames    []hostFrame
	opens     []int // the attempt each opening named, 0 for none
	closes    []string
	openDelay time.Duration
	failNext  int // chunks refused, as a database failure
	current   *hostStream
	// wrap, when set, wraps each connection the guest opens.
	wrap func(net.Conn) net.Conn
}

type hostFrame struct {
	text string
	at   time.Time
	step *capsuleprotocol.OutputFrame // a step frame, nil for a delta
}

func (h *streamHost) Validate(context.Context) error { return nil }
func (h *streamHost) Submit(context.Context, string, capsuleprotocol.Submission) (capsuleprotocol.PlatformReceipt, error) {
	return capsuleprotocol.PlatformReceipt{}, &capsuleprotocol.PlatformError{Code: "unavailable"}
}
func (h *streamHost) Reply(context.Context, string, string, capsuleprotocol.Reply) (capsuleprotocol.PlatformReceipt, error) {
	return capsuleprotocol.PlatformReceipt{}, &capsuleprotocol.PlatformError{Code: "unavailable"}
}
func (h *streamHost) Search(context.Context, []string) ([]string, error) { return nil, nil }

// A short coalescing window, so that a stored frame's time is its arrival's.
func (h *streamHost) OutputStreamSettings() capsuleprotocol.OutputStreamSettings {
	return capsuleprotocol.OutputStreamSettings{CoalesceWindow: 10 * time.Millisecond, CoalesceBytes: 4096, IdleTimeout: 10 * time.Second}
}

func (h *streamHost) OpenOutputStream(ctx context.Context, _ string, attempt int) (capsuleprotocol.OutputStream, error) {
	select {
	case <-time.After(h.openDelay):
	case <-ctx.Done():
		return nil, &capsuleprotocol.PlatformError{Code: "unavailable"}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.opens = append(h.opens, attempt)
	h.current = &hostStream{h: h, last: int64(len(h.frames)), signals: make(chan capsuleprotocol.StreamSignal, 1)}
	return h.current, nil
}

// signal closes the open stream with reason, as the worker does on an
// outcome, a cancellation or an idle harness.
func (h *streamHost) signal(reason string) {
	h.mu.Lock()
	s := h.current
	h.mu.Unlock()
	s.signals <- capsuleprotocol.StreamSignal{Reason: reason}
}

func (h *streamHost) text() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var b strings.Builder
	for _, f := range h.frames {
		b.WriteString(f.text)
	}
	return b.String()
}

func (h *streamHost) stored() []hostFrame {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.frames)
}

func (h *streamHost) openings() []int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.opens)
}

func (h *streamHost) closed() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.closes)
}

type hostStream struct {
	h       *streamHost
	last    int64
	signals chan capsuleprotocol.StreamSignal
}

func (s *hostStream) Attempt() int { return 1 }
func (s *hostStream) LastSeq() int64 {
	s.h.mu.Lock()
	defer s.h.mu.Unlock()
	return s.last
}
func (s *hostStream) Closing() string { return "" }
func (s *hostStream) Append(_ context.Context, frames []capsuleprotocol.OutputFrame) (string, error) {
	h := s.h
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.failNext > 0 {
		h.failNext--
		return "", errors.New("the database is unavailable")
	}
	for _, f := range frames {
		if f.Seq != int64(len(h.frames))+1 {
			return capsuleprotocol.StreamInvalid, nil
		}
		if f.Type == "step" {
			h.frames = append(h.frames, hostFrame{at: time.Now(), step: &f})
			continue
		}
		h.frames = append(h.frames, hostFrame{text: f.Text, at: time.Now()})
	}
	s.last = int64(len(h.frames))
	return "", nil
}
func (s *hostStream) Signals() <-chan capsuleprotocol.StreamSignal { return s.signals }
func (s *hostStream) Close(reason string, _ int) {
	s.h.mu.Lock()
	defer s.h.mu.Unlock()
	s.h.closes = append(s.h.closes, reason)
}

// streamPlatform is the adapter's platform: the boot's real channel client
// for the output stream, the engine tests' fake for everything else.
type streamPlatform struct {
	*platform
	client *capsuleprotocol.PlatformClient
}

func (p *streamPlatform) OpenOutputStream(ctx context.Context, op string) (*capsuleprotocol.OutputStreamWriter, error) {
	return p.client.OpenOutputStream(ctx, op)
}
func (p *streamPlatform) ReopenOutputStream(ctx context.Context, op string, attempt int) (*capsuleprotocol.OutputStreamWriter, error) {
	return p.client.ReopenOutputStream(ctx, op, attempt)
}

func newStreamPlatform(t *testing.T, h *streamHost) *streamPlatform {
	t.Helper()
	id := capsuleprotocol.Identity{Incarnation: 1, AgentID: "agt_" + strings.Repeat("ab", 16), Generation: 1, VMID: "0000000000000001"}
	host, guest, err := capsuleprotocol.NewBootCredentials(id, time.Hour, true)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := capsuleprotocol.NewPlatformHandler(id, h)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- capsuleprotocol.ServeAuthenticated(ctx, l, *host.Platform, handler) }()
	t.Cleanup(func() { cancel(); <-served })
	client, err := capsuleprotocol.NewPlatformClient(*guest.Platform, func(ctx context.Context) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", l.Addr().String())
		if err == nil && h.wrap != nil {
			conn = h.wrap(conn)
		}
		return conn, err
	})
	if err != nil {
		t.Fatal(err)
	}
	return &streamPlatform{platform: &platform{}, client: client}
}

// runStreamed answers one invocation with a shell script through the
// adapter, while control drives the host; it returns the posted answer.
func runStreamed(t *testing.T, h *streamHost, script string, control func(home string)) capsuleprotocol.InvocationCompletion {
	t.Helper()
	p := newStreamPlatform(t, h)
	s, err := harnessstore.Open(t.Context(), filepath.Join(t.TempDir(), "adapter.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	home := t.TempDir()
	cfg := Config{TimeoutSeconds: 30, Command: []string{"/bin/sh", "-c", script}}
	engine, err := New("a", home, s, p, CommandRunner(cfg, home))
	if err != nil {
		t.Fatal(err)
	}
	e := invocation(t, "e1", "stream")
	if _, err = s.Apply(t.Context(), e, func(ctx context.Context, tx harnessstore.SQL) ([]byte, error) { return engine.Handle(ctx, e, tx) }); err != nil {
		t.Fatal(err)
	}
	controlled := make(chan struct{})
	go func() {
		defer close(controlled)
		if control != nil {
			control(home)
		}
	}()
	if _, err = engine.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	<-controlled
	if len(p.completions) != 1 {
		t.Fatal("answers", p.completions)
	}
	return p.completions[0]
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Error("timed out waiting:", what)
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func touch(t *testing.T, home, name string) {
	if err := os.WriteFile(filepath.Join(home, name), nil, 0o600); err != nil {
		t.Error(err)
	}
}

// The worker closes a stream after 60 s without a frame (ADR 022 §5.3), as
// when Pi runs a long tool or reasons without text. The adapter opens it
// again, naming its attempt, for the text that follows.
func TestInvocationOutputOpensAgainAfterAnIdleClose(t *testing.T) {
	h := &streamHost{}
	done := runStreamed(t, h, `printf 'first'; while test ! -e go; do sleep 0.02; done; printf ' second'`, func(home string) {
		waitUntil(t, "first stored", func() bool { return h.text() == "first" })
		h.signal(capsuleprotocol.StreamIdle)
		waitUntil(t, "the idle stream closed", func() bool { return len(h.closed()) == 1 })
		touch(t, home, "go")
	})
	if done.Outcome != "completed" || done.Content[0].Text != "first second" {
		t.Fatal("answer", done)
	}
	if h.text() != "first second" || !slices.Equal(h.openings(), []int{0, 1}) {
		t.Fatal("streamed", h.text(), "openings", h.openings())
	}
}

// A chunk the worker could not store closes the stream unavailable: the
// adapter opens it again and sends the frames that were not acknowledged.
func TestInvocationOutputSendsAgainWhatTheHostDidNotStore(t *testing.T) {
	h := &streamHost{failNext: 1}
	done := runStreamed(t, h, `printf 'a'; while test ! -e go; do sleep 0.02; done; printf 'b'`, func(home string) {
		waitUntil(t, "the stream closed unavailable", func() bool { return slices.Equal(h.closed(), []string{capsuleprotocol.StreamUnavailable}) })
		touch(t, home, "go")
	})
	if done.Content[0].Text != "ab" || h.text() != "ab" || !slices.Equal(h.openings(), []int{0, 1}) {
		t.Fatal("streamed", h.text(), "openings", h.openings(), "answer", done)
	}
}

// After an outcome, a cancellation or a newer attempt, the stream stays
// closed: nothing opens it again.
func TestInvocationOutputStaysClosedAfterTheOutcome(t *testing.T) {
	h := &streamHost{}
	runStreamed(t, h, `printf 'a'; while test ! -e go; do sleep 0.02; done; printf 'b'`, func(home string) {
		waitUntil(t, "a stored", func() bool { return h.text() == "a" })
		h.signal(capsuleprotocol.StreamTerminal)
		waitUntil(t, "the stream closed", func() bool { return len(h.closed()) == 1 })
		touch(t, home, "go")
	})
	if h.text() != "a" || !slices.Equal(h.openings(), []int{0}) {
		t.Fatal("streamed", h.text(), "openings", h.openings())
	}
}

// The platform's cancellation stops the command.
func TestInvocationOutputCancellationStopsTheCommand(t *testing.T) {
	h := &streamHost{}
	start := time.Now()
	done := runStreamed(t, h, `printf 'a'; sleep 25`, func(string) {
		waitUntil(t, "a stored", func() bool { return h.text() == "a" })
		h.signal(capsuleprotocol.StreamCanceled)
	})
	if done.Outcome != "failed" || time.Since(start) > 15*time.Second {
		t.Fatal("the canceled command ran on", done, time.Since(start))
	}
}

// The command never waits for the platform: while the stream opens, its
// output goes on, past a pipe's 64 KiB, and none of it is lost.
func TestInvocationOutputNeverHoldsTheCommand(t *testing.T) {
	h := &streamHost{openDelay: 2 * time.Second}
	start := time.Now()
	var finished time.Duration
	runStreamed(t, h, `head -c 100000 /dev/zero | tr '\0' x; touch written`, func(home string) {
		waitUntil(t, "the command wrote its output", func() bool {
			_, err := os.Stat(filepath.Join(home, "written"))
			return err == nil
		})
		finished = time.Since(start)
	})
	if finished > time.Second {
		t.Fatal("the command waited for the stream to open:", finished)
	}
	if h.text() != strings.Repeat("x", 100000) {
		t.Fatal("streamed", len(h.text()), "bytes")
	}
	for _, f := range h.stored() {
		if len(f.text) > maxOutputFrameText {
			t.Fatal("frame of", len(f.text), "bytes")
		}
	}
}

// A model streaming token by token: each token reaches the host within the
// frame interval and the host's window, and frames are paced so that an
// attempt's 4,096 frames last minutes of text, not one long answer.
func TestInvocationOutputPacesTokensWithinItsBound(t *testing.T) {
	h := &streamHost{}
	start := time.Now()
	runStreamed(t, h, `i=0; while [ $i -lt 40 ]; do printf '%s ' "$(date +%s%N)"; sleep 0.01; i=$((i+1)); done`, nil)
	elapsed := time.Since(start)
	frames := h.stored()
	tokens := 0
	var worst time.Duration
	for _, f := range frames {
		for _, token := range strings.Fields(f.text) {
			ns, err := strconv.ParseInt(token, 10, 64)
			if err != nil {
				t.Fatal(token)
			}
			worst = max(worst, f.at.Sub(time.Unix(0, ns)))
			tokens++
		}
	}
	if tokens != 40 {
		t.Fatal("tokens", tokens)
	}
	if limit := int(elapsed/outputFrameInterval) + 2; len(frames) > limit {
		t.Fatal(len(frames), "frames in", elapsed, "more than", limit)
	}
	// The frame interval, the host's 10 ms window, and scheduling under -race.
	if worst > outputFrameInterval+200*time.Millisecond {
		t.Fatal("a token reached the host after", worst)
	}
	t.Logf("%d tokens in %d frames over %s; worst token delay %s", tokens, len(frames), elapsed, worst)
}

// A runner's text may hold NUL or invalid UTF-8 (an A2A server's artifact):
// the delta carries it cleaned, as stdout's are, and the stream goes on.
func TestInvocationOutputSendsOnlyValidText(t *testing.T) {
	h := &streamHost{}
	p := newStreamPlatform(t, h)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	out := startLiveOutput(ctx, p, "op-valid", cancel)
	out.write("a\x00b")
	out.write("\xff")
	out.write("")
	out.write(" c")
	closing, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	out.close(closing)
	if h.text() != "ab� c" || !slices.Equal(h.closed(), []string{capsuleprotocol.StreamDone}) {
		t.Fatal("streamed", h.text(), h.closed())
	}
}

// stallConn stops writing while stalled, as a connection whose peer no
// longer reads once the buffers are full; closing it ends a stalled write.
type stallConn struct {
	net.Conn
	stalled *atomic.Bool
	closed  chan struct{}
	once    sync.Once
}

func (c *stallConn) Write(b []byte) (int, error) {
	if c.stalled.Load() {
		<-c.closed
		return 0, net.ErrClosed
	}
	return c.Conn.Write(b)
}

func (c *stallConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// A frame stuck on a connection the worker no longer reads does not hold
// the outcome: closing the stream gives up within its bound, not after the
// stream's silence of minutes.
func TestInvocationOutputCloseEndsAStuckFrame(t *testing.T) {
	var stalled atomic.Bool
	var mu sync.Mutex
	var conns []*stallConn
	h := &streamHost{wrap: func(c net.Conn) net.Conn {
		s := &stallConn{Conn: c, stalled: &stalled, closed: make(chan struct{})}
		mu.Lock()
		conns = append(conns, s)
		mu.Unlock()
		return s
	}}
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
	p := newStreamPlatform(t, h)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	out := startLiveOutput(ctx, p, "op-stuck", cancel)
	out.write("a")
	waitUntil(t, "a stored", func() bool { return h.text() == "a" })
	stalled.Store(true)
	out.write("b")
	closed := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(closed)
		closing, stop := context.WithTimeout(ctx, 300*time.Millisecond)
		defer stop()
		out.close(closing)
	}()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
		<-closed
		t.Fatal("closing the stream waited for a stuck frame for", time.Since(start))
	}
	if h.text() != "a" {
		t.Fatal("streamed", h.text())
	}
}
