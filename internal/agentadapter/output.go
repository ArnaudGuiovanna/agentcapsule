package agentadapter

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol"
)

// The live output of an invocation (ADR 022 §5): what the agent writes while
// it runs goes to the platform as delta frames. The agent never waits for
// the platform: its text goes to a buffer, and one goroutine sends it.
const (
	// outputFrameInterval is the shortest time between two delta frames.
	// Text written meanwhile goes in the next frame. A model that streams
	// token by token then sends at most 20 frames a second, so that the
	// frames of an attempt (32,768 by default, output_streams.max_frames,
	// ADR 022 §5.7) last minutes of text, not one long answer. The first
	// text after a pause goes at once.
	outputFrameInterval = 50 * time.Millisecond
	// maxOutputFrameText bounds a frame's text, cut between two characters,
	// so that a frame stays under 64 KiB even with every character escaped.
	maxOutputFrameText = 8 << 10
	// maxOutputBacklog bounds the text not yet acknowledged by the platform.
	// Past it the stream stops for the job; the result still carries the
	// whole answer.
	maxOutputBacklog = 256 << 10
	// maxOutputFailures bounds consecutive openings that failed or closed
	// before the platform stored anything.
	maxOutputFailures = 6
	// outputOpenTimeout bounds one opening of the stream.
	outputOpenTimeout = 20 * time.Second
	// maxStepFrames bounds the step frames of one run (ADR 026): 1/64 of
	// the 32,768 frames an attempt keeps by default, so that steps never
	// take the text's budget. An installation that lowers
	// output_streams.max_frames toward its minimum of 64 gives the steps a
	// larger share. A step that ends before its start was sent replaces
	// it: a quick tool costs one frame. Room for the end of every start
	// sent is kept: past the budget, starts stop first.
	maxStepFrames = 512
	// stepFrameBytes is what a step counts in the backlog.
	stepFrameBytes = 320
)

// outputStreams is the platform's side of the stream: in the guest, the
// *capsuleprotocol.PlatformClient.
type outputStreams interface {
	OpenOutputStream(context.Context, string) (*capsuleprotocol.OutputStreamWriter, error)
	ReopenOutputStream(context.Context, string, int) (*capsuleprotocol.OutputStreamWriter, error)
}

// liveOutput sends a job's output as its invocation's stream. It opens the
// stream at the first text. After an idle close, a broken connection or an
// unavailable worker it opens it again, naming its attempt, and sends again
// the frames the platform did not acknowledge; after any other close (the
// outcome, a cancellation, a newer attempt, the limits) it stops.
type liveOutput struct {
	streams outputStreams
	op      string
	// canceled stops the job: the platform canceled the invocation.
	canceled context.CancelFunc
	// stop ends the sender at once.
	stop context.CancelFunc

	mu      sync.Mutex
	written []outItem // text and steps written, in order, not yet taken by the sender
	steps   int       // step frames taken in; steps+reserved is at most maxStepFrames
	// open counts, per call, the starts taken in whose end has not come;
	// reserved is their sum: the room kept for their ends.
	open     map[int]int
	reserved int
	ended    bool // the agent ended: send the rest, then close
	over     bool // the backlog passed its bound: drop the text
	wake     chan struct{}
	done     chan struct{}

	// The sender's own state.
	w *capsuleprotocol.OutputStreamWriter
	// unwatch stops aborting w when the sender's context ends.
	unwatch  func() bool
	attempt  int // the attempt the stream is bound to, 0 before it opened
	opened   int64
	unacked  []sentFrame
	failures int
	stopped  bool      // the stream ended for good
	paced    time.Time // the next frame not before
	retry    time.Time // the next opening not before
	closings int
}

// outItem is text, or one step frame: step is its name, state and label.
type outItem struct {
	text string
	step *stepFrame
}

// stepFrame is a step frame's name, state and label, and the call it is
// of, which is not sent.
type stepFrame struct {
	name, state, label string
	call               int
}

func (i outItem) size() int {
	if i.step != nil {
		return stepFrameBytes
	}
	return len(i.text)
}

// sentFrame is a frame sent and not yet acknowledged: a delta or a step.
type sentFrame struct {
	seq int64
	outItem
}

// queued appends an item to a queue, joining consecutive text.
func queued(queue []outItem, item outItem) []outItem {
	if n := len(queue); item.step == nil && n > 0 && queue[n-1].step == nil {
		queue[n-1].text += item.text
		return queue
	}
	return append(queue, item)
}

func queueSize(queue []outItem) int {
	n := 0
	for _, i := range queue {
		n += i.size()
	}
	return n
}

func startLiveOutput(ctx context.Context, streams outputStreams, op string, canceled context.CancelFunc) *liveOutput {
	ctx, stop := context.WithCancel(ctx)
	o := &liveOutput{streams: streams, op: op, canceled: canceled, stop: stop, wake: make(chan struct{}, 1), done: make(chan struct{})}
	go o.run(ctx)
	return o
}

// write takes a fragment of the agent's output. It never blocks on the
// platform. A delta is UTF-8 without NUL.
func (o *liveOutput) write(text string) {
	text = strings.ToValidUTF8(strings.ReplaceAll(text, "\x00", ""), "\uFFFD")
	if text == "" {
		return
	}
	o.mu.Lock()
	if !o.over {
		if queueSize(o.written)+len(text) > maxOutputBacklog {
			o.over, o.written = true, nil
		} else {
			o.written = queued(o.written, outItem{text: text})
		}
	}
	o.mu.Unlock()
	notify(o.wake)
}

// step takes a step of the run (ADR 026) as a step frame, after the text
// written before it. It never blocks on the platform. The end of a step
// whose start is still queued replaces that start. Within maxStepFrames, a
// start is taken only with room left for its end and for the ends of the
// starts taken before, so the end of a start taken always has room; only
// the backlog's bound, which stops the stream, drops it.
func (o *liveOutput) step(s Step) {
	f := stepFrame{name: "tool." + s.Tool, state: capsuleprotocol.StepStarted, label: s.Path, call: s.Call}
	if s.Phase == "end" {
		f.state = capsuleprotocol.StepDone
		if s.Status != "ok" {
			f.state = capsuleprotocol.StepFailed
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	started := f.state == capsuleprotocol.StepStarted
	switch {
	case !started && o.open[f.call] > 0:
		// The end of a start taken in: its room was kept.
		o.open[f.call]--
		o.reserved--
		if n := len(o.written); n > 0 && o.written[n-1].step != nil && o.written[n-1].step.state == capsuleprotocol.StepStarted &&
			o.written[n-1].step.call == f.call {
			o.written[n-1].step = &f
			notify(o.wake)
			return
		}
	case started && o.steps+o.reserved+2 > maxStepFrames, !started && o.steps+o.reserved+1 > maxStepFrames:
		return
	}
	if o.over || queueSize(o.written)+stepFrameBytes > maxOutputBacklog {
		return
	}
	o.steps++
	if started {
		if o.open == nil {
			o.open = map[int]int{}
		}
		o.open[f.call]++
		o.reserved++
	}
	o.written = append(o.written, outItem{step: &f})
	notify(o.wake)
}

// close sends what remains and closes the stream, within ctx, before the
// outcome is filed: no frame is then dropped by the outcome. Past ctx, the
// sender stops: its writer is aborted, even in the middle of a frame that
// the connection no longer takes.
func (o *liveOutput) close(ctx context.Context) {
	o.mu.Lock()
	o.ended = true
	o.mu.Unlock()
	notify(o.wake)
	select {
	case <-o.done:
	case <-ctx.Done():
		o.stop()
		<-o.done
	}
}

func notify(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

func (o *liveOutput) run(ctx context.Context) {
	defer close(o.done)
	defer func() {
		if o.w != nil {
			o.unwatch()
			o.w.Abort()
		}
	}()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	var queue []outItem
	for ctx.Err() == nil {
		o.mu.Lock()
		for _, item := range o.written {
			queue = queued(queue, item)
		}
		o.written = o.written[:0]
		ended, over := o.ended, o.over
		o.mu.Unlock()
		if over || queueSize(queue)+o.backlog() > maxOutputBacklog {
			o.stopped = true
		}
		if o.stopped {
			queue = nil
		}
		if o.w != nil && closedWriter(o.w) {
			o.lost()
		}
		owed := len(queue) > 0 || o.w == nil && len(o.unacked) > 0
		now := time.Now()
		if owed && !o.stopped && !now.Before(o.retry) && (ended || o.w == nil || !now.Before(o.paced)) {
			queue = o.send(ctx, queue)
			continue
		}
		if ended && (!owed || o.stopped) {
			if o.finish(ctx) {
				continue
			}
			return
		}
		var due <-chan time.Time
		if owed && !o.stopped {
			timer.Reset(time.Until(later(o.retry, o.paced)))
			due = timer.C
		}
		var closed <-chan struct{}
		if o.w != nil {
			closed = o.w.Done()
		}
		select {
		case <-ctx.Done():
		case <-o.wake:
		case <-due:
		case <-closed:
		}
		timer.Stop()
	}
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func closedWriter(w *capsuleprotocol.OutputStreamWriter) bool {
	select {
	case <-w.Done():
		return true
	default:
		return false
	}
}

func (o *liveOutput) backlog() int {
	n := 0
	for _, s := range o.unacked {
		n += s.size()
	}
	return n
}

// frame sends one delta or step frame.
func frame(w *capsuleprotocol.OutputStreamWriter, item outItem) error {
	if item.step != nil {
		return w.Step(item.step.name, item.step.state, item.step.label)
	}
	return w.Delta(item.text)
}

// send opens the stream if needed and sends queue as frames; it returns
// what it could not send yet.
func (o *liveOutput) send(ctx context.Context, queue []outItem) []outItem {
	if o.w == nil && !o.connect(ctx) {
		return queue
	}
	for len(queue) > 0 {
		item := queue[0]
		if item.step == nil && len(item.text) > maxOutputFrameText {
			n := maxOutputFrameText
			for n > 0 && !utf8.RuneStart(item.text[n]) {
				n--
			}
			if n == 0 {
				n = maxOutputFrameText
			}
			item.text = item.text[:n]
		}
		if frame(o.w, item) != nil {
			o.lost()
			return queue
		}
		o.unacked = append(o.unacked, sentFrame{o.w.Seq(), item})
		if item.step == nil && len(item.text) < len(queue[0].text) {
			queue[0].text = queue[0].text[len(item.text):]
		} else {
			queue = queue[1:]
		}
	}
	o.paced = time.Now().Add(outputFrameInterval)
	o.acknowledged()
	return nil
}

// connect opens the stream, or opens it again naming its attempt, then sends
// again the frames the platform has not stored, under the same seq.
func (o *liveOutput) connect(ctx context.Context) bool {
	opening, cancel := context.WithTimeout(ctx, outputOpenTimeout)
	var w *capsuleprotocol.OutputStreamWriter
	var err error
	if o.attempt == 0 {
		w, err = o.streams.OpenOutputStream(opening, o.op)
	} else {
		w, err = o.streams.ReopenOutputStream(opening, o.op, o.attempt)
	}
	cancel()
	if err != nil {
		// A refusal (not working, expired, not allowed) is final; an
		// unavailable worker or a broken connection is tried again.
		var refused *capsuleprotocol.PlatformError
		if errors.As(err, &refused) && refused.Code != "unavailable" {
			o.stopped = true
		}
		o.failed()
		return false
	}
	o.w, o.attempt, o.opened = w, w.Attempt(), w.Seq()
	// A frame or a close that the connection no longer takes blocks on the
	// writer's pipe; ending the sender's context aborts the writer, which
	// ends that write at once.
	o.unwatch = context.AfterFunc(ctx, w.Abort)
	go func() {
		select {
		case <-w.Canceled():
		case <-w.Done():
			// The cancel frame comes before closed: look again.
			select {
			case <-w.Canceled():
			default:
				return
			}
		}
		o.canceled()
	}()
	resend := o.unacked
	o.unacked = nil
	for i, s := range resend {
		if s.seq <= o.opened {
			continue // stored, its acknowledgment lost
		}
		if frame(w, s.outItem) != nil {
			o.unacked = append(o.unacked, resend[i:]...)
			o.lost()
			return false
		}
		o.unacked = append(o.unacked, sentFrame{w.Seq(), s.outItem})
	}
	return true
}

// acknowledged forgets the frames the platform stored.
func (o *liveOutput) acknowledged() {
	acked := o.w.Acked()
	if acked > o.opened {
		o.failures = 0
	}
	i := 0
	for i < len(o.unacked) && o.unacked[i].seq <= acked {
		i++
	}
	o.unacked = o.unacked[i:]
}

// lost ends the current writer. The stream opens again later after an idle
// close, an unavailable worker or a broken connection; any other reason
// ends it for the job.
func (o *liveOutput) lost() {
	w := o.w
	o.unwatch()
	w.Abort()
	<-w.Done()
	o.acknowledged()
	o.w = nil
	switch w.Reason() {
	case "", capsuleprotocol.StreamIdle, capsuleprotocol.StreamUnavailable:
		o.failed()
	default:
		o.stopped = true
	}
}

// failed counts a failed opening, or a stream that closed before storing
// anything new. The first opening again is at once; the next ones are
// spaced from 250 ms to 5 s.
func (o *liveOutput) failed() {
	o.failures++
	if o.failures > maxOutputFailures {
		o.stopped = true
	}
	o.retry = time.Now()
	if o.failures > 1 {
		o.retry = o.retry.Add(min(250*time.Millisecond<<(o.failures-2), 5*time.Second))
	}
}

// finish closes the stream once everything was sent; it reports whether
// frames the platform did not store must be sent again first.
func (o *liveOutput) finish(ctx context.Context) bool {
	if o.w == nil {
		return false
	}
	o.closings++
	w := o.w
	reason, _ := w.Close(ctx)
	o.acknowledged()
	o.w = nil
	o.unwatch()
	w.Abort()
	if reason == capsuleprotocol.StreamDone || len(o.unacked) == 0 || o.stopped || o.closings > 1 {
		return false
	}
	switch reason {
	case "", capsuleprotocol.StreamIdle, capsuleprotocol.StreamUnavailable:
		o.retry = time.Time{}
		return ctx.Err() == nil
	}
	return false
}
