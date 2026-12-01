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
	// 4,096 frames of an attempt (ADR 022 §5.7) last minutes of text, not
	// one long answer. The first text after a pause goes at once.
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
	written []byte // text written, not yet taken by the sender
	ended   bool   // the agent ended: send the rest, then close
	over    bool   // the backlog passed its bound: drop the text
	wake    chan struct{}
	done    chan struct{}

	// The sender's own state.
	w        *capsuleprotocol.OutputStreamWriter
	attempt  int // the attempt the stream is bound to, 0 before it opened
	opened   int64
	unacked  []sentText
	failures int
	stopped  bool      // the stream ended for good
	paced    time.Time // the next frame not before
	retry    time.Time // the next opening not before
	closings int
}

type sentText struct {
	seq  int64
	text string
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
		if len(o.written)+len(text) > maxOutputBacklog {
			o.over, o.written = true, nil
		} else {
			o.written = append(o.written, text...)
		}
	}
	o.mu.Unlock()
	notify(o.wake)
}

// close sends what remains and closes the stream, within ctx, before the
// outcome is filed: no frame is then dropped by the outcome.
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
			o.w.Abort()
		}
	}()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	var queue string
	for {
		o.mu.Lock()
		queue += string(o.written)
		o.written = o.written[:0]
		ended, over := o.ended, o.over
		o.mu.Unlock()
		if over || len(queue)+o.backlog() > maxOutputBacklog {
			o.stopped = true
		}
		if o.stopped {
			queue = ""
		}
		if o.w != nil && closedWriter(o.w) {
			o.lost()
		}
		owed := queue != "" || o.w == nil && len(o.unacked) > 0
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
			return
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
		n += len(s.text)
	}
	return n
}

// send opens the stream if needed and sends queue as frames; it returns
// what it could not send yet.
func (o *liveOutput) send(ctx context.Context, queue string) string {
	if o.w == nil && !o.connect(ctx) {
		return queue
	}
	for queue != "" {
		n := len(queue)
		if n > maxOutputFrameText {
			n = maxOutputFrameText
			for n > 0 && !utf8.RuneStart(queue[n]) {
				n--
			}
			if n == 0 {
				n = maxOutputFrameText
			}
		}
		if o.w.Delta(queue[:n]) != nil {
			o.lost()
			return queue
		}
		o.unacked = append(o.unacked, sentText{o.w.Seq(), queue[:n]})
		queue = queue[n:]
	}
	o.paced = time.Now().Add(outputFrameInterval)
	o.acknowledged()
	return ""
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
		if w.Delta(s.text) != nil {
			o.unacked = append(o.unacked, resend[i:]...)
			o.lost()
			return false
		}
		o.unacked = append(o.unacked, sentText{w.Seq(), s.text})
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
