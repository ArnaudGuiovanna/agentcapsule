//go:build linux && cgo

package worker

import (
	"fmt"
	"testing"
	"time"
)

// A harness that streams token by token through capsule-init's bridge: the
// worker stores its frames while it still writes, each within the
// coalescing window and a commit of its arrival, not at the close.
func TestOutputStreamStoresFramesWhileTheHarnessWrites(t *testing.T) {
	l := newStreamLab(t)
	op := l.working("progressive", "stream for me")
	ml := &modelLab{t: t, store: l.store, db: l.db, w: l.w}
	harness, _ := ml.guestBoot(l.agent, l.run)
	w, err := harness.OpenOutputStream(t.Context(), op)
	if err != nil {
		t.Fatal(err)
	}
	const frames, every = 40, 20 * time.Millisecond
	sent := make([]time.Time, frames+1)
	acked := make([]time.Time, frames+1)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		deadline := time.Now().Add(30 * time.Second)
		for seen := int64(0); seen < frames && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			for a := w.Acked(); seen < a; seen++ {
				acked[seen+1] = time.Now()
			}
		}
	}()
	for i := 1; i <= frames; i++ {
		sent[i] = time.Now()
		if err = w.Delta(fmt.Sprintf("token%d ", i)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(every)
	}
	<-watched
	window := DefaultOutputStreams.Settings.CoalesceWindow
	var worst time.Duration
	for i := 1; i <= frames; i++ {
		if acked[i].IsZero() {
			t.Fatal("frame", i, "never stored")
		}
		worst = max(worst, acked[i].Sub(sent[i]))
	}
	if !acked[1].Before(sent[frames]) {
		t.Fatal("the first frame was stored after the harness's last")
	}
	// The window, one commit and the acknowledgment's way back, on a loaded
	// machine under the race detector.
	if worst > window+time.Second {
		t.Fatal("a frame was stored", worst, "after it was sent")
	}
	if reason, err := w.Close(t.Context()); err != nil || reason != "done" {
		t.Fatal("close", reason, err)
	}
	t.Logf("%d frames, worst send-to-store %s (window %s)", frames, worst, window)
}
