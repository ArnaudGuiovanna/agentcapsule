package controlplane

import (
	"strings"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol/wire"
)

// A one-hour Pi task talks between its tool runs. capsule-adapter sends at
// most one frame every 50 ms (internal/agentadapter/output.go), so the
// default frames of an attempt must hold a long stretch of uninterrupted
// text, and frames of a few tokens must reach the frame limit before the
// byte limit.
func TestDefaultStreamLimitsHoldTheTextOfALongTask(t *testing.T) {
	const pace = 50 * time.Millisecond
	if d := time.Duration(DefaultStreamLimits.MaxFrames) * pace; d < 25*time.Minute {
		t.Fatalf("%d frames last %v of uninterrupted text at the adapter's pace", DefaultStreamLimits.MaxFrames, d)
	}
	// 20 tokens in 50 ms: faster than a model streams.
	b, err := wire.OutputFrame{Type: "delta", Seq: 1 << 20, Text: strings.Repeat("token ", 20)}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if size := int64(len(b)) * int64(DefaultStreamLimits.MaxFrames); size > DefaultStreamLimits.MaxBytes {
		t.Fatalf("%d frames of %d bytes pass the %d-byte limit first", DefaultStreamLimits.MaxFrames, len(b), DefaultStreamLimits.MaxBytes)
	}
	if !DefaultStreamLimits.Valid() {
		t.Fatal("defaults outside the worker's bounds", DefaultStreamLimits)
	}
}
