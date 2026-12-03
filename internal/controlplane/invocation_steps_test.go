package controlplane

import (
	"errors"
	"testing"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol"
)

// Review R3 #12: the steps of an invocation's run, on its output stream,
// follow ADR 026's rules on the host: a tool of the fixed list, a path only
// for a file tool, relative, without a deceptive character. Other step
// frames keep ADR 022's rule.
func TestInvocationToolStepsFollowTheStepRules(t *testing.T) {
	il := newInvocationLab(t)
	alice := il.invoker(t, "alice")
	vm := il.vm(t)
	op := il.workingStream(t, alice, vm, "steps")
	step := func(seq int64, name, label string) capsuleprotocol.OutputFrame {
		return capsuleprotocol.OutputFrame{Type: "step", Seq: seq, Step: name, State: capsuleprotocol.StepStarted, Label: label}
	}
	for _, bad := range []capsuleprotocol.OutputFrame{
		step(1, "tool.rm", ""), step(1, "tool.bash", "run.sh"), step(1, "tool.read", "../etc/passwd"),
		step(1, "tool.read", "/etc/passwd"), step(1, "tool.write", "invoice‮fdp.exe"), step(1, "tool.edit", "a​b.md"),
	} {
		if _, err := il.tr.AppendOutputStreamFromVM(t.Context(), vm, op, 1, []capsuleprotocol.OutputFrame{bad}, DefaultStreamLimits); !errors.Is(err, ErrInput) {
			t.Fatalf("frame %+v: %v", bad, err)
		}
	}
	good := []capsuleprotocol.OutputFrame{step(1, "tool.read", "plan/notes.md"), step(2, "tool.other", ""), step(3, "tool.bash", ""),
		step(4, "thinking", "\U0001F469‍\U0001F4BB coding")}
	if r := il.appendTo(t, vm, op, 1, good); r.Stored != len(good) {
		t.Fatal("valid steps", r)
	}
}
