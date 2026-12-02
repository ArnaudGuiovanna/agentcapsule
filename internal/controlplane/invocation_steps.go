package controlplane

import (
	"slices"
	"strings"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol/wire"
)

// validToolStep applies ADR 026's step rules to a tool step of an
// invocation's output stream, a step frame named tool.<tool> (review R3
// #12): a tool of the fixed list (wire.StepTools), and a label only for a
// file tool, which is then a path inside the workspace (wire.ValidStepPath:
// relative, no deceptive character). Any other frame keeps ADR 022's rule,
// which other harnesses use.
func validToolStep(f wire.OutputFrame) bool {
	tool, named := strings.CutPrefix(f.Step, "tool.")
	if f.Type != "step" || !named {
		return true
	}
	if !slices.Contains(wire.StepTools, tool) {
		return false
	}
	return f.Label == "" || slices.Contains(wire.FileTools, tool) && wire.ValidStepPath(f.Label)
}
