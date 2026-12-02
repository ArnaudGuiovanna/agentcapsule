package agentadapter

import (
	"encoding/json"
	"slices"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol/wire"
)

// The steps of a run (ADR 026). The agent's reader writes one JSON object per
// line on the descriptor that AGENTCAPSULE_STEPS_FD names; the adapter keeps
// only the step's form: a tool from a fixed list, its phase, its outcome and
// duration, and for a file tool the path relative to the workspace. Any
// other field (an argument, a command, a content) is never read.
const (
	// StepsFD is the descriptor of a command's steps.
	StepsFD = 3
	// maxStepLine bounds a line of the reader; a longer line is dropped.
	maxStepLine = 1024
	// maxRunStepLines bounds the lines read from one run; the rest is
	// drained and dropped.
	maxRunStepLines = 1000
)

// Step is one step of a run: the start or the end of one tool call.
type Step struct {
	Call       int    `json:"call"`
	Tool       string `json:"tool"`
	Phase      string `json:"phase"`
	Status     string `json:"status,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	Path       string `json:"path,omitempty"`
}

// parseStep reads one line of the reader. A tool outside the list is
// "other"; a path that is not a workspace path, or on a tool that is not a
// file tool, is dropped; a line without a call number or a phase is.
func parseStep(line []byte) (Step, bool) {
	var in Step
	if len(line) > maxStepLine || json.Unmarshal(line, &in) != nil {
		return Step{}, false
	}
	s := Step{Call: in.Call, Tool: in.Tool, Phase: in.Phase}
	if !slices.Contains(wire.StepTools, s.Tool) {
		s.Tool = "other"
	}
	switch s.Phase {
	case "start":
	case "end":
		s.Status = "error"
		if in.Status == "ok" {
			s.Status = "ok"
		}
		s.DurationMS = min(max(in.DurationMS, 0), wire.MaxStepDurationMS)
	default:
		return Step{}, false
	}
	if slices.Contains(wire.FileTools, s.Tool) && wire.ValidStepPath(in.Path) {
		s.Path = in.Path
	}
	check := wire.ActivityStep{Run: 1, Seq: 1, Call: s.Call, Tool: s.Tool, Phase: s.Phase, Status: s.Status, DurationMS: s.DurationMS, Path: s.Path}
	if check.Validate() != nil {
		return Step{}, false
	}
	return s, true
}
