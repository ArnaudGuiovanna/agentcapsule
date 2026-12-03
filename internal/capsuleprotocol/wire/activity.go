package wire

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// The visibility of requests between agents (ADR 026): a brief the requesting
// agent writes, the steps of the recipient's run and the journal of its
// workspace. None of them ever carries a tool's arguments, a command, a
// file's content or a result.
const (
	// MaxBriefRunes bounds a brief in characters; 500 characters of at most
	// four bytes are MaxBriefBytes.
	MaxBriefRunes = 500
	MaxBriefBytes = 2000
	// MaxStepPathBytes bounds a step's or a journal's path.
	MaxStepPathBytes = 256
	// MaxActivitySteps bounds the steps of one activity call.
	MaxActivitySteps = 50
	// MaxActivityRuns bounds the runs of one request's work, and MaxRunSteps
	// the steps and the tool calls of one run.
	MaxActivityRuns = 1000
	MaxRunSteps     = 100000
	// MaxStepDurationMS bounds a step's duration: one day.
	MaxStepDurationMS = 86400000
	// MaxJournalChanges bounds the changes a journal lists, MaxJournalCount
	// each of its counts.
	MaxJournalChanges = 200
	MaxJournalCount   = 1000000
)

// StepTools are the tools a step may name. A harness reports any other tool
// as "other".
var StepTools = []string{"read", "write", "edit", "bash", "grep", "find", "ls", "agent_discover", "agent_ask", "agent_request_status", "other"}

// FileTools are the tools whose steps may carry a path.
var FileTools = []string{"read", "write", "edit"}

// ValidBrief accepts 1 to MaxBriefRunes characters of valid UTF-8 that are not
// all blank, without a deceptive character (DeceptiveRune) other than the
// line feed.
func ValidBrief(s string) bool {
	if s == "" || len(s) > MaxBriefBytes || !utf8.ValidString(s) || utf8.RuneCountInString(s) > MaxBriefRunes || strings.TrimSpace(s) == "" {
		return false
	}
	return strings.IndexFunc(s, func(r rune) bool { return r != '\n' && DeceptiveRune(r) }) < 0
}

// ValidStepPath accepts a path relative to the workspace: 1 to
// MaxStepPathBytes bytes of valid UTF-8 without a deceptive character
// (DeceptiveRune), whose components are neither empty, "." nor "..".
func ValidStepPath(p string) bool {
	if p == "" || len(p) > MaxStepPathBytes || !utf8.ValidString(p) || strings.IndexFunc(p, DeceptiveRune) >= 0 {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// ActivityStep is one step of the run working on a request: the start or the
// end of one tool call. Run numbers the runs of the request's work from 1 (a
// run starts again after a restart); Seq numbers the run's steps from 1 and
// Call its tool calls; a start and its end share their Call.
type ActivityStep struct {
	Run        int    `json:"run"`
	Seq        int    `json:"seq"`
	Call       int    `json:"call"`
	Tool       string `json:"tool"`
	Phase      string `json:"phase"`
	Status     string `json:"status,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	Path       string `json:"path,omitempty"`
}

func (s ActivityStep) Validate() error {
	if s.Run < 1 || s.Run > MaxActivityRuns || s.Seq < 1 || s.Seq > MaxRunSteps || s.Call < 1 || s.Call > MaxRunSteps || !slices.Contains(StepTools, s.Tool) {
		return ErrProtocol
	}
	switch s.Phase {
	case "start":
		if s.Status != "" || s.DurationMS != 0 {
			return ErrProtocol
		}
	case "end":
		if s.Status != "ok" && s.Status != "error" || s.DurationMS < 0 || s.DurationMS > MaxStepDurationMS {
			return ErrProtocol
		}
	default:
		return ErrProtocol
	}
	if s.Path != "" && (!slices.Contains(FileTools, s.Tool) || !ValidStepPath(s.Path)) {
		return ErrProtocol
	}
	return nil
}

// JournalChange is one file of the workspace that a run created, modified or
// deleted. SizeBytes is its size after the run, or before it when deleted.
type JournalChange struct {
	Change    string `json:"change"`
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
}

// WorkJournal is what a run changed in the recipient's workspace, and the
// run's outcome. Its counts cover every change compared; Changes lists at
// most MaxJournalChanges of them, sorted by path. Complete is false when a
// snapshot stopped at its bound or the list was cut.
type WorkJournal struct {
	Run      int             `json:"run"`
	Outcome  string          `json:"outcome"`
	Created  int             `json:"created"`
	Modified int             `json:"modified"`
	Deleted  int             `json:"deleted"`
	Complete bool            `json:"complete"`
	Changes  []JournalChange `json:"changes"`
}

func (j WorkJournal) Validate() error {
	if j.Run < 1 || j.Run > MaxActivityRuns || j.Outcome != "completed" && j.Outcome != "failed" || len(j.Changes) > MaxJournalChanges {
		return ErrProtocol
	}
	counts := map[string]int{"created": j.Created, "modified": j.Modified, "deleted": j.Deleted}
	for _, n := range counts {
		if n < 0 || n > MaxJournalCount {
			return ErrProtocol
		}
	}
	listed := map[string]int{}
	for i, c := range j.Changes {
		if _, known := counts[c.Change]; !known || !ValidStepPath(c.Path) || c.SizeBytes < 0 {
			return ErrProtocol
		}
		if i > 0 && j.Changes[i-1].Path >= c.Path {
			return ErrProtocol // sorted, each path once
		}
		listed[c.Change]++
	}
	for change, n := range listed {
		if n > counts[change] {
			return ErrProtocol
		}
	}
	if j.Complete && len(j.Changes) != j.Created+j.Modified+j.Deleted {
		return ErrProtocol
	}
	return nil
}

// RequestActivity is one activity call: a batch of steps, or the journal.
type RequestActivity struct {
	Steps   []ActivityStep `json:"steps,omitempty"`
	Journal *WorkJournal   `json:"journal,omitempty"`
}

func (a RequestActivity) Validate() error {
	if (len(a.Steps) == 0) == (a.Journal == nil) || len(a.Steps) > MaxActivitySteps {
		return ErrProtocol
	}
	for _, s := range a.Steps {
		if err := s.Validate(); err != nil {
			return err
		}
	}
	if a.Journal != nil {
		return a.Journal.Validate()
	}
	return nil
}
