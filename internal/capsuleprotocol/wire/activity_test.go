package wire

import (
	"strings"
	"testing"
)

// A brief is a short plain text a person may read: bounded in characters and
// bytes, without control characters other than the line feed.
func TestBriefBounds(t *testing.T) {
	for _, ok := range []string{"Review the Q3 budget summary.", "two\nlines", strings.Repeat("é", MaxBriefRunes), strings.Repeat("a", MaxBriefRunes), strings.Repeat("😀", MaxBriefRunes)} {
		if !ValidBrief(ok) {
			t.Fatalf("refused brief of %d bytes", len(ok))
		}
	}
	for _, bad := range []string{"", " \n ", strings.Repeat("a", MaxBriefRunes+1), strings.Repeat("😀", MaxBriefRunes+1), "tab\there", "nul\x00", "bell\a", "\xff\xfe", "cr\r\n"} {
		if ValidBrief(bad) {
			t.Fatalf("accepted brief %q", bad)
		}
	}
}

// A step path is relative to the workspace, normalized, without control
// characters, and short.
func TestStepPaths(t *testing.T) {
	for _, ok := range []string{"a.md", "reports/q3 summary.docx", "dir/sub/x", ".gitignore", "a\\b", strings.Repeat("x", MaxStepPathBytes)} {
		if !ValidStepPath(ok) {
			t.Fatalf("refused %q", ok)
		}
	}
	for _, bad := range []string{"", "/etc/passwd", "../x", "a/../b", "./a", "a/./b", "a//b", "a/", "x\ny", "x\x00", strings.Repeat("x", MaxStepPathBytes+1), "\xff"} {
		if ValidStepPath(bad) {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestActivityStepRules(t *testing.T) {
	start := ActivityStep{Run: 1, Seq: 1, Call: 1, Tool: "write", Phase: "start", Path: "notes.md"}
	end := ActivityStep{Run: 1, Seq: 2, Call: 1, Tool: "write", Phase: "end", Status: "ok", DurationMS: 5, Path: "notes.md"}
	bash := ActivityStep{Run: 1, Seq: 3, Call: 2, Tool: "bash", Phase: "end", Status: "error", DurationMS: 0}
	for _, s := range []ActivityStep{start, end, bash, {Run: 1, Seq: 4, Call: 3, Tool: "other", Phase: "start"}} {
		if err := s.Validate(); err != nil {
			t.Fatal(s, err)
		}
	}
	bad := map[string]ActivityStep{
		"unknown tool":       {Run: 1, Seq: 1, Call: 1, Tool: "python", Phase: "start"},
		"status on start":    {Run: 1, Seq: 1, Call: 1, Tool: "bash", Phase: "start", Status: "ok"},
		"no status on end":   {Run: 1, Seq: 1, Call: 1, Tool: "bash", Phase: "end"},
		"bad status":         {Run: 1, Seq: 1, Call: 1, Tool: "bash", Phase: "end", Status: "done"},
		"duration on start":  {Run: 1, Seq: 1, Call: 1, Tool: "bash", Phase: "start", DurationMS: 3},
		"path on bash":       {Run: 1, Seq: 1, Call: 1, Tool: "bash", Phase: "start", Path: "x.sh"},
		"absolute path":      {Run: 1, Seq: 1, Call: 1, Tool: "read", Phase: "start", Path: "/etc/passwd"},
		"phase":              {Run: 1, Seq: 1, Call: 1, Tool: "read", Phase: "update"},
		"run":                {Run: 0, Seq: 1, Call: 1, Tool: "read", Phase: "start"},
		"seq":                {Run: 1, Seq: 0, Call: 1, Tool: "read", Phase: "start"},
		"call":               {Run: 1, Seq: 1, Call: 0, Tool: "read", Phase: "start"},
		"negative duration":  {Run: 1, Seq: 1, Call: 1, Tool: "read", Phase: "end", Status: "ok", DurationMS: -1},
		"too long duration":  {Run: 1, Seq: 1, Call: 1, Tool: "read", Phase: "end", Status: "ok", DurationMS: MaxStepDurationMS + 1},
		"run too large":      {Run: MaxActivityRuns + 1, Seq: 1, Call: 1, Tool: "read", Phase: "start"},
		"seq too large":      {Run: 1, Seq: MaxRunSteps + 1, Call: 1, Tool: "read", Phase: "start"},
		"call too large":     {Run: 1, Seq: 1, Call: MaxRunSteps + 1, Tool: "read", Phase: "start"},
		"uppercase tool":     {Run: 1, Seq: 1, Call: 1, Tool: "Read", Phase: "start"},
		"empty tool":         {Run: 1, Seq: 1, Call: 1, Phase: "start"},
		"path with newline":  {Run: 1, Seq: 1, Call: 1, Tool: "edit", Phase: "start", Path: "a\nb"},
		"path parent":        {Run: 1, Seq: 1, Call: 1, Tool: "edit", Phase: "start", Path: "../secret"},
		"path on agent_ask":  {Run: 1, Seq: 1, Call: 1, Tool: "agent_ask", Phase: "start", Path: "q.md"},
		"path on other tool": {Run: 1, Seq: 1, Call: 1, Tool: "other", Phase: "start", Path: "q.md"},
	}
	for name, s := range bad {
		if s.Validate() == nil {
			t.Fatal("accepted", name)
		}
	}
}

func TestRequestActivityShape(t *testing.T) {
	steps := make([]ActivityStep, MaxActivitySteps+1)
	for i := range steps {
		steps[i] = ActivityStep{Run: 1, Seq: i + 1, Call: i + 1, Tool: "bash", Phase: "start"}
	}
	journal := &WorkJournal{Run: 1, Outcome: "completed", Created: 1, Complete: true, Changes: []JournalChange{{Change: "created", Path: "a.md", SizeBytes: 3}}}
	for name, a := range map[string]RequestActivity{
		"steps":   {Steps: steps[:MaxActivitySteps]},
		"journal": {Journal: journal},
	} {
		if err := a.Validate(); err != nil {
			t.Fatal(name, err)
		}
	}
	for name, a := range map[string]RequestActivity{
		"empty":           {},
		"both":            {Steps: steps[:1], Journal: journal},
		"too many steps":  {Steps: steps},
		"invalid step":    {Steps: []ActivityStep{{Run: 1, Seq: 1, Call: 1, Tool: "nope", Phase: "start"}}},
		"invalid journal": {Journal: &WorkJournal{Run: 1, Outcome: "maybe"}},
	} {
		if a.Validate() == nil {
			t.Fatal("accepted", name)
		}
	}
}

func TestWorkJournalRules(t *testing.T) {
	ok := WorkJournal{Run: 2, Outcome: "failed", Created: 1, Modified: 1, Deleted: 1, Complete: true, Changes: []JournalChange{
		{Change: "created", Path: "a/new.md", SizeBytes: 10}, {Change: "deleted", Path: "b.txt", SizeBytes: 0}, {Change: "modified", Path: "c.txt", SizeBytes: 1}}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	cut := WorkJournal{Run: 1, Outcome: "completed", Created: 500, Complete: false}
	if err := cut.Validate(); err != nil {
		t.Fatal("a journal whose list was cut", err)
	}
	many := make([]JournalChange, MaxJournalChanges+1)
	for i := range many {
		many[i] = JournalChange{Change: "created", Path: "f" + strings.Repeat("x", i%10) + string(rune('a'+i%26)), SizeBytes: 1}
	}
	for name, j := range map[string]WorkJournal{
		"outcome":          {Run: 1, Outcome: "replied"},
		"run":              {Run: 0, Outcome: "completed"},
		"change":           {Run: 1, Outcome: "completed", Created: 1, Changes: []JournalChange{{Change: "renamed", Path: "a"}}},
		"path":             {Run: 1, Outcome: "completed", Created: 1, Changes: []JournalChange{{Change: "created", Path: "/abs"}}},
		"size":             {Run: 1, Outcome: "completed", Created: 1, Changes: []JournalChange{{Change: "created", Path: "a", SizeBytes: -1}}},
		"counts below":     {Run: 1, Outcome: "completed", Created: 0, Changes: []JournalChange{{Change: "created", Path: "a"}}},
		"negative count":   {Run: 1, Outcome: "completed", Deleted: -1},
		"count too large":  {Run: 1, Outcome: "completed", Modified: MaxJournalCount + 1},
		"too many changes": {Run: 1, Outcome: "completed", Created: len(many), Changes: many},
		"duplicate path":   {Run: 1, Outcome: "completed", Created: 2, Changes: []JournalChange{{Change: "created", Path: "a"}, {Change: "created", Path: "a"}}},
		"complete but cut": {Run: 1, Outcome: "completed", Created: 2, Complete: true, Changes: []JournalChange{{Change: "created", Path: "a"}}},
	} {
		if j.Validate() == nil {
			t.Fatal("accepted", name)
		}
	}
}
