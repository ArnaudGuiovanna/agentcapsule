package wire

import (
	"strings"
	"testing"
)

// Characters that change how the text around them shows without being seen:
// bidi controls, zero-width and other format characters, C0 and C1 controls,
// line and paragraph separators.
var deceptive = []string{
	"\u202a", "\u202b", "\u202c", "\u202d", "\u202e", // embeddings and overrides
	"\u2066", "\u2067", "\u2068", "\u2069", // isolates
	"\u200e", "\u200f", "\u061c", // marks
	"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad", // zero-width, word joiner, BOM, soft hyphen
	"\u0085", "\u009b", "\u0080", // C1
	"\u2028", "\u2029", // separators
	"\x01", "\x7f",
}

// A new file's name is the one a person sees in a list or a download: it
// cannot hide what it is.
func TestNewFileNamesCannotDeceive(t *testing.T) {
	for _, ok := range []string{"Rapport été.pdf", "a", "notes.md", "archive.tar.gz", "CONTRACT.pdf", "console.log", "com10.txt", "lpt.txt",
		"auxiliary.md", "x.con", "😀 smile.png", " leading space.txt", "日本語.txt", "a b", "COM0", strings.Repeat("n", 200)} {
		if !ValidFileName(ok) {
			t.Fatalf("refused %q", ok)
		}
	}
	var bad []string
	for _, r := range deceptive {
		bad = append(bad, "invoice"+r+"fdp.exe", r+"name", "name"+r)
	}
	bad = append(bad, "", ".", "..", "a/b", `a\b`, "a\xffb", strings.Repeat("n", 201),
		"report.", "report ", "report. ", "report..",
		"CON", "con", "Con.txt", "PRN", "aux.tar.gz", "NUL", "nul.", "COM1", "com9.log", "LPT1", "lpt9.txt", "CON .txt")
	for _, name := range bad {
		if ValidFileName(name) {
			t.Fatalf("accepted %q", name)
		}
	}
	// A name stored under the older rule stays readable as an attachment.
	for _, old := range []string{"invoice\u202efdp.exe", "report.", "CON"} {
		if !ValidAttachmentName(old) {
			t.Fatalf("an older name %q is no longer readable", old)
		}
	}
}

// The host refuses a produced file with such a name: the agent chooses it.
func TestProducedFileNamesCannotDeceive(t *testing.T) {
	f := ProducedFile{OperationID: "op", Name: "report.pdf", Size: 1, SHA256: strings.Repeat("0", 64)}
	if f.Validate() != nil {
		t.Fatal("refused", f.Name)
	}
	for _, name := range []string{"invoice\u202efdp.exe", "a\u200bb.pdf", "csi\u009b.txt", "line\u2028.txt", "dot.", "space ", "CON", "lpt3.txt"} {
		f.Name = name
		if f.Validate() == nil {
			t.Fatalf("accepted %q", name)
		}
	}
}

// Briefs and step paths keep no deceptive character either; a brief keeps
// its line feeds.
func TestBriefsAndPathsCannotDeceive(t *testing.T) {
	for _, r := range deceptive {
		if ValidBrief("Review" + r + " the budget") {
			t.Fatalf("brief accepted %q", r)
		}
		if ValidStepPath("reports/a" + r + "b.md") {
			t.Fatalf("path accepted %q", r)
		}
	}
	if !ValidBrief("two\nlines") || !ValidStepPath("reports/q3 summary.md") {
		t.Fatal("refused a plain brief or path")
	}
	j := WorkJournal{Run: 1, Outcome: "completed", Created: 1, Complete: true, Changes: []JournalChange{{Change: "created", Path: "x\u2066y\u2069.md"}}}
	if j.Validate() == nil {
		t.Fatal("journal accepted a deceptive path")
	}
	s := ActivityStep{Run: 1, Seq: 1, Call: 1, Tool: "write", Phase: "start", Path: "report\u202etxt.exe"}
	if s.Validate() == nil {
		t.Fatal("step accepted a deceptive path")
	}
}
