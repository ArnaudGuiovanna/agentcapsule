package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestItLeavesWhatItIsAskedForInItsOutputsDirectory(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	size := int64(3<<20 + 5)
	in := "write report.txt " + "3145733" + "\nlink link.txt report.txt\ndir site\nhello\n"
	if err := run(strings.NewReader(in), &out, dir); err != nil || out.String() != "files-agent made 3 entries\n" {
		t.Fatal(out.String(), err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "report.txt"))
	if err != nil || !bytes.Equal(got, Content("report.txt", size)) {
		t.Fatal("content", len(got), err)
	}
	if target, err := os.Readlink(filepath.Join(dir, "link.txt")); err != nil || target != "report.txt" {
		t.Fatal(target, err)
	}
	if info, err := os.Stat(filepath.Join(dir, "site")); err != nil || !info.IsDir() {
		t.Fatal(err)
	}
	if err := run(strings.NewReader(in), &out, ""); err == nil {
		t.Fatal("ran without an outputs directory")
	}
}
