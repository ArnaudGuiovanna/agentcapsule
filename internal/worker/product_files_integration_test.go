//go:build linux && cgo && kvm_integration && kvm_product_integration

package worker

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// A command agent (examples/files-agent, packed with capsule-adapter by
// scripts/build-a2a-harness.py --example files-agent) runs in a jailed
// microVM and returns the files it leaves in its outputs directory (ADR 025):
// capsule-adapter collects them after the run, declares them and sends them
// in segments through capsule-init's bridge and the platform channel; the
// worker stores them sealed and checks the digest the guest declared; the
// outcome names them. What may not be returned (a link, a folder) is named
// in the answer; a hidden file is not.
func TestProductWorkerTenantAgentReturnsFiles(t *testing.T) {
	pkg := os.Getenv("AGENTCAPSULE_KVM_FILES_HARNESS")
	if pkg == "" {
		t.Fatal("AGENTCAPSULE_KVM_FILES_HARNESS must name the files-agent package (verify-product-guest.py --files-harness)")
	}
	l := newRegistryLab(t)
	ref := l.importPackage(pkg, "acme/files-agent", "1.0.0")
	agent := l.createOn("files", "files-agent", "1.0.0").AgentID
	l.bootsFrom(agent, ref, 1)

	const big = 48 << 20
	start := time.Now()
	answer := l.ask(agent, "files-1", fmt.Sprintf("write report.txt %d\nwrite notes.md 17\nlink notes-link.md notes.md\ndir site\nwrite .hidden 3\n", big))
	t.Logf("a %d MiB file and a small one returned in %s", big>>20, time.Since(start).Round(time.Millisecond))
	for _, want := range []string{"files-agent made 5 entries", "Files not returned:", "- notes-link.md: not a regular file", "- site: a folder"} {
		if !strings.Contains(answer, want) {
			t.Fatal("the answer does not say", want, answer)
		}
	}
	if strings.Contains(answer, ".hidden") || strings.Contains(answer, "report.txt") {
		t.Fatal("the answer names a hidden or a returned file", answer)
	}
	content := func(name string, size int) string {
		line := []byte("files-agent " + name + "\n")
		sum := sha256.Sum256(bytes.Repeat(line, size/len(line)+1)[:size])
		return hex.EncodeToString(sum[:])
	}
	type file struct {
		name, digest, status, mediaType string
		position                        int
		size                            int64
		segments, stored                int
	}
	rows, err := l.db.Query(t.Context(), `SELECT f.name,encode(f.sha256,'hex'),f.status,f.media_type,f.position,f.size_bytes,f.segments,
            (SELECT count(*) FROM produced_file_segments s WHERE s.file_id=f.id)
        FROM produced_files f WHERE f.agent_id=$1 ORDER BY f.position`, agent)
	if err != nil {
		t.Fatal(err)
	}
	var got []file
	for rows.Next() {
		var f file
		if err = rows.Scan(&f.name, &f.digest, &f.status, &f.mediaType, &f.position, &f.size, &f.segments, &f.stored); err != nil {
			t.Fatal(err)
		}
		got = append(got, f)
	}
	rows.Close()
	want := []file{
		{name: "notes.md", digest: content("notes.md", 17), status: "ready", mediaType: "text/markdown", position: 0, size: 17, segments: 1, stored: 1},
		{name: "report.txt", digest: content("report.txt", big), status: "ready", mediaType: "text/plain", position: 1, size: big, segments: big / (512 << 10), stored: big / (512 << 10)},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("stored files\n got %v\nwant %v", got, want)
	}

	// After sleep and wake, a new run starts with an empty directory: the
	// files of the first run are not returned twice.
	l.lifecycle(agent, "sleep", "files-sleep")
	l.lifecycle(agent, "wake", "files-wake")
	if answer = l.ask(agent, "files-2", "write again.csv 5\n"); !strings.Contains(answer, "files-agent made 1 entries") || strings.Contains(answer, "Files not returned") {
		t.Fatal("second run", answer)
	}
	var count int
	if err = l.db.QueryRow(t.Context(), `SELECT count(*) FROM produced_files WHERE agent_id=$1 AND status='ready'`, agent).Scan(&count); err != nil || count != 3 {
		t.Fatal("ready files after the second run", count, err)
	}
}
