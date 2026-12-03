package agentadapter

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol/wire"
)

// The journal of a request's run (ADR 026): what changed in the agent's
// workspace, by name, size and modification time. Paths only, never
// content; symbolic links are not followed.
const (
	maxSnapshotEntries = 10000
	maxSnapshotDepth   = 32
	// snapshotChunk bounds the entries read from a directory at a time.
	snapshotChunk = 256
)

// readDirChunk reads at most n entries of a directory; tests count them.
var readDirChunk = (*os.File).ReadDir

type fileState struct {
	Size  int64 `json:"s"`
	MTime int64 `json:"m"`
}

// workspaceSnapshot is the regular files of a workspace, by path relative
// to it. An incomplete snapshot stopped at its bound: Last is the last path
// it visited, in walk order, and every path before it was visited. Last is
// "" when nothing could be visited.
type workspaceSnapshot struct {
	Files    map[string]fileState `json:"files"`
	Complete bool                 `json:"complete"`
	Last     string               `json:"last,omitempty"`
}

// walkBefore orders paths as the snapshot visits them (as fs.WalkDir does):
// component by component, a directory before what it holds.
func walkBefore(a, b string) bool {
	pa, pb := strings.Split(a, "/"), strings.Split(b, "/")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return len(pa) < len(pb)
}

// takeSnapshot reads root's regular files, skipping skip (the adapter's own
// directory) and what lies deeper than maxSnapshotDepth. A missing root is
// an empty workspace. At most maxSnapshotEntries entries are read in all: a
// directory is read in chunks, up to what the bound has left once the
// entries already read are counted; a wider directory is not read, and the
// snapshot stops at it.
func takeSnapshot(root, skip string) workspaceSnapshot {
	snap := workspaceSnapshot{Files: map[string]fileState{}, Complete: true}
	info, err := os.Lstat(root)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return snap
	case err != nil:
		snap.Complete = false
		return snap
	case !info.IsDir():
		return snap // not followed: an empty workspace
	}
	read := 0 // entries read, visited or still to visit
	var walk func(dir, rel string) bool
	walk = func(dir, rel string) bool {
		list, wide, err := readDirBounded(dir, maxSnapshotEntries-read)
		read += len(list)
		if wide {
			snap.Complete, snap.Last = false, rel
			return false
		}
		if err != nil {
			snap.Complete = false // unreadable: compared as far as it was read
			return true
		}
		slices.SortFunc(list, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
		for _, d := range list {
			path := filepath.Join(dir, d.Name())
			if path == skip {
				continue
			}
			name := d.Name()
			if rel != "" {
				name = rel + "/" + name
			}
			snap.Last = name
			if d.IsDir() {
				if strings.Count(name, "/")+1 >= maxSnapshotDepth {
					snap.Complete = false
					continue
				}
				if !walk(path, name) {
					return false
				}
				continue
			}
			if !d.Type().IsRegular() {
				continue
			}
			info, err := d.Info()
			if err != nil {
				snap.Complete = false
				continue
			}
			snap.Files[name] = fileState{Size: info.Size(), MTime: info.ModTime().UnixNano()}
		}
		return true
	}
	if walk(root, "") && snap.Complete {
		snap.Last = ""
	}
	return snap
}

// readDirBounded reads the entries of dir, in chunks, without following a
// link. wide reports a directory of more than limit entries: it is not read
// further, and none of its entries is returned.
func readDirBounded(dir string, limit int) (list []fs.DirEntry, wide bool, err error) {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	for len(list) <= limit {
		chunk, err := readDirChunk(f, min(snapshotChunk, limit+1-len(list)))
		list = append(list, chunk...)
		if errors.Is(err, io.EOF) {
			return list, false, nil
		}
		if err != nil {
			return nil, false, err
		}
	}
	return nil, true, nil
}

// compareSnapshots is the journal from before to after: the counts of every
// change compared, at most wire.MaxJournalChanges of them listed by path.
// When a snapshot stopped at its bound, only the paths both visited are
// compared. A path the journal cannot carry is counted, not listed.
func compareSnapshots(before, after workspaceSnapshot) wire.WorkJournal {
	j := wire.WorkJournal{Complete: before.Complete && after.Complete, Changes: []wire.JournalChange{}}
	bound := ""
	switch {
	case !before.Complete && !after.Complete:
		bound = before.Last
		if walkBefore(after.Last, bound) {
			bound = after.Last
		}
	case !before.Complete:
		bound = before.Last
	case !after.Complete:
		bound = after.Last
	}
	// Past an incomplete snapshot's Last nothing is compared; an empty Last
	// leaves nothing to compare.
	bounded := !j.Complete
	inBound := func(p string) bool { return !bounded || p == bound || walkBefore(p, bound) }
	var changes []wire.JournalChange
	note := func(change, path string, size int64) {
		switch change {
		case "created":
			j.Created++
		case "modified":
			j.Modified++
		case "deleted":
			j.Deleted++
		}
		if wire.ValidStepPath(path) {
			changes = append(changes, wire.JournalChange{Change: change, Path: path, SizeBytes: size})
		} else {
			j.Complete = false
		}
	}
	for path, now := range after.Files {
		if !inBound(path) {
			continue
		}
		was, existed := before.Files[path]
		switch {
		case !existed:
			note("created", path, now.Size)
		case was != now:
			note("modified", path, now.Size)
		}
	}
	for path, was := range before.Files {
		if _, kept := after.Files[path]; !kept && inBound(path) {
			note("deleted", path, was.Size)
		}
	}
	slices.SortFunc(changes, func(a, b wire.JournalChange) int { return strings.Compare(a.Path, b.Path) })
	if len(changes) > wire.MaxJournalChanges {
		changes, j.Complete = changes[:wire.MaxJournalChanges], false
	}
	j.Created, j.Modified, j.Deleted = min(j.Created, wire.MaxJournalCount), min(j.Modified, wire.MaxJournalCount), min(j.Deleted, wire.MaxJournalCount)
	j.Changes = append(j.Changes, changes...)
	return j
}

// workspaceRoot is the directory a journal covers, and the adapter's own
// directory it skips.
func (h *Engine) workspaceRoot() (string, string) {
	root := h.workspace
	if root == "" {
		root = h.home
	}
	return root, filepath.Join(h.home, ".agentcapsule")
}

// WatchWorkspace names the directory the journal of a request covers (the
// adapter's workspace setting); the agent's home otherwise.
func (h *Engine) WatchWorkspace(dir string) {
	if dir != "" && filepath.IsAbs(dir) {
		h.workspace = filepath.Clean(dir)
	}
}
