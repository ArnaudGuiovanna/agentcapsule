package agentadapter

import (
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol/wire"
)

// The journal of a request's run (ADR 026): what changed in the agent's
// workspace, by name, size and modification time. Paths only, never
// content; symbolic links are not followed.
const (
	maxSnapshotEntries = 10000
	maxSnapshotDepth   = 32
)

type fileState struct {
	Size  int64 `json:"s"`
	MTime int64 `json:"m"`
}

// workspaceSnapshot is the regular files of a workspace, by path relative
// to it. An incomplete snapshot stopped at its bound: Last is the last path
// it visited, in walk order.
type workspaceSnapshot struct {
	Files    map[string]fileState `json:"files"`
	Complete bool                 `json:"complete"`
	Last     string               `json:"last,omitempty"`
}

// walkBefore orders paths as fs.WalkDir visits them: component by
// component, a directory before what it holds.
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
// an empty workspace.
func takeSnapshot(root, skip string) workspaceSnapshot {
	snap := workspaceSnapshot{Files: map[string]fileState{}, Complete: true}
	entries := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if path == root {
			if err != nil {
				return err
			}
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if err != nil {
			snap.Complete = false // unreadable: compared as far as it was read
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if path == skip {
			return fs.SkipDir
		}
		entries++
		if entries > maxSnapshotEntries {
			snap.Complete = false
			return fs.SkipAll
		}
		snap.Last = rel
		if d.IsDir() {
			if strings.Count(rel, "/")+1 >= maxSnapshotDepth {
				snap.Complete = false
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			snap.Complete = false
			return nil
		}
		snap.Files[rel] = fileState{Size: info.Size(), MTime: info.ModTime().UnixNano()}
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		snap.Complete = false
	}
	if snap.Complete {
		snap.Last = ""
	}
	return snap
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
	inBound := func(p string) bool { return bound == "" || p == bound || walkBefore(p, bound) }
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
