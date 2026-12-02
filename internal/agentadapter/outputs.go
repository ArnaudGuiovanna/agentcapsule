package agentadapter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/harnessstore"
)

// Files an invocation's run returns (ADR 025). Each run of an invocation gets
// a new, empty directory, named in AGENTCAPSULE_OUTPUTS_DIR. When the run
// succeeds, the files at the top of the directory are checked, hashed and
// recorded with the run's output; they are then declared and sent in
// segments, and the outcome names those the platform stored. What is not
// returned is said in a last text part of the answer.

// producedPlatform is the platform's side of produced files; a platform
// without it returns none.
type producedPlatform interface {
	DeclareProducedFile(context.Context, capsuleprotocol.ProducedFile) (capsuleprotocol.ProducedReceipt, error)
	WriteProducedSegment(context.Context, capsuleprotocol.ProducedSegment) (capsuleprotocol.ProducedReceipt, error)
}

// Why an entry of the directory is not returned, as the answer says it.
const (
	skipFolder      = "a folder (archive it to return it)"
	skipSpecial     = "not a regular file"
	skipEmpty       = "empty"
	skipTooLarge    = "larger than 1 GiB"
	skipName        = "a name the platform does not accept"
	skipCount       = "more than 20 files"
	skipTotal       = "more than 2 GiB in all"
	skipUnreadable  = "unreadable"
	skipChanged     = "changed while it was sent"
	skipQuota       = "the organization's storage for returned files is full"
	skipRefused     = "refused by the platform"
	skipUnsupported = "this platform does not accept files from agents yet"
)

// maxNotedNames bounds the names the answer lists; the rest are counted.
// Collection records at most that many skipped entries, then one entry
// without a name whose size counts the others (skippedCount).
const maxNotedNames = 10

// outputLimits are those of ADR 025 §2: one file, all files, how many.
var outputLimits = struct {
	file, total int64
	count       int
}{capsuleprotocol.MaxProducedFileBytes, capsuleprotocol.MaxProducedBytes, capsuleprotocol.MaxProducedFiles}

// outputsDir is the directory of an invocation's run.
func (h *Engine) outputsDir(target string) string {
	return filepath.Join(h.home, ".agentcapsule", "outputs", safeName(target, "job"))
}

// freshOutputs makes the run's directory new and empty: a run that starts
// again after a restart does not see what the interrupted one left.
func freshOutputs(dir string) error {
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	return os.Mkdir(dir, 0o700)
}

// producedEntry is one entry of the directory as recorded: a file to return
// (position 0 to 19), or one skipped, with why. A skipped entry without a
// name counts, in size, the skipped entries not recorded.
type producedEntry struct {
	seq      int
	position int // -1 when skipped
	name     string
	size     int64
	sha256   string
	state    string // pending, sent or skipped
	fileID   string
	reason   string
}

// collectOutputs applies the rules of ADR 025 §1 to the directory, in byte
// order of the names. Hidden entries are ignored. Each file returned is read
// once for its digest and synced, so that a restart sends the same bytes.
// The first maxNotedNames skipped entries are kept, the others counted.
func collectOutputs(dir string) ([]producedEntry, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []producedEntry
	var total int64
	files, skipped, unnoted := 0, 0, 0
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue // hidden files, office lock files
		}
		entry := producedEntry{seq: len(out), position: -1, name: name, state: "skipped"}
		info, err := os.Lstat(filepath.Join(dir, name))
		switch {
		case err != nil:
			entry.reason = skipUnreadable
		case info.IsDir():
			entry.reason = skipFolder
		case !info.Mode().IsRegular():
			entry.reason = skipSpecial
		case !capsuleprotocol.ValidFileName(name):
			entry.reason = skipName
		case info.Size() < 1:
			entry.reason = skipEmpty
		case info.Size() > outputLimits.file:
			entry.reason = skipTooLarge
		case files >= outputLimits.count:
			entry.reason = skipCount
		case total+info.Size() > outputLimits.total:
			entry.reason = skipTotal
		default:
			sum, size, err := digestFile(filepath.Join(dir, name))
			if err != nil || size != info.Size() {
				entry.reason = skipUnreadable
				break
			}
			entry.position, entry.size, entry.sha256, entry.state = files, size, sum, "pending"
			files++
			total += size
		}
		if entry.state == "skipped" {
			if skipped++; skipped > maxNotedNames {
				unnoted++
				continue
			}
		}
		out = append(out, entry)
	}
	if unnoted > 0 {
		out = append(out, producedEntry{seq: len(out), position: -1, size: int64(unnoted), state: "skipped"})
	}
	if files > 0 {
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()
			d.Close()
		}
	}
	return out, nil
}

// openRegular opens a regular file without following a link. The open does
// not block: a FIFO put in the file's place would otherwise wait for a
// writer, holding the adapter. The file is checked as regular before any
// read, then made blocking again.
func openRegular(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return nil, nil, errors.Join(err, fs.ErrInvalid)
	}
	raw, err := f.SyscallConn()
	if err == nil {
		if cerr := raw.Control(func(fd uintptr) { err = syscall.SetNonblock(int(fd), false) }); cerr != nil {
			err = cerr
		}
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

// digestFile hashes a regular file and syncs it to the volume.
func digestFile(path string) (string, int64, error) {
	f, _, err := openRegular(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	if err = f.Sync(); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// recordOutputs stores the run's entries, in the transaction that records its output.
func recordOutputs(ctx context.Context, tx harnessstore.SQL, work string, entries []producedEntry) error {
	for _, e := range entries {
		if _, err := tx.ExecContext(ctx, `INSERT INTO adapter_files(work,seq,position,name,size,sha256,state,reason) VALUES(?,?,?,?,?,?,?,?)
            ON CONFLICT(work,seq) DO NOTHING`, work, e.seq, e.position, e.name, e.size, e.sha256, e.state, e.reason); err != nil {
			return err
		}
	}
	return nil
}

func (h *Engine) outputEntries(ctx context.Context, work string) ([]producedEntry, error) {
	var out []producedEntry
	err := h.store.Local(ctx, []string{"agent/" + h.agent}, func(tx harnessstore.SQL) error {
		rows, err := tx.QueryContext(ctx, `SELECT seq,position,name,size,sha256,state,file_id,reason FROM adapter_files WHERE work=? ORDER BY seq`, work)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e producedEntry
			if err = rows.Scan(&e.seq, &e.position, &e.name, &e.size, &e.sha256, &e.state, &e.fileID, &e.reason); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}

func (h *Engine) settleEntry(ctx context.Context, subjects []string, work string, e producedEntry) error {
	return h.store.Local(ctx, subjects, func(tx harnessstore.SQL) error {
		_, err := tx.ExecContext(ctx, `UPDATE adapter_files SET state=?,file_id=?,reason=? WHERE work=? AND seq=? AND state='pending'`,
			e.state, e.fileID, e.reason, work, e.seq)
		return err
	})
}

// errOutputsEnded reports that the invocation ended while its files were
// sent: its outcome is no longer expected, for the reason it carries.
type errOutputsEnded struct{ code string }

func (e errOutputsEnded) Error() string { return "invocation ended: " + e.code }

// sendOutputs sends the files of a work not yet sent, one at a time, and
// records each outcome. It returns the recorded entries once none is pending.
// A refusal that a retry cannot change skips the file; any other failure
// returns an error and the work is tried again later, from where the
// platform stopped.
func (h *Engine) sendOutputs(ctx context.Context, subjects []string, work, target string) ([]producedEntry, error) {
	entries, err := h.outputEntries(ctx, work)
	if err != nil {
		return nil, err
	}
	api, supported := h.platform.(producedPlatform)
	dir := h.outputsDir(target)
	for i := range entries {
		e := &entries[i]
		if e.state != "pending" {
			continue
		}
		if !supported {
			e.state, e.reason = "skipped", skipUnsupported
		} else if id, err := sendFile(ctx, api, dir, target, *e); err == nil {
			e.state, e.fileID = "sent", id
		} else {
			var remote *capsuleprotocol.PlatformError
			switch {
			case errors.Is(err, errFileChanged):
				e.state, e.reason = "skipped", skipChanged
			case !errors.As(err, &remote):
				return nil, err // the transport, or a protocol fault: again later
			case remote.Code == "quota_exceeded":
				e.state, e.reason = "skipped", skipQuota
			case remote.Code == "invalid":
				e.state, e.reason = "skipped", skipRefused
			case remote.Code == "conflict":
				e.state, e.reason = "skipped", skipChanged
			case remote.Code == "not_found":
				// A platform without the routes, or an invocation gone: the
				// outcome, posted without files, tells which.
				supported = false
				e.state, e.reason = "skipped", skipUnsupported
			case remote.Code == "expired" || remote.Code == "transition":
				return nil, errOutputsEnded{remote.Code}
			default:
				return nil, err
			}
		}
		if err := h.settleEntry(ctx, subjects, work, *e); err != nil {
			return nil, err
		}
	}
	return entries, nil
}

var errFileChanged = errors.New("produced file changed")

// sendFile declares one file and sends its segments from where the platform
// stopped. Each call has its own deadline.
func sendFile(ctx context.Context, api producedPlatform, dir, target string, e producedEntry) (string, error) {
	f, info, err := openRegular(filepath.Join(dir, e.name))
	if err != nil {
		return "", errors.Join(errFileChanged, err)
	}
	defer f.Close()
	if info.Size() != e.size {
		return "", errFileChanged
	}
	call := func(fn func(context.Context) (capsuleprotocol.ProducedReceipt, error)) (capsuleprotocol.ProducedReceipt, error) {
		c, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return fn(c)
	}
	r, err := call(func(c context.Context) (capsuleprotocol.ProducedReceipt, error) {
		return api.DeclareProducedFile(c, capsuleprotocol.ProducedFile{OperationID: target, Position: e.position, Name: e.name, Size: e.size, SHA256: e.sha256})
	})
	if err != nil {
		return "", err
	}
	buf := make([]byte, capsuleprotocol.ProducedSegmentBytes)
	defer clear(buf)
	for i := r.Received; i < r.Segments; i++ {
		n := int(min(e.size-int64(i)*capsuleprotocol.ProducedSegmentBytes, capsuleprotocol.ProducedSegmentBytes))
		if _, err = f.ReadAt(buf[:n], int64(i)*capsuleprotocol.ProducedSegmentBytes); err != nil {
			return "", errors.Join(errFileChanged, err)
		}
		if r, err = call(func(c context.Context) (capsuleprotocol.ProducedReceipt, error) {
			return api.WriteProducedSegment(c, capsuleprotocol.ProducedSegment{FileID: r.FileID, Index: i, Data: buf[:n]})
		}); err != nil {
			return "", err
		}
	}
	if r.State != capsuleprotocol.ProducedStored {
		return "", capsuleprotocol.ErrProtocol
	}
	return r.FileID, nil
}

// outputsNote is the last text part of an answer whose run left files that
// were not returned, or "" when there are none. At most 1,536 bytes.
func outputsNote(entries []producedEntry) string {
	var lines []string
	skipped := 0
	for _, e := range entries {
		if e.state != "skipped" {
			continue
		}
		if e.name == "" && e.reason == "" {
			skipped += int(e.size) // the entries not recorded
			continue
		}
		skipped++
		if len(lines) < maxNotedNames {
			lines = append(lines, fmt.Sprintf("- %s: %s", printableName(e.name), e.reason))
		}
	}
	if skipped == 0 {
		return ""
	}
	if skipped > len(lines) {
		lines = append(lines, fmt.Sprintf("- and %d more", skipped-len(lines)))
	}
	return "Files not returned:\n" + strings.Join(lines, "\n")
}

// printableName shows a name in an answer: valid UTF-8, no control or other
// deceptive character (capsuleprotocol.DeceptiveRune), at most 60 bytes.
func printableName(name string) string {
	name = strings.Map(func(r rune) rune {
		if capsuleprotocol.DeceptiveRune(r) {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(name, "?"))
	if len(name) <= 60 {
		return name
	}
	cut := name[:57]
	for !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut + "..."
}

// sentFiles are the IDs of the files the platform stored, in their order.
func sentFiles(entries []producedEntry) []string {
	var ids []string
	for _, e := range entries {
		if e.state == "sent" {
			ids = append(ids, e.fileID)
		}
	}
	return ids
}

// withNote adds the note to an answer. An answer that would not fit with it
// is replaced by its text form, which always does.
func withNote(content []capsuleprotocol.ContentPart, text, note string) []capsuleprotocol.ContentPart {
	if note == "" {
		return content
	}
	part := capsuleprotocol.ContentPart{Type: "text", Text: note}
	out := append(content[:len(content):len(content)], part)
	if (capsuleprotocol.OwnerMessage{Content: out}).Validate() == nil {
		return out
	}
	return []capsuleprotocol.ContentPart{{Type: "text", Text: text}, part}
}

// sweepOutputs removes the directories of runs whose work is no longer
// pending, and the records of their files: an earlier adapter may have
// stopped before removing them.
func (h *Engine) sweepOutputs(ctx context.Context) error {
	root := filepath.Join(h.home, ".agentcapsule", "outputs")
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	err = h.store.Local(ctx, []string{"agent/" + h.agent}, func(tx harnessstore.SQL) error {
		if _, err := tx.ExecContext(ctx, schema); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM adapter_files WHERE work NOT IN (SELECT id FROM adapter_work WHERE state='pending')`); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT target FROM adapter_work WHERE kind='invocation' AND state='pending'`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var target string
			if err = rows.Scan(&target); err != nil {
				return err
			}
			keep[safeName(target, "job")] = true
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !keep[e.Name()] {
			_ = os.RemoveAll(filepath.Join(root, e.Name()))
		}
	}
	return nil
}
