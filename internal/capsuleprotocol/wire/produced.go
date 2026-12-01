package wire

import (
	"regexp"
	"slices"
)

// Files an agent returns with an invocation's answer (ADR 025). The adapter
// declares each one, then sends it in segments, in order; the completion names
// the files it returns.
const (
	ProducedSegmentBytes = 512 << 10
	MaxProducedFileBytes = 1 << 30
	MaxProducedSegments  = MaxProducedFileBytes / ProducedSegmentBytes
	MaxProducedFiles     = 20
	MaxProducedBytes     = 2 << 30
)

// Produced file states, as a receipt gives them: still being sent, or every
// segment stored and checked against the declared digest.
const (
	ProducedUploading = "uploading"
	ProducedStored    = "stored"
)

var (
	producedFileID = regexp.MustCompile(`^file_[0-9a-f]{32}$`)
	sha256Hex      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func ValidProducedFileID(id string) bool { return producedFileID.MatchString(id) }

// ProducedSegments is the number of segments of a file of size bytes.
func ProducedSegments(size int64) int {
	return int((size + ProducedSegmentBytes - 1) / ProducedSegmentBytes)
}

// ProducedFile declares one file of an invocation's answer: its position in
// the run's list (0 to MaxProducedFiles-1), its name, size and SHA-256.
type ProducedFile struct {
	OperationID string `json:"operation_id"`
	Position    int    `json:"position"`
	Name        string `json:"name"`
	Size        int64  `json:"size"`
	SHA256      string `json:"sha256"`
}

func (f ProducedFile) Validate() error {
	if f.OperationID == "" || len(f.OperationID) > 100 || f.Position < 0 || f.Position >= MaxProducedFiles ||
		!ValidAttachmentName(f.Name) || f.Size < 1 || f.Size > MaxProducedFileBytes || !sha256Hex.MatchString(f.SHA256) {
		return ErrProtocol
	}
	return nil
}

// ProducedSegment is one segment of a declared file: every segment but the
// last holds ProducedSegmentBytes.
type ProducedSegment struct {
	FileID string `json:"file_id"`
	Index  int    `json:"index"`
	Data   []byte `json:"data"`
}

func (s ProducedSegment) Validate() error {
	if !ValidProducedFileID(s.FileID) || s.Index < 0 || s.Index >= MaxProducedSegments || len(s.Data) < 1 || len(s.Data) > ProducedSegmentBytes {
		return ErrProtocol
	}
	return nil
}

// ProducedReceipt is where a file stands on the host: how many of its
// segments are stored, and whether it is complete and checked.
type ProducedReceipt struct {
	FileID   string `json:"file_id"`
	Segments int    `json:"segments"`
	Received int    `json:"received"`
	State    string `json:"state"`
}

func (r ProducedReceipt) Validate() error {
	if !ValidProducedFileID(r.FileID) || r.Segments < 1 || r.Segments > MaxProducedSegments || r.Received < 0 || r.Received > r.Segments ||
		(r.State == ProducedStored) != (r.Received == r.Segments) || r.State != ProducedStored && r.State != ProducedUploading {
		return ErrProtocol
	}
	return nil
}

// validProducedList accepts at most MaxProducedFiles distinct file IDs.
func validProducedList(ids []string) bool {
	if len(ids) > MaxProducedFiles {
		return false
	}
	for i, id := range ids {
		if !ValidProducedFileID(id) || slices.Contains(ids[:i], id) {
			return false
		}
	}
	return true
}
