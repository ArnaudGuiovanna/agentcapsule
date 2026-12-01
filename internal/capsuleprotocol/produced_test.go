//go:build linux

package capsuleprotocol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// producedFake keeps declared files in memory, as the host would: in order,
// with replays of stored segments acknowledged.
type producedFake struct {
	platformFake
	mu    sync.Mutex
	files map[string]*producedFakeFile
	// wrongSegments makes a declaration answer a segment count that does not
	// match the declared size.
	wrongSegments bool
}

type producedFakeFile struct {
	decl ProducedFile
	data []byte
	n    int
}

func (f *producedFake) DeclareProducedFile(_ context.Context, in ProducedFile) (ProducedReceipt, error) {
	f.calls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if in.OperationID == "gone" {
		return ProducedReceipt{}, &PlatformError{Code: "not_found"}
	}
	id := fmt.Sprintf("file_%032x", in.Position)
	if f.files == nil {
		f.files = map[string]*producedFakeFile{}
	}
	file, ok := f.files[id]
	if !ok {
		file = &producedFakeFile{decl: in}
		f.files[id] = file
	} else if file.decl != in {
		return ProducedReceipt{}, &PlatformError{Code: "conflict"}
	}
	r := file.receipt(id)
	if f.wrongSegments {
		r.Segments++
	}
	return r, nil
}

func (f *producedFakeFile) receipt(id string) ProducedReceipt {
	total := ProducedSegments(f.decl.Size)
	state := ProducedUploading
	if f.n == total {
		state = ProducedStored
	}
	return ProducedReceipt{FileID: id, Segments: total, Received: f.n, State: state}
}

func (f *producedFake) WriteProducedSegment(_ context.Context, in ProducedSegment) (ProducedReceipt, error) {
	f.calls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	file, ok := f.files[in.FileID]
	if !ok {
		return ProducedReceipt{}, &PlatformError{Code: "not_found"}
	}
	switch {
	case in.Index < file.n:
	case in.Index == file.n:
		file.data = append(file.data, in.Data...)
		file.n++
	default:
		return ProducedReceipt{}, &PlatformError{Code: "invalid"}
	}
	return file.receipt(in.FileID), nil
}

func producedDeclaration(data []byte) ProducedFile {
	sum := sha256.Sum256(data)
	return ProducedFile{OperationID: "op-1", Position: 0, Name: "report.pdf", Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:])}
}

// sendProduced declares then sends a whole file, segment after segment.
func sendProduced(t *testing.T, c *PlatformClient, decl ProducedFile, data []byte) ProducedReceipt {
	t.Helper()
	r, err := c.DeclareProducedFile(t.Context(), decl)
	if err != nil {
		t.Fatal("declaration refused", err)
	}
	for i := r.Received; i < r.Segments; i++ {
		end := min((i+1)*ProducedSegmentBytes, len(data))
		if r, err = c.WriteProducedSegment(t.Context(), ProducedSegment{FileID: r.FileID, Index: i, Data: data[i*ProducedSegmentBytes : end]}); err != nil {
			t.Fatal("segment refused", i, err)
		}
	}
	return r
}

func TestProducedFileDeclarationsAndSegmentsAreStrict(t *testing.T) {
	good := producedDeclaration([]byte("x"))
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*ProducedFile){
		"operation": func(f *ProducedFile) { f.OperationID = "" },
		"long-op":   func(f *ProducedFile) { f.OperationID = strings.Repeat("o", 101) },
		"position":  func(f *ProducedFile) { f.Position = MaxProducedFiles },
		"negative":  func(f *ProducedFile) { f.Position = -1 },
		"slash":     func(f *ProducedFile) { f.Name = "a/b" },
		"backslash": func(f *ProducedFile) { f.Name = `a\b` },
		"dotdot":    func(f *ProducedFile) { f.Name = ".." },
		"control":   func(f *ProducedFile) { f.Name = "a\x01b" },
		"utf8":      func(f *ProducedFile) { f.Name = "a\xffb" },
		"long-name": func(f *ProducedFile) { f.Name = strings.Repeat("n", 201) },
		"empty":     func(f *ProducedFile) { f.Size = 0 },
		"too-large": func(f *ProducedFile) { f.Size = MaxProducedFileBytes + 1 },
		"upper-hex": func(f *ProducedFile) { f.SHA256 = strings.ToUpper(f.SHA256) },
		"short-hex": func(f *ProducedFile) { f.SHA256 = f.SHA256[:62] },
	} {
		f := good
		mutate(&f)
		if f.Validate() == nil {
			t.Fatal("invalid declaration accepted", name)
		}
	}
	if (ProducedFile{OperationID: "op", Name: "big.bin", Size: MaxProducedFileBytes, SHA256: good.SHA256}).Validate() != nil {
		t.Fatal("a file of exactly 1 GiB refused")
	}
	if ProducedSegments(MaxProducedFileBytes) != 2048 || ProducedSegments(1) != 1 || ProducedSegments(ProducedSegmentBytes+1) != 2 {
		t.Fatal("segment count")
	}
	id := "file_0123456789abcdef0123456789abcdef"
	for name, s := range map[string]ProducedSegment{
		"id":       {FileID: "att_0123456789abcdef0123456789abcdef", Data: []byte("x")},
		"index":    {FileID: id, Index: -1, Data: []byte("x")},
		"beyond":   {FileID: id, Index: 2048, Data: []byte("x")},
		"empty":    {FileID: id},
		"too-long": {FileID: id, Data: make([]byte, ProducedSegmentBytes+1)},
	} {
		if s.Validate() == nil {
			t.Fatal("invalid segment accepted", name)
		}
	}
	if (ProducedSegment{FileID: id, Index: 2047, Data: make([]byte, ProducedSegmentBytes)}).Validate() != nil {
		t.Fatal("a full last segment refused")
	}
	// A completion names at most 20 distinct stored files, only with an answer.
	text := []ContentPart{{Type: "text", Text: "done"}}
	files := make([]string, MaxProducedFiles+1)
	for i := range files {
		files[i] = fmt.Sprintf("file_%032x", i)
	}
	if (InvocationCompletion{OperationID: "op", Outcome: "completed", Content: text, Files: files[:MaxProducedFiles]}).Validate() != nil {
		t.Fatal("twenty files refused")
	}
	for name, c := range map[string]InvocationCompletion{
		"too-many": {OperationID: "op", Outcome: "completed", Content: text, Files: files},
		"repeated": {OperationID: "op", Outcome: "completed", Content: text, Files: []string{files[0], files[0]}},
		"bad-id":   {OperationID: "op", Outcome: "completed", Content: text, Files: []string{"file_x"}},
		"failed":   {OperationID: "op", Outcome: "failed", Files: files[:1]},
	} {
		if c.Validate() == nil {
			t.Fatal("invalid completion accepted", name)
		}
	}
	// A completion without files encodes as before: its replay hash does not change.
	b, _ := json.Marshal(InvocationCompletion{OperationID: "op", Outcome: "completed", Content: text})
	if strings.Contains(string(b), "files") {
		t.Fatal("an answer without files changed its encoding", string(b))
	}
}

func TestProducedFileCrossesTheHostHandlerInSegments(t *testing.T) {
	api := &producedFake{}
	c, host, _, _ := platformFixtureFor(t, api)
	data := bytes.Repeat([]byte("produced-"), (2*ProducedSegmentBytes+77)/9)
	decl := producedDeclaration(data)
	r := sendProduced(t, c, decl, data)
	if r.State != ProducedStored || r.Received != 3 || !bytes.Equal(api.files[r.FileID].data, data) {
		t.Fatal("file not stored whole", r)
	}
	// A segment sent again, after a lost answer, is acknowledged unchanged.
	again, err := c.WriteProducedSegment(t.Context(), ProducedSegment{FileID: r.FileID, Index: 1, Data: data[ProducedSegmentBytes : 2*ProducedSegmentBytes]})
	if err != nil || again != r {
		t.Fatal("replayed segment", again, err)
	}
	// The same declaration finds the same file and where it stands.
	if found, err := c.DeclareProducedFile(t.Context(), decl); err != nil || found != r {
		t.Fatal("declaration replay", found, err)
	}
	var pe *PlatformError
	other := decl
	other.Name = "other.pdf"
	if _, err = c.DeclareProducedFile(t.Context(), other); !errors.As(err, &pe) || pe.Code != "conflict" {
		t.Fatal("another file at the same position", err)
	}
	gone := decl
	gone.OperationID = "gone"
	if _, err = c.DeclareProducedFile(t.Context(), gone); !errors.As(err, &pe) || pe.Code != "not_found" {
		t.Fatal("typed refusal lost", err)
	}
	// A receipt that does not match the declaration is a protocol error.
	api.wrongSegments = true
	if _, err = c.DeclareProducedFile(t.Context(), decl); !errors.Is(err, ErrProtocol) {
		t.Fatal("inconsistent receipt accepted", err)
	}
	api.wrongSegments = false
	// Mixed or misplaced fields never reach the host's code.
	calls := api.calls.Load()
	segment := ProducedSegment{FileID: r.FileID, Data: []byte("x")}
	done := InvocationCompletion{OperationID: "op", Outcome: "failed"}
	for i, req := range []struct {
		path string
		in   platformRequest
	}{
		{ProducedFilePath, platformRequest{ProducedFile: &decl, ProducedSegment: &segment}},
		{ProducedFilePath, platformRequest{ProducedFile: &decl, Key: "k"}},
		{ProducedFilePath, platformRequest{ProducedSegment: &segment}},
		{ProducedSegmentPath, platformRequest{ProducedFile: &decl}},
		{ProducedSegmentPath, platformRequest{ProducedSegment: &segment, RequestID: "r"}},
		{ProducedSegmentPath, platformRequest{ProducedSegment: &ProducedSegment{FileID: r.FileID}}},
		{"/v1/invocations/complete", platformRequest{Key: "k", Completion: &done, ProducedSegment: &segment}},
		{"/v1/attachments/read", platformRequest{Attachment: &AttachmentRead{ID: attachmentFakeID}, ProducedFile: &decl}},
	} {
		req.in.Protocol, req.in.Identity = Version, host.Identity
		b, _ := json.Marshal(req.in)
		hr, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+c.client.serverName+req.path, bytes.NewReader(b))
		resp, err := c.client.http.Do(hr)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatal("mixed request accepted", i, resp.StatusCode)
		}
	}
	if api.calls.Load() != calls {
		t.Fatal("an invalid request reached the host's code")
	}
}

// capsule-init's bridge relays the two routes and a completion naming files,
// each checked on the way (ADR 025 §4).
func TestProducedFileCrossesCapsuleInitsBridge(t *testing.T) {
	api := &producedFake{}
	remote, host, _, _ := platformFixtureFor(t, api)
	s, err := NewLocalPlatformServer(remote)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "platform.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, l, uint32(os.Geteuid())) }()
	defer func() {
		cancel()
		<-done
	}()
	local, err := NewLocalPlatformClient(host.Identity, path)
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte{0xa5}, ProducedSegmentBytes+3)
	r := sendProduced(t, local, producedDeclaration(data), data)
	if r.State != ProducedStored || !bytes.Equal(api.files[r.FileID].data, data) {
		t.Fatal("file did not cross the bridge", r)
	}
	answer := InvocationCompletion{OperationID: "op-1", Outcome: "completed", Content: []ContentPart{{Type: "text", Text: "made it"}}, Files: []string{r.FileID}}
	if got, err := local.CompleteInvocation(t.Context(), "done-key", answer); err != nil || got.State != "completed" {
		t.Fatal("completion naming a file did not cross the bridge", got, err)
	}
	// The bridge checks a segment itself before the host sees it.
	calls := api.calls.Load()
	b, _ := json.Marshal(platformRequest{Protocol: Version, Identity: host.Identity, ProducedSegment: &ProducedSegment{FileID: r.FileID, Data: make([]byte, ProducedSegmentBytes+1)}})
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}}
	resp, err := client.Post("http://harness.local"+ProducedSegmentPath, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || api.calls.Load() != calls {
		t.Fatal("an oversized segment crossed the bridge", resp.StatusCode)
	}
}
