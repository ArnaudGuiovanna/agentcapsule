package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// filesAPI stands in for the API of one invocation that returned one file:
// its list, its links and its downloads, with ranges. cut makes the first
// download stop after that many bytes; served replaces the bytes sent.
type filesAPI struct {
	mu       sync.Mutex
	data     []byte
	served   []byte
	cut      int
	links    int
	ranges   []string
	ifRanges []string
	server   *httptest.Server
	// onDownload runs as a download starts.
	onDownload func()
}

const (
	testInvocation = "op_0123456789abcdef0123456789abcdef"
	testFile       = "file_0123456789abcdef0123456789abcdef"
)

func newFilesAPI(t *testing.T, data []byte) *filesAPI {
	t.Helper()
	f := &filesAPI{data: data, served: data}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("X-Request-ID", "0123456789abcdef0123456789abcdef")
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/version":
			io.WriteString(w, `{"api_major":1,"cli_protocol":1}`)
		case r.Method == "GET" && r.URL.Path == "/v1/organizations/current":
			io.WriteString(w, `{"organization":{"id":"org_test"}}`)
		case r.Method == "GET" && r.URL.Path == "/v1/invocations/"+testInvocation+"/files":
			json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{{"id": testFile, "invocation_id": testInvocation, "name": "Rapport é.pdf",
				"media_type": "application/pdf", "size": len(data), "sha256": digest, "created_at": "2026-12-01T10:00:00Z", "expires_at": "2026-12-08T10:00:00Z"}}})
		case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/v1/invocations/"+testInvocation+"/files/"):
			if r.URL.Path != "/v1/invocations/"+testInvocation+"/files/"+testFile+"/link" || r.Header.Get("Authorization") != "Bearer context-token" {
				w.WriteHeader(404)
				io.WriteString(w, `{"code":"not_found"}`)
				return
			}
			f.links++
			w.WriteHeader(201)
			fmt.Fprintf(w, `{"url":"/v1/downloads/dl_%d","expires_at":"2026-12-01T10:05:00Z"}`, f.links)
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/downloads/dl_"):
			if r.Header.Get("Authorization") != "" {
				t.Error("a download sent the bearer")
			}
			if f.onDownload != nil {
				f.onDownload()
			}
			f.ranges, f.ifRanges = append(f.ranges, r.Header.Get("Range")), append(f.ifRanges, r.Header.Get("If-Range"))
			w.Header().Set("X-Content-SHA256", digest)
			w.Header().Set("ETag", `"`+digest+`"`)
			w.Header().Set("Content-Type", "application/pdf")
			if f.cut > 0 {
				cut := f.cut
				f.cut = 0
				w.Header().Set("Content-Length", fmt.Sprint(len(f.served)))
				w.Write(f.served[:cut])
				panic(http.ErrAbortHandler) // the connection drops mid-body
			}
			http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(f.served))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.server.Close)
	return f
}

func filesContext(t *testing.T, f *filesAPI) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("AGENTCAPSULE_CONFIG_DIR", filepath.Join(dir, "config"))
	config, err := configDir()
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "api.crt")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	c := connection{URL: f.server.URL, CA: ca, Kind: "organization", Organization: "org_test", Token: "context-token"} // gitleaks:allow test fixture, not a credential
	if err = saveContext(config, "test", c); err != nil {
		t.Fatal(err)
	}
	return dir
}

func randomFile(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// The CLI saves a returned file to a new private file, resumes a cut
// download with a range on a new link, and checks the digest at the end;
// the file's bytes never reach the console.
func TestInvocationDownloadResumesAndChecksTheDigest(t *testing.T) {
	data := randomFile(t, 3<<20+17)
	f := newFilesAPI(t, data)
	f.cut = 1<<20 + 5
	dir := filesContext(t, f)
	dest := filepath.Join(dir, "rapport.pdf")
	var stdout, stderr bytes.Buffer
	err := run(t.Context(), []string{"--context", "test", "invocation", "download", testInvocation, testFile, "--output-file", dest}, strings.NewReader(""), &stdout, &stderr)
	if err != nil {
		t.Fatal(err, stderr.String())
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("saved file", len(got), err)
	}
	// Windows has no Unix permission bits: Go reports 0666 for any file there.
	if st, err := os.Stat(dest); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0600) {
		t.Fatal("the saved file is not private", st.Mode(), err)
	}
	sum := sha256.Sum256(data)
	if f.links != 2 || len(f.ranges) != 2 || f.ranges[0] != "" || f.ranges[1] != fmt.Sprintf("bytes=%d-", 1<<20+5) || f.ifRanges[1] != `"`+hex.EncodeToString(sum[:])+`"` {
		t.Fatal("resume", f.links, f.ranges, f.ifRanges)
	}
	var out struct {
		Data map[string]any `json:"data"`
	}
	if json.Unmarshal(stdout.Bytes(), &out) != nil || out.Data["sha256"] != hex.EncodeToString(sum[:]) || out.Data["path"] != dest ||
		out.Data["size"] != float64(len(data)) || out.Data["name"] != "Rapport é.pdf" {
		t.Fatal("output", stdout.String())
	}
	if bytes.Contains(stdout.Bytes(), data[:64]) || bytes.Contains(stderr.Bytes(), data[:64]) || strings.Contains(stderr.String(), "dl_") || strings.Contains(stdout.String(), "dl_") {
		t.Fatal("the file or its link reached the console")
	}
	// Never over an existing file, and never without a destination.
	err = run(t.Context(), []string{"--context", "test", "invocation", "download", testInvocation, testFile, "--output-file", dest}, strings.NewReader(""), &stdout, &stderr)
	if !errors.Is(err, os.ErrExist) || f.links != 2 {
		t.Fatal("an existing destination", err, f.links)
	}
	var usage usageError
	err = run(t.Context(), []string{"--context", "test", "invocation", "download", testInvocation, testFile}, strings.NewReader(""), &stdout, &stderr)
	if !errors.As(err, &usage) {
		t.Fatal("no destination", err)
	}
}

// Bytes that are not the listed file's leave nothing behind; neither does an
// unknown file.
func TestInvocationDownloadRefusesAnotherFile(t *testing.T) {
	data := randomFile(t, 70000)
	f := newFilesAPI(t, data)
	f.served = bytes.Clone(data)
	f.served[1000] ^= 1
	dir := filesContext(t, f)
	dest := filepath.Join(dir, "rapport.pdf")
	var stdout, stderr bytes.Buffer
	err := run(t.Context(), []string{"--context", "test", "invocation", "download", testInvocation, testFile, "--output-file", dest}, strings.NewReader(""), &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatal("a changed file was accepted", err)
	}
	if _, err = os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused download left its file", err)
	}
	var problem *apiError
	err = run(t.Context(), []string{"--context", "test", "invocation", "download", testInvocation, "file_ffffffffffffffffffffffffffffffff", "--output-file", dest}, strings.NewReader(""), &stdout, &stderr)
	if !errors.As(err, &problem) || problem.Status != 404 {
		t.Fatal("an unknown file", err)
	}
	if _, err = os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("an unknown file created its destination", err)
	}
	// The list goes through the generic command.
	stdout.Reset()
	if err = run(t.Context(), []string{"--context", "test", "invocation", "files", testInvocation}, strings.NewReader(""), &stdout, &stderr); err != nil ||
		!strings.Contains(stdout.String(), testFile) {
		t.Fatal("files", err, stdout.String())
	}
}

// Review R1 #8: a download may last hours. When it fails, the CLI removes
// its partial file only if the destination path still names it: a file
// another program put there meanwhile stays.
func TestInvocationDownloadKeepsAReplacedDestination(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Go opens files on Windows without FILE_SHARE_DELETE: while the CLI
		// writes its partial file, no other program can rename or replace it.
		t.Skip("Windows refuses to rename a file another process holds open")
	}
	data := randomFile(t, 70000)
	f := newFilesAPI(t, data)
	f.served = bytes.Clone(data)
	f.served[1000] ^= 1
	dir := filesContext(t, f)
	dest := filepath.Join(dir, "rapport.pdf")
	moved := filepath.Join(dir, "moved.pdf")
	f.onDownload = func() {
		if err := os.Rename(dest, moved); err != nil {
			t.Error(err)
		}
		if err := os.WriteFile(dest, []byte("another program's file"), 0600); err != nil {
			t.Error(err)
		}
	}
	var stdout, stderr bytes.Buffer
	err := run(t.Context(), []string{"--context", "test", "invocation", "download", testInvocation, testFile, "--output-file", dest}, strings.NewReader(""), &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "SHA-256") || !strings.Contains(err.Error(), "destination changed") {
		t.Fatal("a failed download into a replaced destination", err)
	}
	if got, err := os.ReadFile(dest); err != nil || string(got) != "another program's file" {
		t.Fatal("the failed download removed another file", err)
	}
}
