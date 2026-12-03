package registrytest_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/ociregistry"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/ociregistry/registrytest"
)

// A lab pushes a package of about 2 GiB (Pi's disk is 1,920 MiB) and imports
// it: the registry writes each upload to disk as it arrives and serves blobs
// from there, so neither the push nor a pull holds the image in memory. A
// registry that kept blobs in memory once used 11 GiB under the race detector
// for that push, and the kernel killed the KVM worker tests. The image here
// is sparse: it costs no disk on the publisher's side or in the registry.
func TestALargePackageIsPushedAndPulledWithoutHoldingItInMemory(t *testing.T) {
	const size = 1 << 30
	dir := t.TempDir()
	for name, content := range map[string]string{"harness.yaml": "name: large\n", "checksums.json": "{}\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	image, err := os.Create(filepath.Join(dir, "harness.ext4"))
	if err != nil {
		t.Fatal(err)
	}
	if err = image.Truncate(size); err != nil {
		t.Fatal(err)
	}
	if err = image.Close(); err != nil {
		t.Fatal(err)
	}
	reg := registrytest.New()
	defer reg.Close()
	rule := ociregistry.Rule{Host: reg.Host(), Repositories: []string{"acme/"}, Local: true}

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	ref, err := ociregistry.Push(t.Context(), rule, "acme/large", "1.0.0", dir)
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Layers []struct {
			Digest string `json:"digest"`
			Size   int64  `json:"size"`
		} `json:"layers"`
	}
	if err = json.Unmarshal(get(t, reg.Server.URL+"/v2/acme/large/manifests/"+ref.Digest, "", http.StatusOK), &manifest); err != nil || len(manifest.Layers) != 3 || manifest.Layers[2].Size != size {
		t.Fatal("manifest", manifest, err)
	}
	blob := reg.Server.URL + "/v2/acme/large/blobs/" + manifest.Layers[2].Digest
	resp, err := http.Get(blob)
	if err != nil {
		t.Fatal(err)
	}
	// The registry checked the digest on upload; the image is all zeros.
	var pulled zeroCount
	n, err := io.Copy(&pulled, resp.Body)
	resp.Body.Close()
	if err != nil || n != size || pulled.other {
		t.Fatal("pulled image", n, pulled.other, err)
	}
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	allocated, held := after.TotalAlloc-before.TotalAlloc, int64(after.HeapAlloc)-int64(before.HeapAlloc)
	t.Logf("pushing and pulling %d MiB allocated %d MiB in all; the heap grew by %d MiB", size>>20, allocated>>20, held>>20)
	if allocated > 256<<20 || held > 128<<20 {
		t.Fatalf("the image went through memory: %d MiB allocated, %d MiB held", allocated>>20, held>>20)
	}
	// The ranged transport of the release store (fetch_range.go) reads 4 MiB
	// spans of the same blob.
	if tail := get(t, blob, fmt.Sprintf("bytes=%d-%d", size-5, size-1), http.StatusPartialContent); !bytes.Equal(tail, make([]byte, 5)) {
		t.Fatal("range", tail)
	}
}

// A chunk whose range does not follow the bytes already received is refused
// and leaves nothing behind, also when its length is not announced: the next
// chunk and the final digest only see the accepted bytes.
func TestAChunkOutOfSequenceLeavesTheUploadAsItWas(t *testing.T) {
	reg := registrytest.New()
	defer reg.Close()
	resp, err := http.Post(reg.Server.URL+"/v2/acme/echo/blobs/uploads/", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	session := reg.Server.URL + resp.Header.Get("Location")
	patch := func(body, span string, chunked bool, want int) {
		t.Helper()
		var r io.Reader = strings.NewReader(body)
		if chunked {
			r = io.MultiReader(r) // unknown length: sent chunked
		}
		req, err := http.NewRequest(http.MethodPatch, session, r)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Range", span)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatal(span, chunked, resp.StatusCode)
		}
	}
	patch("first", "0-4", false, http.StatusAccepted)
	patch("wrong", "0-4", false, http.StatusRequestedRangeNotSatisfiable)
	patch("wrong", "5-6", true, http.StatusRequestedRangeNotSatisfiable)
	patch("", "5-4", false, http.StatusRequestedRangeNotSatisfiable)
	patch("second", "5-10", true, http.StatusAccepted)
	sum := sha256.Sum256([]byte("firstsecond"))
	digest := "sha256:" + hex.EncodeToString(sum[:])
	req, err := http.NewRequest(http.MethodPut, session+"?digest="+digest, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err = http.DefaultClient.Do(req); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatal("upload", resp.StatusCode)
	}
	if got := get(t, reg.Server.URL+"/v2/acme/echo/blobs/"+digest, "", http.StatusOK); string(got) != "firstsecond" {
		t.Fatalf("stored %q", got)
	}
	if got := get(t, reg.Server.URL+"/v2/acme/echo/blobs/"+reg.PutBlob([]byte("small")), "", http.StatusOK); string(got) != "small" {
		t.Fatalf("PutBlob %q", got)
	}
}

// zeroCount counts the bytes written to it and notes any that is not zero.
type zeroCount struct{ other bool }

func (z *zeroCount) Write(b []byte) (int, error) {
	var zeros [32 << 10]byte
	for rest := b; len(rest) > 0; {
		k := min(len(rest), len(zeros))
		z.other = z.other || !bytes.Equal(rest[:k], zeros[:k])
		rest = rest[k:]
	}
	return len(b), nil
}

func get(t *testing.T, url, span string, want int) []byte {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	if span != "" {
		req.Header.Set("Range", span)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != want {
		t.Fatal(url, span, resp.StatusCode, err)
	}
	return b
}
