package ociregistry

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRangedBlobRetriesIncompleteRangeAndPreservesOrder(t *testing.T) {
	data := bytes.Repeat([]byte{0x52}, blobRangeBytes+9)
	copy(data[blobRangeBytes:], []byte("last nine"))
	var firstRange, lastRange atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		span := r.Header.Get("Range")
		var start, end int
		if _, err := fmt.Sscanf(span, "bytes=%d-%d", &start, &end); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
		w.WriteHeader(http.StatusPartialContent)
		if start == blobRangeBytes {
			lastRange.Add(1)
		}
		if start == 0 && firstRange.Add(1) == 1 {
			_, _ = w.Write(data[:10])
			return
		}
		_, _ = w.Write(data[start : end+1])
	}))
	defer server.Close()
	c := newClient(Rule{Host: strings.TrimPrefix(server.URL, "http://"), Local: true}, 0)
	var got bytes.Buffer
	layer := descriptor{Digest: sha256Hex(data), Size: int64(len(data))}
	if err := c.rangedBlob(t.Context(), "test/pkg", "repository:test/pkg:pull", layer, &got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), data) || firstRange.Load() != 2 || lastRange.Load() != 1 {
		t.Fatalf("unexpected data or request counts %d / %d", firstRange.Load(), lastRange.Load())
	}
}

func TestRangedBlobRejectsUnrelatedRangeBeforeWriting(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Range", "bytes 3-5/6")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write([]byte("bad"))
	}))
	defer server.Close()
	c := newClient(Rule{Host: strings.TrimPrefix(server.URL, "http://"), Local: true}, 0)
	var got bytes.Buffer
	if err := c.rangedBlob(t.Context(), "test/pkg", "repository:test/pkg:pull", descriptor{Size: 3}, &got); !errors.Is(err, ErrIntegrity) || got.Len() != 0 {
		t.Fatalf("expected invalid range to be refused, wrote %d bytes: %v", got.Len(), err)
	}
}
