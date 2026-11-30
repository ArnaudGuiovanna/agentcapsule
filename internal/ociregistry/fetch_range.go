package ociregistry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

const blobRangeBytes = 4 << 20

// EnableRangeDownloads selects the public release store's ranged transport.
// Call before the first Fetch. Independent HTTP/1.1 exchanges avoid reusing a
// stalled connection to a CDN; address policy, TLS and redirect rules still
// use the original client.
func (f *Fetcher) EnableRangeDownloads() {
	for _, c := range f.clients {
		transport := c.http.Transport.(*http.Transport)
		transport.Protocols = new(http.Protocols)
		transport.Protocols.SetHTTP1(true)
		transport.DisableKeepAlives = true
	}
	f.rangeDownloads = true
}

// rangedBlob writes each complete range once, in order, into the same hash
// and destination used by a normal import. Retrying a broken connection never
// includes its partial response in the package.
func (c *client) rangedBlob(ctx context.Context, repo, scope string, layer descriptor, dst io.Writer) error {
	const parallel = 4
	for first := int64(0); first < layer.Size; first += parallel * blobRangeBytes {
		count := min(int64(parallel), (layer.Size-first+blobRangeBytes-1)/blobRangeBytes)
		blocks := make([][]byte, count)
		group, cancel := context.WithCancelCause(ctx)
		var workers sync.WaitGroup
		for i := range blocks {
			start := first + int64(i)*blobRangeBytes
			end := min(start+blobRangeBytes, layer.Size) - 1
			workers.Go(func() {
				data, err := c.retryBlobRange(group, repo, scope, layer, start, end)
				if err != nil {
					cancel(fmt.Errorf("blob bytes %d-%d: %w", start, end, err))
					return
				}
				blocks[i] = data
			})
		}
		workers.Wait()
		err := context.Cause(group)
		cancel(nil)
		if err != nil {
			return err
		}
		for _, data := range blocks {
			if _, err := dst.Write(data); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *client) retryBlobRange(ctx context.Context, repo, scope string, layer descriptor, start, end int64) ([]byte, error) {
	var data []byte
	var err error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * time.Second):
			}
		}
		request, cancel := context.WithTimeout(ctx, 45*time.Second)
		data, err = c.blobRange(request, repo, scope, layer, start, end)
		cancel()
		if !errors.Is(err, ErrUnavailable) {
			break
		}
	}
	return data, err
}

func (c *client) blobRange(ctx context.Context, repo, scope string, layer descriptor, start, end int64) ([]byte, error) {
	span := fmt.Sprintf("%d-%d", start, end)
	resp, err := c.do(ctx, repo, scope, func() (*http.Request, error) {
		req, err := http.NewRequest(http.MethodGet, c.base()+"/v2/"+repo+"/blobs/"+layer.Digest, nil)
		if err == nil {
			req.Header.Set("Range", "bytes="+span)
		}
		return req, err
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent {
		if resp.StatusCode == http.StatusOK {
			return nil, fmt.Errorf("%w: registry ignored requested blob range", ErrIntegrity)
		}
		return nil, statusError(resp, "blob range")
	}
	if resp.Header.Get("Content-Range") != fmt.Sprintf("bytes %s/%d", span, layer.Size) {
		return nil, fmt.Errorf("%w: wrong blob range", ErrIntegrity)
	}
	expected := end - start + 1
	data, err := io.ReadAll(io.LimitReader(resp.Body, expected+1))
	if err != nil || int64(len(data)) < expected {
		return nil, fmt.Errorf("%w: blob range interrupted", ErrUnavailable)
	}
	if int64(len(data)) != expected {
		return nil, fmt.Errorf("%w: excess blob range data", ErrIntegrity)
	}
	return data, nil
}
