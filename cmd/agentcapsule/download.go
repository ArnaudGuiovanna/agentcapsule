package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// invocation download saves a file an agent returned with an invocation's
// answer (ADR 025): it reads the file's size and SHA-256 from the list,
// mints a download link, streams the body to a new private file, resumes
// with a Range request on a new link when the connection is cut, and checks
// the size and the digest at the end. Nothing of the file reaches the
// console, and a failed download leaves no file behind.

const (
	// downloadStall is how long a download may receive nothing before the
	// CLI cuts the connection and resumes on a new link.
	downloadStall = 2 * time.Minute
	// downloadAttempts bounds the attempts in a row that bring no byte.
	downloadAttempts = 4
)

var (
	downloadPath  = regexp.MustCompile(`^/v1/downloads/dl_[A-Za-z0-9_-]+$`)
	sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	errStalled    = errors.New("download received nothing for 2 minutes")
)

// producedFileInfo is what the CLI reads of a listed file.
type producedFileInfo struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	MediaType string `json:"media_type"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
}

// downloadIDs reads the invocation and the file from the link route
// buildAction filled: /v1/invocations/{id}/files/{file}/link.
func downloadIDs(path string) (string, string, error) {
	parts := strings.Split(path, "/")
	if len(parts) != 7 || parts[2] != "invocations" || parts[4] != "files" || parts[6] != "link" {
		return "", "", errors.New("invalid download route")
	}
	invocation, err1 := url.PathUnescape(parts[3])
	file, err2 := url.PathUnescape(parts[5])
	if err1 != nil || err2 != nil {
		return "", "", errors.New("invalid download route")
	}
	return invocation, file, nil
}

func (cli console) downloadProducedFile(ctx context.Context, api *client, token func() (string, error), a action, dest string) (result error) {
	invocation, fileID, err := downloadIDs(a.path)
	if err != nil {
		return err
	}
	bearer, err := token()
	if err != nil {
		return err
	}
	listed, err := api.request(ctx, "GET", "/v1/invocations/"+url.PathEscape(invocation)+"/files", "", bearer, nil)
	if err != nil {
		return err
	}
	var list struct {
		Items []producedFileInfo `json:"items"`
	}
	if json.Unmarshal(listed.Data, &list) != nil {
		return errors.New("expected the invocation's files")
	}
	var file producedFileInfo
	for _, f := range list.Items {
		if f.ID == fileID {
			file = f
		}
	}
	if file.ID == "" {
		return &apiError{Status: 404, Code: "not_found", RequestID: listed.RequestID}
	}
	if file.Size < 1 || !sha256Pattern.MatchString(file.SHA256) {
		return errors.New("expected the file's size and SHA-256")
	}
	out, err := createPrivateFile(dest)
	if err != nil {
		return err
	}
	// A download may last hours: its partial file is removed only while
	// dest still names it (review R1 #8).
	defer func() { result = finishOwnedOutput(out, result, "download") }()
	streams := &http.Client{Transport: api.http.Transport, CheckRedirect: api.http.CheckRedirect}
	sum := sha256.New()
	var written int64
	for failures := 0; written < file.Size; {
		if failures == downloadAttempts {
			return fmt.Errorf("download stopped at %d of %d bytes", written, file.Size)
		}
		if bearer, err = token(); err != nil {
			return err
		}
		before := written
		err = api.downloadOnce(ctx, streams, a.path, bearer, file, out, sum, &written)
		var refused *apiError
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.As(err, &refused) && refused.Status != 429 && refused.Status < 500:
			return err
		case err != nil && written == before:
			failures++
			if err = wait(ctx, time.Duration(failures)*time.Second); err != nil {
				return err
			}
		case err != nil:
			failures = 0
		}
	}
	if hex.EncodeToString(sum.Sum(nil)) != file.SHA256 {
		return errors.New("the downloaded file does not match its SHA-256")
	}
	cli.outputFile = ""
	return cli.print(map[string]any{"invocation_id": invocation, "id": file.ID, "name": file.Name, "media_type": file.MediaType,
		"size": written, "sha256": file.SHA256, "path": dest}, listed.RequestID)
}

// downloadOnce mints a link and appends the file's bytes from *written on,
// as long as the connection lasts. An answer that starts the file again
// empties out first.
func (api *client) downloadOnce(ctx context.Context, streams *http.Client, linkRoute, bearer string, file producedFileInfo, out *os.File, sum hash.Hash, written *int64) error {
	minted, err := api.request(ctx, "POST", linkRoute, "", bearer, nil)
	if err != nil {
		return err
	}
	var link struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(minted.Data, &link) != nil || len(link.URL) > 4096 || !downloadPath.MatchString(link.URL) {
		return errors.New("expected a download link")
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	// The answer's headers, then each read, come within downloadStall.
	timer := time.AfterFunc(downloadStall, func() { cancel(errStalled) })
	defer timer.Stop()
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimSuffix(api.connection.URL, "/")+link.URL, nil)
	if err != nil {
		return errors.New("invalid HTTP request")
	}
	if *written > 0 {
		req.Header.Set("Range", "bytes="+strconv.FormatInt(*written, 10)+"-")
		req.Header.Set("If-Range", `"`+file.SHA256+`"`)
	}
	res, err := streams.Do(req)
	if err != nil {
		if cause := context.Cause(ctx); errors.Is(cause, errStalled) {
			return cause
		}
		// url.Error echoes the full URL, which is the private link.
		var cause *url.Error
		if errors.As(err, &cause) {
			err = cause.Err
		}
		return fmt.Errorf("download transport: %w", err)
	}
	defer res.Body.Close()
	id := safeCode(res.Header.Get("X-Request-ID"))
	switch {
	case res.StatusCode == http.StatusOK:
		if *written > 0 {
			// The server sent the whole file again: start over.
			if err = out.Truncate(0); err == nil {
				_, err = out.Seek(0, io.SeekStart)
			}
			if err != nil {
				return err
			}
			sum.Reset()
			*written = 0
		}
	case res.StatusCode == http.StatusPartialContent && *written > 0:
		if !strings.HasPrefix(res.Header.Get("Content-Range"), "bytes "+strconv.FormatInt(*written, 10)+"-") {
			return errors.New("the download resumed at another offset")
		}
	default:
		return responseError(res, id)
	}
	if res.Header.Get("X-Content-SHA256") != file.SHA256 {
		return errors.New("the download is not the listed file")
	}
	buf := make([]byte, 256<<10)
	for *written < file.Size {
		n, err := res.Body.Read(buf)
		if n > 0 {
			timer.Reset(downloadStall)
			if *written+int64(n) > file.Size {
				return errors.New("the download is larger than the listed file")
			}
			if _, werr := out.Write(buf[:n]); werr != nil {
				return werr
			}
			sum.Write(buf[:n])
			*written += int64(n)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			if cause := context.Cause(ctx); cause != nil && !errors.Is(cause, context.Canceled) {
				return cause
			}
			return fmt.Errorf("download cut: %w", err)
		}
	}
	if *written < file.Size {
		return errors.New("download cut")
	}
	return nil
}
