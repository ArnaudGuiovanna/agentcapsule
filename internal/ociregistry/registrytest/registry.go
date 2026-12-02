// Package registrytest is an OCI distribution registry for tests: pull,
// chunked and monolithic push, optional bearer-token or Basic authentication,
// optional blob redirection to a second host, hooks to serve tampered content,
// and counters that reveal credentials sent where they should not go.
//
// Blobs and uploads are files in a temporary directory that Close removes.
// An upload is written to disk as it arrives, its digest calculated on the
// way, and a blob is served from its file with byte ranges: a lab can push
// and import a package of several GiB (Pi's disk is 1,920 MiB) without
// holding it in memory. Manifests stay in memory.
package registrytest

import (
	"bytes"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Registry struct {
	Server *httptest.Server
	// BlobServer, when set by RedirectBlobs, serves blob downloads.
	BlobServer *httptest.Server
	// Token, when non-empty, is required as a bearer token, issued by /token.
	Token string
	// Username and Password, when set with Token, make the registry private:
	// /token issues Token only for these Basic credentials, refuses wrong
	// ones (401) and gives anonymous callers a token the registry rejects.
	// With Basic, the registry itself requires them (no token service).
	Username, Password string
	Basic              bool
	// NoReferrers makes the registry lack the OCI referrers API, like GHCR:
	// clients must use the referrers tag schema instead.
	NoReferrers bool
	// BasicSeen counts registry API requests carrying Basic credentials while
	// a token service is in use; BlobAuth counts blob-host requests carrying
	// any Authorization header. Both must stay zero. Challenges counts 401
	// challenges the registry API answered.
	BasicSeen, BlobAuth, Challenges atomic.Int64
	// BlobPulls counts blob GETs served (by the registry or its blob host).
	BlobPulls atomic.Int64
	// Tamper may rewrite a blob before it is served (by digest).
	Tamper func(digest string, b []byte) []byte

	dir       string // blobs/<hex>, uploads/<id>
	mu        sync.Mutex
	blobs     map[string]bool   // digest -> stored in dir/blobs
	manifests map[string][]byte // repo + "@" + reference
	types     map[string]string // repo + "@" + reference -> media type
	uploads   map[string]*upload
	next      atomic.Int64
	Pulls     atomic.Int64 // manifest GETs served
}

// upload is an open upload session: the bytes received so far are in file,
// and hash has seen exactly them.
type upload struct {
	mu   sync.Mutex
	repo string
	file *os.File
	size int64
	hash hash.Hash
	done bool // finished or discarded: the file is closed
}

// New starts a registry that stores its blobs under a new directory of
// os.TempDir (TMPDIR). Close stops it and removes them.
func New() *Registry {
	dir, err := os.MkdirTemp("", "registrytest-")
	if err == nil {
		err = os.Mkdir(filepath.Join(dir, "blobs"), 0o700)
	}
	if err == nil {
		err = os.Mkdir(filepath.Join(dir, "uploads"), 0o700)
	}
	if err != nil {
		panic("registrytest: " + err.Error())
	}
	r := &Registry{dir: dir, blobs: map[string]bool{}, manifests: map[string][]byte{}, types: map[string]string{}, uploads: map[string]*upload{}}
	r.Server = httptest.NewServer(http.HandlerFunc(r.serve))
	return r
}

// Host is the registry host:port to put in a policy rule (marked Local).
func (r *Registry) Host() string { return strings.TrimPrefix(r.Server.URL, "http://") }

// RedirectBlobs makes blob GETs answer 307 to a second server, like a CDN.
func (r *Registry) RedirectBlobs() string {
	r.BlobServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "" {
			r.BlobAuth.Add(1)
		}
		r.sendBlob(w, req, strings.TrimPrefix(req.URL.Path, "/blob/"))
	}))
	return strings.TrimPrefix(r.BlobServer.URL, "http://")
}

// Close stops the servers, once their requests are done, and removes the
// stored blobs and uploads.
func (r *Registry) Close() {
	r.Server.Close()
	if r.BlobServer != nil {
		r.BlobServer.Close()
	}
	r.mu.Lock()
	sessions := r.uploads
	r.uploads = map[string]*upload{}
	r.mu.Unlock()
	for _, u := range sessions {
		u.mu.Lock()
		u.discard()
		u.mu.Unlock()
	}
	_ = os.RemoveAll(r.dir)
}

// PutManifest stores raw manifest bytes directly (to serve crafted manifests).
func (r *Registry) PutManifest(repo string, raw []byte) string {
	d := digest(raw)
	r.mu.Lock()
	r.manifests[repo+"@"+d] = raw
	r.mu.Unlock()
	return d
}

// PutManifestAs stores raw bytes under a tag with a media type (to serve
// crafted indexes).
func (r *Registry) PutManifestAs(repo, tag string, raw []byte, mediaType string) {
	r.mu.Lock()
	r.manifests[repo+"@"+tag] = raw
	r.types[repo+"@"+tag] = mediaType
	r.mu.Unlock()
}

// PutBlob stores b as a blob and returns its digest.
func (r *Registry) PutBlob(b []byte) string {
	d := digest(b)
	f, err := os.CreateTemp(filepath.Join(r.dir, "uploads"), "put-")
	if err == nil {
		_, err = writeFrom(f, 0, bytes.NewReader(b), io.Discard)
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
	}
	if err == nil {
		err = r.store(d, f.Name())
	}
	if err != nil {
		panic("registrytest: " + err.Error())
	}
	return d
}

// store moves a complete file into the blob store under digest d.
func (r *Registry) store(d, path string) error {
	if err := os.Rename(path, r.blobPath(d)); err != nil {
		return err
	}
	r.mu.Lock()
	r.blobs[d] = true
	r.mu.Unlock()
	return nil
}

// blobPath is where the blob with digest d is (or would be) stored. Only
// digests the registry calculated name a file.
func (r *Registry) blobPath(d string) string {
	return filepath.Join(r.dir, "blobs", strings.TrimPrefix(d, "sha256:"))
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func (r *Registry) serve(w http.ResponseWriter, req *http.Request) {
	user, password, hasBasic := req.BasicAuth()
	matches := hasBasic && user == r.Username && password == r.Password
	if req.URL.Path == "/token" {
		token := r.Token
		switch {
		case r.Username == "":
		case !hasBasic:
			token = "anonymous"
		case !matches:
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"token":"`+token+`"}`)
		return
	}
	switch {
	case r.Basic:
		if !matches {
			r.Challenges.Add(1)
			w.Header().Set("WWW-Authenticate", `Basic realm="registrytest"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	case r.Token != "":
		if hasBasic {
			r.BasicSeen.Add(1)
		}
		if req.Header.Get("Authorization") != "Bearer "+r.Token {
			r.Challenges.Add(1)
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+r.Server.URL+`/token",service="registrytest",scope="x"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
	}
	p := strings.TrimPrefix(req.URL.Path, "/v2/")
	switch {
	case strings.Contains(p, "/referrers/") && req.Method == http.MethodGet:
		i := strings.LastIndex(p, "/referrers/")
		r.referrers(w, p[:i], p[i+len("/referrers/"):])
	case strings.HasPrefix(p, "uploads/"):
		r.finishUpload(w, req, strings.TrimPrefix(p, "uploads/"))
	case strings.Contains(p, "/manifests/"):
		i := strings.LastIndex(p, "/manifests/")
		r.manifest(w, req, p[:i], p[i+len("/manifests/"):])
	case strings.HasSuffix(p, "/blobs/uploads/") && req.Method == http.MethodPost:
		id := fmt.Sprintf("%04d", r.next.Add(1))
		f, err := os.Create(filepath.Join(r.dir, "uploads", id))
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		r.mu.Lock()
		r.uploads[id] = &upload{repo: strings.TrimSuffix(p, "/blobs/uploads/"), file: f, hash: sha256.New()}
		r.mu.Unlock()
		w.Header().Set("Location", "/v2/uploads/"+id)
		w.WriteHeader(http.StatusAccepted)
	case strings.Contains(p, "/blobs/"):
		d := p[strings.LastIndex(p, "/blobs/")+len("/blobs/"):]
		if r.BlobServer != nil && req.Method == http.MethodGet {
			http.Redirect(w, req, r.BlobServer.URL+"/blob/"+d, http.StatusTemporaryRedirect)
			return
		}
		r.sendBlob(w, req, d)
	default:
		http.NotFound(w, req)
	}
}

// sendBlob serves a stored blob from its file, with byte ranges. Tamper,
// when set, rewrites the blob in memory: it is meant for small blobs.
func (r *Registry) sendBlob(w http.ResponseWriter, req *http.Request, d string) {
	if req.Method != http.MethodHead {
		r.BlobPulls.Add(1)
	}
	r.mu.Lock()
	ok := r.blobs[d]
	r.mu.Unlock()
	if !ok {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	if r.Tamper != nil {
		b, err := os.ReadFile(r.blobPath(d))
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		http.ServeContent(w, req, "", time.Time{}, bytes.NewReader(r.Tamper(d, b)))
		return
	}
	f, err := os.Open(r.blobPath(d))
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer f.Close()
	http.ServeContent(w, req, "", time.Time{}, f)
}

func (r *Registry) manifest(w http.ResponseWriter, req *http.Request, repo, ref string) {
	if req.Method == http.MethodPut {
		raw, _ := io.ReadAll(req.Body)
		d := digest(raw)
		mt := req.Header.Get("Content-Type")
		r.mu.Lock()
		r.manifests[repo+"@"+d] = raw
		r.manifests[repo+"@"+ref] = raw
		r.types[repo+"@"+d], r.types[repo+"@"+ref] = mt, mt
		r.mu.Unlock()
		var m struct {
			Subject *struct {
				Digest string `json:"digest"`
			} `json:"subject"`
		}
		if !r.NoReferrers && json.Unmarshal(raw, &m) == nil && m.Subject != nil {
			w.Header().Set("OCI-Subject", m.Subject.Digest)
		}
		w.Header().Set("Docker-Content-Digest", d)
		w.WriteHeader(http.StatusCreated)
		return
	}
	r.mu.Lock()
	raw, ok := r.manifests[repo+"@"+ref]
	mt := r.types[repo+"@"+ref]
	r.mu.Unlock()
	if !ok {
		http.NotFound(w, req)
		return
	}
	if mt == "" {
		mt = "application/vnd.oci.image.manifest.v1+json"
	}
	r.Pulls.Add(1)
	w.Header().Set("Content-Type", mt)
	_, _ = w.Write(raw)
}

// referrers answers the OCI referrers API from the stored manifests whose
// subject is subject, unless NoReferrers.
func (r *Registry) referrers(w http.ResponseWriter, repo, subject string) {
	if r.NoReferrers {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	type desc struct {
		MediaType    string            `json:"mediaType"`
		ArtifactType string            `json:"artifactType,omitempty"`
		Digest       string            `json:"digest"`
		Size         int               `json:"size"`
		Annotations  map[string]string `json:"annotations,omitempty"`
	}
	index := struct {
		SchemaVersion int    `json:"schemaVersion"`
		MediaType     string `json:"mediaType"`
		Manifests     []desc `json:"manifests"`
	}{2, "application/vnd.oci.image.index.v1+json", []desc{}}
	r.mu.Lock()
	for key, raw := range r.manifests {
		if !strings.HasPrefix(key, repo+"@sha256:") || strings.TrimPrefix(key, repo+"@") != digest(raw) {
			continue
		}
		var m struct {
			ArtifactType string `json:"artifactType"`
			Config       struct {
				MediaType string `json:"mediaType"`
			} `json:"config"`
			Subject *struct {
				Digest string `json:"digest"`
			} `json:"subject"`
			Annotations map[string]string `json:"annotations"`
		}
		if json.Unmarshal(raw, &m) != nil || m.Subject == nil || m.Subject.Digest != subject {
			continue
		}
		artifact := m.ArtifactType
		if artifact == "" {
			artifact = m.Config.MediaType
		}
		index.Manifests = append(index.Manifests, desc{MediaType: r.types[key], ArtifactType: artifact, Digest: digest(raw), Size: len(raw), Annotations: m.Annotations})
	}
	r.mu.Unlock()
	w.Header().Set("Content-Type", "application/vnd.oci.image.index.v1+json")
	_ = json.NewEncoder(w).Encode(index)
}

// finishUpload receives a chunk (PATCH) or the end of an upload (PUT). A
// chunk must continue the bytes received (416 otherwise, and the session
// stays as it was); any other request, or a body that cannot be read, ends
// the session with 400. PUT stores the blob when its digest matches.
func (r *Registry) finishUpload(w http.ResponseWriter, req *http.Request, id string) {
	r.mu.Lock()
	u := r.uploads[id]
	r.mu.Unlock()
	if u == nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.done {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	start := u.size
	switch req.Method {
	case http.MethodPatch:
		span := req.Header.Get("Content-Range")
		follows := func(n int64) bool { return n > 0 && span == fmt.Sprintf("%d-%d", start, start+n-1) }
		// Without an announced length, the range is checked once the chunk is read.
		if req.ContentLength >= 0 && !follows(req.ContentLength) {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		accepted, err := u.append(req.Body, follows)
		if err != nil {
			r.forget(id, u)
			u.discard()
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if !accepted {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		w.Header().Set("Range", fmt.Sprintf("0-%d", u.size-1))
		w.Header().Set("Location", "/v2/uploads/"+id)
		w.WriteHeader(http.StatusAccepted)
	case http.MethodPut:
		_, err := u.append(req.Body, nil)
		d := "sha256:" + hex.EncodeToString(u.hash.Sum(nil))
		r.forget(id, u)
		if err != nil || d != req.URL.Query().Get("digest") {
			u.discard()
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		u.done = true
		if err = u.file.Close(); err == nil {
			err = r.store(d, u.file.Name())
		}
		if err != nil {
			_ = os.Remove(u.file.Name())
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusCreated)
	default:
		r.forget(id, u)
		u.discard()
		w.WriteHeader(http.StatusBadRequest)
	}
}

// append writes body after the bytes received and keeps it when it reads to
// its end and accept, if any, accepts its length. Otherwise the file and the
// hash are restored to what they were. The caller holds u.mu.
func (u *upload) append(body io.Reader, accept func(n int64) bool) (bool, error) {
	state, err := u.hash.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		return false, err
	}
	n, err := writeFrom(u.file, u.size, body, u.hash)
	if err == nil && (accept == nil || accept(n)) {
		u.size += n
		return true, nil
	}
	if restoreErr := u.hash.(encoding.BinaryUnmarshaler).UnmarshalBinary(state); restoreErr != nil && err == nil {
		err = restoreErr
	}
	if truncateErr := u.file.Truncate(u.size); truncateErr != nil && err == nil {
		err = truncateErr
	}
	return false, err
}

// forget ends an upload session: later requests to it get 400.
func (r *Registry) forget(id string, u *upload) {
	r.mu.Lock()
	if r.uploads[id] == u {
		delete(r.uploads, id)
	}
	r.mu.Unlock()
}

// discard closes the session's file and removes it. The caller holds u.mu.
func (u *upload) discard() {
	if u.done {
		return
	}
	u.done = true
	_ = u.file.Close()
	_ = os.Remove(u.file.Name())
}

// zeros is a block of zero bytes to compare with what is copied.
var zeros = make([]byte, 128<<10)

// writeFrom copies src into f from offset on, also into h, and returns the
// number of bytes copied. Blocks of zeros are skipped and become holes: a
// sparse test image costs no disk in the registry either. Only bytes past
// the end of f are written, so a skipped block reads as zeros.
func writeFrom(f *os.File, offset int64, src io.Reader, h io.Writer) (int64, error) {
	buf := make([]byte, len(zeros))
	var n int64
	for {
		k, err := src.Read(buf)
		if k > 0 {
			_, _ = h.Write(buf[:k])
			if !bytes.Equal(buf[:k], zeros[:k]) {
				if _, werr := f.WriteAt(buf[:k], offset+n); werr != nil {
					return n, werr
				}
			}
			n += int64(k)
		}
		if err == io.EOF {
			// A trailing hole still counts in the file's size.
			return n, f.Truncate(offset + n)
		}
		if err != nil {
			return n, err
		}
	}
}
