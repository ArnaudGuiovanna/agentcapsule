package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol/wire"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/telemetry"
	"github.com/jackc/pgx/v5/pgxpool"
)

// stopProducedVM records the VM of producedVM stopped, as its worker does,
// so that another test's worker may boot the agent again.
func stopProducedVM(t *testing.T, store *controlplane.Store, vm controlplane.VMCaller) {
	t.Helper()
	if err := store.BeginPlacementStop(t.Context(), vm.AgentID, vm.HostID, vm.Generation); err != nil {
		t.Fatal(err)
	}
	if err := store.ObservePlacementStopped(t.Context(), vm.AgentID, vm.HostID, vm.Generation, false); err != nil {
		t.Fatal(err)
	}
}

// producedVM confirms a placement of agent, as a worker that booted it, and
// gives the caller its platform calls come from.
func producedVM(t *testing.T, store *controlplane.Store, agent string) controlplane.VMCaller {
	t.Helper()
	claim, err := store.ClaimPlacement(t.Context(), agent, "local", "files-worker", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	vm := controlplane.VMCaller{AgentID: agent, HostID: "local", Generation: claim.Generation, VMID: fmt.Sprintf("%016x", claim.Generation)}
	if err = store.ConfirmPlacement(t.Context(), agent, vm.HostID, "files-worker", vm.Generation, vm.VMID); err != nil {
		t.Fatal(err)
	}
	return vm
}

// producedFile is one file an agent returns: its name and bytes.
type producedFile struct {
	name string
	data []byte
}

// returnFiles plays the worker and the agent for invocation op, the head of
// its agent's queue: it is acknowledged as working, its files are declared
// and sent in segments, and its outcome names them. It gives their IDs.
func returnFiles(t *testing.T, store *controlplane.Store, transit *controlplane.Transit, vm controlplane.VMCaller, op string, files ...producedFile) []string {
	t.Helper()
	ctx := t.Context()
	mailbox, err := store.HeadDelivery(ctx, vm.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := transit.ClaimInstruction(ctx, mailbox, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = transit.AuthorizeInstruction(ctx, mailbox, delivery.Token); err != nil {
		t.Fatal(err)
	}
	if err = transit.AcknowledgeInstruction(ctx, mailbox, delivery.Token, capsuleprotocol.WorkingResult()); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for i, f := range files {
		sum := sha256.Sum256(f.data)
		r, err := transit.DeclareProducedFileFromVM(ctx, vm, wire.ProducedFile{OperationID: op, Position: i, Name: f.name, Size: int64(len(f.data)), SHA256: hex.EncodeToString(sum[:])})
		if err != nil {
			t.Fatal("declaration", err)
		}
		for j := r.Received; j < r.Segments; j++ {
			segment := f.data[j*wire.ProducedSegmentBytes : min((j+1)*wire.ProducedSegmentBytes, len(f.data))]
			if r, err = transit.WriteProducedSegmentFromVM(ctx, vm, wire.ProducedSegment{FileID: r.FileID, Index: j, Data: segment}); err != nil {
				t.Fatal("segment", j, err)
			}
		}
		ids = append(ids, r.FileID)
	}
	done := capsuleprotocol.InvocationCompletion{OperationID: op, Outcome: "completed", Content: []capsuleprotocol.TextContent{{Type: "text", Text: "the files"}}, Files: ids}
	if _, err = transit.CompleteInvocationFromVM(ctx, vm, "done-"+op, done); err != nil {
		t.Fatal(err)
	}
	return ids
}

func labPool(t *testing.T, dsn string) *pgxpool.Pool {
	t.Helper()
	db, err := pgxpool.New(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	return db
}

func randomData(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func invokeAs(t *testing.T, s *Server, agent, token, key string) string {
	t.Helper()
	r := call(t, s, "POST", "/v1/agents/"+agent+"/invocations", token, key, `{"content":[{"type":"text","text":"make the files"}]}`)
	var inv controlplane.Invocation
	if r.Code != 202 || json.Unmarshal(r.Body.Bytes(), &inv) != nil {
		t.Fatal("invoke", r.Code, r.Body.String())
	}
	return inv.ID
}

func mintFileLink(t *testing.T, s *Server, token, op, file, query string) controlplane.DownloadLink {
	t.Helper()
	r := call(t, s, "POST", "/v1/invocations/"+op+"/files/"+file+"/link"+query, token, "", "")
	var link controlplane.DownloadLink
	if r.Code != 201 || json.Unmarshal(r.Body.Bytes(), &link) != nil {
		t.Fatal("link", r.Code, r.Body.String())
	}
	return link
}

func fetch(t *testing.T, s *Server, method, url string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, url, nil)
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

// ADR 025 §6 and §7: the requester lists an invocation's files and mints a
// link to each; the link serves the file as a download, with ranges, the
// headers that keep a browser from rendering it, and nothing in the logs.
func TestHTTPProducedFilesAreListedLinkedAndDownloaded(t *testing.T) {
	l, transit, agent, owner, bob := tenantInvocationLab(t)
	var events bytes.Buffer
	l.server.EnableTelemetry(telemetry.NewRegistry(), &events)
	carol := apiAddMember(t, l, owner, "carol", "agent_user")
	if r := call(t, l.server, "POST", "/v1/agents/"+agent+"/assignments", owner, "asg-carol",
		`{"principal_id":"`+carol.PrincipalID+`","permissions":["read_metadata","invoke","read_content"]}`); r.Code != 201 {
		t.Fatal("assign", r.Code, r.Body.String())
	}
	carolToken := l.sign(t, time.Now().UTC().Truncate(time.Second), "carol-jti", "carol", invokeScopes)
	vm := producedVM(t, l.store, agent)
	op := invokeAs(t, l.server, agent, bob, "files")
	report := randomData(t, 2*wire.ProducedSegmentBytes+777)
	files := []producedFile{{`Rapport "final" é.pdf`, report}, {"page.html", []byte("<script>alert(1)</script>")},
		{"chart.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`)}, {"notes.txt", []byte("plain notes")}}
	ids := returnFiles(t, l.store, transit, vm, op, files...)

	// Listed for the requester only: anyone else learns nothing, not even the names.
	r := call(t, l.server, "GET", "/v1/invocations/"+op+"/files", bob, "", "")
	var list struct {
		Items []controlplane.ProducedFile `json:"items"`
	}
	sum := sha256.Sum256(report)
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &list) != nil || len(list.Items) != 4 || list.Items[0].ID != ids[0] ||
		list.Items[0].Name != files[0].name || list.Items[0].MediaType != "application/pdf" || list.Items[0].Size != int64(len(report)) ||
		list.Items[0].SHA256 != hex.EncodeToString(sum[:]) || list.Items[0].OperationID != op || list.Items[1].MediaType != "text/html" {
		t.Fatal("list", r.Code, r.Body.String())
	}
	for name, token := range map[string]string{"the owner": owner, "another member": carolToken} {
		for _, try := range []*httptest.ResponseRecorder{
			call(t, l.server, "GET", "/v1/invocations/"+op+"/files", token, "", ""),
			call(t, l.server, "POST", "/v1/invocations/"+op+"/files/"+ids[0]+"/link", token, "", ""),
		} {
			if try.Code != 404 || strings.Contains(try.Body.String(), "Rapport") {
				t.Fatal(name, try.Code, try.Body.String())
			}
		}
	}
	other := invokeAs(t, l.server, agent, bob, "no-files")
	returnFiles(t, l.store, transit, vm, other)
	if r = call(t, l.server, "GET", "/v1/invocations/"+other+"/files", bob, "", ""); r.Code != 200 || strings.TrimSpace(r.Body.String()) != `{"items":[]}` {
		t.Fatal("an invocation without files", r.Code, r.Body.String())
	}
	for _, path := range []string{"/v1/invocations/" + other + "/files/" + ids[0] + "/link", "/v1/invocations/" + op + "/files/att_x/link"} {
		if r = call(t, l.server, "POST", path, bob, "", ""); r.Code != 404 {
			t.Fatal("a link through another invocation", path, r.Code)
		}
	}
	for _, bad := range []string{"?ttl_seconds=5", "?ttl_seconds=3600", "?ttl_seconds=x"} {
		if r = call(t, l.server, "POST", "/v1/invocations/"+op+"/files/"+ids[0]+"/link"+bad, bob, "", ""); r.Code != 400 {
			t.Fatal("ttl accepted", bad, r.Code)
		}
	}

	link := mintFileLink(t, l.server, bob, op, ids[0], "?ttl_seconds=120")
	token := strings.TrimPrefix(link.URL, "/v1/downloads/")
	if !strings.HasPrefix(link.URL, "/v1/downloads/dl_") || strings.Contains(link.URL, ids[0]) || strings.Contains(link.URL, op) ||
		link.ExpiresAt.Before(time.Now().Add(100*time.Second)) || link.ExpiresAt.After(time.Now().Add(130*time.Second)) {
		t.Fatal("link", link)
	}
	got := fetch(t, l.server, "GET", link.URL)
	h := got.Header()
	etag := `"` + hex.EncodeToString(sum[:]) + `"`
	want := map[string]string{
		"Content-Type":            "application/pdf",
		"Content-Disposition":     `attachment; filename="Rapport _final_ _.pdf"; filename*=UTF-8''Rapport%20%22final%22%20%C3%A9.pdf`,
		"Content-Length":          fmt.Sprint(len(report)),
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "default-src 'none'; sandbox",
		"Cache-Control":           "no-store",
		"Referrer-Policy":         "no-referrer",
		"X-Content-Sha256":        hex.EncodeToString(sum[:]),
		"Accept-Ranges":           "bytes",
		"Etag":                    etag,
	}
	for k, v := range want {
		if h.Get(k) != v {
			t.Errorf("%s: %q, want %q", k, h.Get(k), v)
		}
	}
	if got.Code != 200 || !bytes.Equal(got.Body.Bytes(), report) || h.Get("Last-Modified") != "" || h.Get("Content-Encoding") != "" {
		t.Fatal("download", got.Code, got.Body.Len())
	}
	if head := fetch(t, l.server, "HEAD", link.URL); head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("Content-Length") != fmt.Sprint(len(report)) ||
		head.Header().Get("Etag") != etag {
		t.Fatal("HEAD", head.Code, head.Body.Len(), head.Header())
	}
	// Ranges: within and across segments, from the end, and resumed with If-Range.
	from := wire.ProducedSegmentBytes - 10
	for _, c := range []struct {
		headers []string
		code    int
		body    []byte
		rng     string
	}{
		{[]string{"Range", fmt.Sprintf("bytes=%d-%d", from, from+29)}, 206, report[from : from+30], fmt.Sprintf("bytes %d-%d/%d", from, from+29, len(report))},
		{[]string{"Range", "bytes=-5"}, 206, report[len(report)-5:], fmt.Sprintf("bytes %d-%d/%d", len(report)-5, len(report)-1, len(report))},
		{[]string{"Range", fmt.Sprintf("bytes=%d-", 2*wire.ProducedSegmentBytes), "If-Range", etag}, 206, report[2*wire.ProducedSegmentBytes:], fmt.Sprintf("bytes %d-%d/%d", 2*wire.ProducedSegmentBytes, len(report)-1, len(report))},
		{[]string{"Range", "bytes=0-9", "If-Range", `"another"`}, 200, report, ""},
		// One range per request: several are ignored, and the file comes whole.
		{[]string{"Range", "bytes=0-1,5-6"}, 200, report, ""},
		{[]string{"Range", fmt.Sprintf("bytes=%d-", len(report))}, 416, nil, fmt.Sprintf("bytes */%d", len(report))},
	} {
		got = fetch(t, l.server, "GET", link.URL, c.headers...)
		if got.Code != c.code || got.Header().Get("Content-Range") != c.rng || c.body != nil && !bytes.Equal(got.Body.Bytes(), c.body) {
			t.Error(c.headers, got.Code, got.Header().Get("Content-Range"), got.Body.Len())
		}
	}
	// Active content is never served as itself; other text is.
	for i, served := range []string{"", "application/octet-stream", "application/octet-stream", "text/plain"} {
		if i == 0 {
			continue
		}
		got = fetch(t, l.server, "GET", mintFileLink(t, l.server, bob, op, ids[i], "").URL)
		if got.Code != 200 || got.Header().Get("Content-Type") != served || !bytes.Equal(got.Body.Bytes(), files[i].data) ||
			got.Header().Get("Content-Security-Policy") != "default-src 'none'; sandbox" {
			t.Fatal(files[i].name, got.Code, got.Header())
		}
	}
	// A navigation carries no Origin and gets no CORS header; a page of an
	// allowed origin may fetch the file and read its name and digest.
	l.server.origins.replace([]string{"https://app.example"})
	if got = fetch(t, l.server, "GET", link.URL); got.Code != 200 || got.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("navigation", got.Code, got.Header())
	}
	got = fetch(t, l.server, "GET", link.URL, "Origin", "https://app.example")
	if got.Code != 200 || got.Header().Get("Access-Control-Allow-Origin") != "https://app.example" ||
		!strings.Contains(got.Header().Get("Access-Control-Expose-Headers"), "Content-Disposition") ||
		!strings.Contains(got.Header().Get("Access-Control-Expose-Headers"), "X-Content-SHA256") {
		t.Fatal("fetch from the application", got.Code, got.Header())
	}
	// A changed link, a bearer instead of a link, another method: nothing.
	tampered := []byte(token)
	tampered[len(tampered)-4] ^= 1
	for _, bad := range []string{"/v1/downloads/" + string(tampered), "/v1/downloads/" + ids[0]} {
		if got = fetch(t, l.server, "GET", bad); got.Code != 404 {
			t.Fatal("opened", bad, got.Code)
		}
	}
	if got = fetch(t, l.server, "POST", link.URL); got.Code != 405 || got.Header().Get("Allow") != "GET, HEAD" {
		t.Fatal("POST", got.Code, got.Header().Get("Allow"))
	}
	// Expired, then purged: the list forgets the file and its links open nothing.
	db := labPool(t, l.dsn)
	if _, err := db.Exec(t.Context(), "UPDATE produced_files SET expires_at=clock_timestamp() WHERE id=$1", ids[3]); err != nil {
		t.Fatal(err)
	}
	expired := mintFileLink(t, l.server, bob, op, ids[2], "")
	if _, err := db.Exec(t.Context(), "UPDATE produced_files SET status='purged',purged_at=clock_timestamp() WHERE id=$1", ids[2]); err != nil {
		t.Fatal(err)
	}
	if got = fetch(t, l.server, "GET", expired.URL); got.Code != 404 {
		t.Fatal("a purged file was served", got.Code)
	}
	if r = call(t, l.server, "POST", "/v1/invocations/"+op+"/files/"+ids[3]+"/link", bob, "", ""); r.Code != 404 {
		t.Fatal("a link to an expired file", r.Code)
	}
	if r = call(t, l.server, "GET", "/v1/invocations/"+op+"/files", bob, "", ""); r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &list) != nil || len(list.Items) != 2 {
		t.Fatal("list after expiry and purge", r.Code, r.Body.String())
	}
	if strings.Contains(events.String(), token) || strings.Contains(events.String(), "dl_") || strings.Contains(events.String(), "Rapport") ||
		strings.Contains(events.String(), ids[0]) || !strings.Contains(events.String(), `/v1/downloads/{token}`) {
		t.Fatal("the request log", events.String())
	}
}

// narrowServer serves s over TCP with small socket buffers, so that what the
// handler wrote and the client has not read stays well under a segment. A
// write timeout other than 0 is the server's, as agentcapsule-api sets one.
func narrowServer(t *testing.T, s *Server, writeTimeout time.Duration) (*httptest.Server, *http.Client) {
	t.Helper()
	server := httptest.NewUnstartedServer(s)
	server.Listener = narrowListener{server.Listener}
	server.Config.WriteTimeout = writeTimeout
	server.Start()
	t.Cleanup(server.Close)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if tcp, ok := c.(*net.TCPConn); ok {
			_ = tcp.SetReadBuffer(32 << 10)
		}
		return c, err
	}
	client := &http.Client{Transport: &http.Transport{DialContext: dial, DisableCompression: true}}
	t.Cleanup(client.CloseIdleConnections)
	return server, client
}

type narrowListener struct{ net.Listener }

func (l narrowListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.SetWriteBuffer(32 << 10)
	}
	return c, err
}

// liveHeap is the heap's live bytes, after a collection.
func liveHeap() int64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// A large file leaves as the client reads it: the API holds one segment at a
// time, whatever the file's size, and moves its write deadline as the body
// leaves, past the server's own write timeout.
func TestHTTPProducedFileIsStreamedWithBoundedMemory(t *testing.T) {
	l, transit, agent, _, bob := tenantInvocationLab(t)
	vm := producedVM(t, l.store, agent)
	op := invokeAs(t, l.server, agent, bob, "big")
	data := randomData(t, 40*wire.ProducedSegmentBytes+777)
	sum := sha256.Sum256(data)
	id := returnFiles(t, l.store, transit, vm, op, producedFile{"big.bin", data})[0]
	server, client := narrowServer(t, l.server, time.Second)

	base := liveHeap()
	res, err := client.Get(server.URL + mintFileLink(t, l.server, bob, op, id, "").URL)
	if err != nil || res.StatusCode != 200 || res.ContentLength != int64(len(data)) {
		t.Fatal(res, err)
	}
	defer res.Body.Close()
	h := sha256.New()
	buf := make([]byte, 32<<10)
	var n, peak int64
	next := int64(1 << 20)
	for {
		k, err := res.Body.Read(buf)
		h.Write(buf[:k])
		n += int64(k)
		if n >= next {
			next += 4 << 20
			peak = max(peak, liveHeap()-base)
			time.Sleep(200 * time.Millisecond) // a slow client: the whole download outlasts WriteTimeout
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal("cut after", n, err)
		}
	}
	res.Body.Close()
	if n != int64(len(data)) || !bytes.Equal(h.Sum(nil), sum[:]) {
		t.Fatal("download", n)
	}
	t.Logf("the live heap grew by at most %d bytes during a %d-byte download", peak, len(data))
	// A few buffers of the database and HTTP connections, and one segment:
	// far below the file's size, whatever it is.
	if peak > 8<<20 {
		t.Fatalf("the live heap grew by %d bytes during a %d-byte download", peak, len(data))
	}

	// The handler reads a segment only once the client took what came before:
	// segments erased while the client pauses are never sent.
	res, err = client.Get(server.URL + mintFileLink(t, l.server, bob, op, id, "").URL)
	if err != nil || res.StatusCode != 200 {
		t.Fatal(res, err)
	}
	defer res.Body.Close()
	if _, err = io.ReadFull(res.Body, buf[:1]); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if _, err = labPool(t, l.dsn).Exec(t.Context(), "DELETE FROM produced_file_segments WHERE file_id=$1 AND idx>=8", id); err != nil {
		t.Fatal(err)
	}
	rest, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err == nil || len(rest) >= 8*wire.ProducedSegmentBytes || len(rest) < 2*wire.ProducedSegmentBytes {
		t.Fatal("the file was read ahead of the client", len(rest), err)
	}
	runtime.KeepAlive(data)
}

// A download in progress ends when its credential is revoked, at the next
// check of the rights; its link then opens nothing.
func TestHTTPProducedFileDownloadEndsWhenItsTokenIsRevoked(t *testing.T) {
	l, transit, agent, owner, _ := tenantInvocationLab(t)
	var account controlplane.ServiceAccount
	r := call(t, l.server, "POST", "/v1/service-accounts", owner, "bot", `{"name":"files bot","role":"agent_user"}`)
	if r.Code != 201 || json.Unmarshal(r.Body.Bytes(), &account) != nil {
		t.Fatal("service account", r.Code, r.Body.String())
	}
	if r = call(t, l.server, "POST", "/v1/agents/"+agent+"/assignments", owner, "asg-bot",
		`{"principal_id":"`+account.ID+`","permissions":["read_metadata","invoke","read_content"]}`); r.Code != 201 {
		t.Fatal("assign", r.Code, r.Body.String())
	}
	var issued controlplane.IssuedServiceToken
	expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	if r = call(t, l.server, "POST", "/v1/service-accounts/"+account.ID+"/tokens", owner, "bot-token",
		`{"scopes":["agent:read","agent:invoke","agent:content:read"],"expires_at":"`+expires+`"}`); r.Code != 201 || json.Unmarshal(r.Body.Bytes(), &issued) != nil {
		t.Fatal("token", r.Code, r.Body.String())
	}
	vm := producedVM(t, l.store, agent)
	op := invokeAs(t, l.server, agent, issued.Token, "bot-files")
	data := randomData(t, 20*wire.ProducedSegmentBytes)
	id := returnFiles(t, l.store, transit, vm, op, producedFile{"export.csv", data})[0]
	link := mintFileLink(t, l.server, issued.Token, op, id, "")
	server, client := narrowServer(t, l.server, 0)
	res, err := client.Get(server.URL + link.URL)
	if err != nil || res.StatusCode != 200 {
		t.Fatal(res, err)
	}
	defer res.Body.Close()
	first := make([]byte, 1<<20)
	if _, err = io.ReadFull(res.Body, first); err != nil || !bytes.Equal(first, data[:1<<20]) {
		t.Fatal(err)
	}
	if r = call(t, l.server, "POST", "/v1/service-accounts/"+account.ID+"/tokens/"+issued.ID+"/revoke", owner, "revoke-bot", `{}`); r.Code != 200 {
		t.Fatal("revoke", r.Code, r.Body.String())
	}
	rest, err := io.ReadAll(res.Body)
	// The rights are checked again every 16 segments (8 MiB).
	if err == nil || len(first)+len(rest) >= len(data) || len(first)+len(rest) > 17*wire.ProducedSegmentBytes {
		t.Fatal("the download went on after its token was revoked", len(first)+len(rest), err)
	}
	if got := fetch(t, l.server, "GET", link.URL); got.Code != 404 {
		t.Fatal("a revoked token's link opened", got.Code)
	}
}

// Downloads are long: each principal, and the process, holds a bounded
// number at once, and a client that stops reading is let go.
func TestHTTPProducedFileDownloadsAreBounded(t *testing.T) {
	l, transit, agent, owner, bob := tenantInvocationLab(t)
	carol := apiAddMember(t, l, owner, "carol", "agent_user")
	if r := call(t, l.server, "POST", "/v1/agents/"+agent+"/assignments", owner, "asg-carol",
		`{"principal_id":"`+carol.PrincipalID+`","permissions":["read_metadata","invoke","read_content"]}`); r.Code != 201 {
		t.Fatal("assign", r.Code, r.Body.String())
	}
	carolToken := l.sign(t, time.Now().UTC().Truncate(time.Second), "carol-jti", "carol", invokeScopes)
	vm := producedVM(t, l.store, agent)
	data := randomData(t, 6*wire.ProducedSegmentBytes)
	op := invokeAs(t, l.server, agent, bob, "bob-files")
	id := returnFiles(t, l.store, transit, vm, op, producedFile{"a.bin", data})[0]
	carolOp := invokeAs(t, l.server, agent, carolToken, "carol-files")
	carolID := returnFiles(t, l.store, transit, vm, carolOp, producedFile{"b.bin", data})[0]
	if err := l.server.LimitDownloads(0, 1, 1); err == nil {
		t.Fatal("a process bound of 0")
	}
	if err := l.server.LimitDownloads(2, 1, 2); err == nil {
		t.Fatal("a principal bound above the organization's")
	}
	if err := l.server.LimitDownloads(2, 3, 1); err == nil {
		t.Fatal("an organization bound above the process's")
	}
	if err := l.server.LimitDownloads(2, 2, 1); err != nil {
		t.Fatal(err)
	}
	// A client that stops reading is let go after the throughput window.
	producedDownloadWindow = 2 * time.Second
	defer func() { producedDownloadWindow = time.Minute }()
	server, client := narrowServer(t, l.server, 0)
	open := func(token, op, id string) *http.Response {
		t.Helper()
		res, err := client.Get(server.URL + mintFileLink(t, l.server, token, op, id, "").URL)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	refused := func(res *http.Response, status int, code string) bool {
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res.StatusCode == status && res.Header.Get("Retry-After") == "5" && strings.Contains(string(body), `"`+code+`"`)
	}
	first := open(bob, op, id)
	if _, err := io.ReadFull(first.Body, make([]byte, 1024)); err != nil || first.StatusCode != 200 {
		t.Fatal(first.StatusCode, err)
	}
	if second := open(bob, op, id); !refused(second, 429, "too_many_downloads") {
		t.Fatal("a second download of one principal", second.StatusCode)
	}
	other := open(carolToken, carolOp, carolID)
	if _, err := io.ReadFull(other.Body, make([]byte, 1024)); err != nil || other.StatusCode != 200 {
		t.Fatal("another principal's download", other.StatusCode, err)
	}
	if err := l.server.LimitDownloads(3, 2, 2); err != nil {
		t.Fatal(err)
	}
	// The organization holds its two slots; the process has a third.
	if third := open(carolToken, carolOp, carolID); !refused(third, 429, "too_many_organization_downloads") {
		t.Fatal("past the organization's downloads", third.StatusCode)
	}
	other.Body.Close()
	// The first download's client stopped reading: the throughput window
	// lets it go, and its slot of the organization with it.
	if err := l.server.LimitDownloads(3, 1, 1); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		again := open(carolToken, carolOp, carolID)
		code := again.StatusCode
		if code == 200 {
			got, err := io.ReadAll(again.Body)
			again.Body.Close()
			if err != nil || !bytes.Equal(got, data) {
				t.Fatal("download", len(got), err)
			}
			break
		}
		again.Body.Close()
		if time.Now().After(deadline) {
			t.Fatal("a stalled download kept its slot", code)
		}
		time.Sleep(100 * time.Millisecond)
	}
	first.Body.Close()
}

// The organization's produced file storage is a queue limit (ADR 025 §2).
func TestHTTPProducedFileLimitIsAQueueLimit(t *testing.T) {
	l, _, _, owner, bob := tenantInvocationLab(t)
	var status controlplane.QueueStatus
	r := call(t, l.server, "GET", "/v1/queue", owner, "", "")
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &status) != nil || status.Limits.MaxProducedFileBytes != 10<<30 ||
		!strings.Contains(r.Body.String(), `"max_produced_file_bytes":10737418240`) {
		t.Fatal("queue", r.Code, r.Body.String())
	}
	body := `{"max_pending_per_agent":100,"max_pending_tenant":1000,"max_produced_file_bytes":4194304}`
	if r = call(t, l.server, "POST", "/v1/queue/limits", bob, "member", body); r.Code != 403 {
		t.Fatal("a member set the limit", r.Code)
	}
	for _, bad := range []string{`1048575`, `1099511627777`, `-1`, `"x"`} {
		if r = call(t, l.server, "POST", "/v1/queue/limits", owner, "bad-"+bad, `{"max_pending_per_agent":100,"max_pending_tenant":1000,"max_produced_file_bytes":`+bad+`}`); r.Code != 400 {
			t.Fatal("accepted", bad, r.Code)
		}
	}
	if r = call(t, l.server, "POST", "/v1/queue/limits", owner, "files", body); r.Code != 200 || !strings.Contains(r.Body.String(), `"max_produced_file_bytes":4194304`) {
		t.Fatal("set", r.Code, r.Body.String())
	}
	if r = call(t, l.server, "GET", "/v1/queue", owner, "", ""); r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &status) != nil || status.Limits.MaxProducedFileBytes != 4<<20 {
		t.Fatal("queue", r.Code, r.Body.String())
	}
}

// A download in progress ends with the process, at once: a shutdown does not
// wait for it.
func TestHTTPProducedFileDownloadEndsAtShutdown(t *testing.T) {
	l, transit, agent, _, bob := tenantInvocationLab(t)
	vm := producedVM(t, l.store, agent)
	op := invokeAs(t, l.server, agent, bob, "files")
	data := randomData(t, 8*wire.ProducedSegmentBytes)
	id := returnFiles(t, l.store, transit, vm, op, producedFile{"a.bin", data})[0]
	server, client := narrowServer(t, l.server, 0)
	res, err := client.Get(server.URL + mintFileLink(t, l.server, bob, op, id, "").URL)
	if err != nil || res.StatusCode != 200 {
		t.Fatal(res, err)
	}
	defer res.Body.Close()
	if _, err = io.ReadFull(res.Body, make([]byte, 1024)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // the handler waits on a full socket
	start := time.Now()
	l.server.EndDownloads()
	l.server.EndDownloads()
	rest, err := io.ReadAll(res.Body)
	if err == nil || 1024+len(rest) >= len(data) || time.Since(start) > 10*time.Second {
		t.Fatal("a download outlived the shutdown", 1024+len(rest), err, time.Since(start))
	}
}

// A person signed in through an application (its OIDC token's six scopes)
// lists, links and downloads the files of their own invocation; the
// application's backend token (application:sync) reaches none of it.
func TestHTTPApplicationMemberDownloadsItsReturnedFile(t *testing.T) {
	f := newRBACFixture(t)
	op, id := f.own["app-member"]["made"], f.own["app-member"]["produced"]
	member, backend := f.token(t, "app-member"), f.token(t, "app-backend")
	r := call(t, f.server, "GET", "/v1/invocations/"+op+"/files", member, "", "")
	if r.Code != 200 || !strings.Contains(r.Body.String(), id) || !strings.Contains(r.Body.String(), "matrix.txt") {
		t.Fatal("list", r.Code, r.Body.String())
	}
	link := mintFileLink(t, f.server, member, op, id, "")
	if got := fetch(t, f.server, "GET", link.URL); got.Code != 200 || got.Body.String() != "private file" || got.Header().Get("Content-Type") != "text/plain" {
		t.Fatal("download", got.Code, got.Body.String())
	}
	for _, try := range []*httptest.ResponseRecorder{
		call(t, f.server, "GET", "/v1/invocations/"+op+"/files", backend, "", ""),
		call(t, f.server, "POST", "/v1/invocations/"+op+"/files/"+id+"/link", backend, "", ""),
	} {
		if try.Code != 404 || strings.Contains(try.Body.String(), "matrix.txt") {
			t.Fatal("the application's backend", try.Code, try.Body.String())
		}
	}
}
