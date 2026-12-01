//go:build linux && adapter_live

package agentadapter

import (
	"context"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/harnessstore"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/llmgateway"
)

// timedForwarder records when the gateway relays each provider event to the
// guest's model endpoint.
type timedForwarder struct {
	*gatewayForwarder
	mu     sync.Mutex
	events []time.Time
}

func (f *timedForwarder) ForwardLLMStream(ctx context.Context, key string, in capsuleprotocol.LLMForward) iter.Seq2[capsuleprotocol.LLMStreamFrame, error] {
	return func(yield func(capsuleprotocol.LLMStreamFrame, error) bool) {
		for frame, err := range f.gatewayForwarder.ForwardLLMStream(ctx, key, in) {
			if frame.Type == "event" {
				f.mu.Lock()
				f.events = append(f.events, time.Now())
				f.mu.Unlock()
			}
			if !yield(frame, err) {
				return
			}
		}
	}
}

// Pi as its image runs it (profile.mjs, job-json input), through the
// adapter's model endpoint and the platform's gateway stream code, to a
// provider that sends one token every 60 ms; Pi's output goes through the
// adapter's output stream to the platform channel's host. Every token must
// reach the host before the provider ends, within the adapter's frame
// interval and the hops' own latency, and not as one block at the end.
//
//	AGENTCAPSULE_ADAPTER_PI        the pi executable
//	AGENTCAPSULE_ADAPTER_NODE_DIR  directory holding the node it runs on
func TestLivePiStreamsEachTokenBeforeTheProviderEnds(t *testing.T) {
	pi, nodeDir := os.Getenv("AGENTCAPSULE_ADAPTER_PI"), os.Getenv("AGENTCAPSULE_ADAPTER_NODE_DIR")
	if pi == "" || nodeDir == "" {
		t.Skip("AGENTCAPSULE_ADAPTER_PI and AGENTCAPSULE_ADAPTER_NODE_DIR select the Pi check")
	}
	stream := os.Getenv("AGENTCAPSULE_ADAPTER_PI_STREAM")
	if stream == "" {
		stream = "../../examples/pi-agent/stream.mjs"
	}
	profile, err := filepath.Abs(filepath.Join(filepath.Dir(stream), "profile.mjs"))
	if err != nil {
		t.Fatal(err)
	}
	const tokens, every = 30, 60 * time.Millisecond
	var mu sync.Mutex
	var sent []time.Time
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		chunk := func(body string) {
			fmt.Fprintf(w, "data: %s\n\n", body)
			w.(http.Flusher).Flush()
		}
		head := `"id":"c","object":"chat.completion.chunk","created":1,"model":"m"`
		chunk(`{` + head + `,"choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}]}`)
		for i := range tokens {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(every):
			}
			mu.Lock()
			sent = append(sent, time.Now())
			mu.Unlock()
			chunk(fmt.Sprintf(`{%s,"choices":[{"index":0,"delta":{"content":"w%02d "},"finish_reason":null}]}`, head, i))
		}
		chunk(`{` + head + `,"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`)
		chunk(`{` + head + `,"choices":[],"usage":{"prompt_tokens":9,"completion_tokens":30}}`)
		chunk(`[DONE]`)
	}))
	defer provider.Close()
	forwarder := &timedForwarder{gatewayForwarder: &gatewayForwarder{
		g: llmgateway.NewForTests(llmgateway.Config{Timeout: time.Minute}, llmgateway.TestOptions{Loopback: true}), base: provider.URL, model: "m"}}
	source := `import {runJob} from ` + fmt.Sprintf("%q", "file://"+profile) +
		`; const b=[]; for await (const x of process.stdin) b.push(x); process.exitCode=await runJob(JSON.parse(Buffer.concat(b)), {pi:process.env.PI_BIN});`
	cfg, err := ParseConfig([]byte(fmt.Sprintf(`{"version":1,"command":[%q,"--input-type=module","-e",%q],"input":"job-json","timeout_seconds":120,`+
		`"models":{"pi-model":"oa"},"env":{"PI_OFFLINE":"1","PI_SKIP_VERSION_CHECK":"1","PI_TELEMETRY":"0","PI_BIN":%q,"PATH":%q}}`,
		filepath.Join(nodeDir, "node"), source, pi, nodeDir+":/usr/local/bin:/usr/bin:/bin")))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ModelAddress = serveEndpoint(t, cfg, forwarder)
	host := &streamHost{}
	p := newStreamPlatform(t, host)
	store, err := harnessstore.Open(t.Context(), filepath.Join(t.TempDir(), "adapter.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	home := t.TempDir()
	engine, err := New("a", home, store, p, CommandRunner(cfg, home))
	if err != nil {
		t.Fatal(err)
	}
	e := invocation(t, "pi-stream", "Answer with the words you receive.")
	if _, err = store.Apply(t.Context(), e, func(ctx context.Context, tx harnessstore.SQL) ([]byte, error) { return engine.Handle(ctx, e, tx) }); err != nil {
		t.Fatal(err)
	}
	if _, err = engine.Step(t.Context()); err != nil {
		t.Fatal(err)
	}
	var want strings.Builder
	for i := range tokens {
		fmt.Fprintf(&want, "w%02d ", i)
	}
	if len(p.completions) != 1 || p.completions[0].Outcome != "completed" || p.completions[0].Content[0].Text != want.String() {
		t.Fatal("answer", p.completions)
	}
	if host.text() != want.String() {
		t.Fatal("streamed", host.text())
	}
	mu.Lock()
	defer mu.Unlock()
	frames := host.stored()
	arrived := map[string]time.Time{}
	for _, f := range frames {
		for _, w := range strings.Fields(f.text) {
			arrived[w] = f.at
		}
	}
	forwarder.mu.Lock()
	relayed := forwarder.events
	forwarder.mu.Unlock()
	var worst time.Duration
	for i := range tokens {
		delay := arrived[fmt.Sprintf("w%02d", i)].Sub(sent[i])
		worst = max(worst, delay)
		gateway := "-"
		// Events: the role chunk first, then one per token.
		if i+1 < len(relayed) {
			gateway = relayed[i+1].Sub(sent[i]).String()
		}
		t.Logf("token %02d: provider +%s, gateway relayed after %s, host stored after %s", i, sent[i].Sub(sent[0]), gateway, delay)
	}
	t.Logf("%d tokens in %d frames; worst provider-to-host delay %s", tokens, len(frames), worst)
	if !arrived["w00"].Before(sent[tokens-1]) {
		t.Fatal("the first token reached the host after the provider's last")
	}
	if len(frames) < tokens/2 {
		t.Fatal("tokens arrived in", len(frames), "frames")
	}
	// The frame interval, Pi's and Node's own handling, and the host's 10 ms
	// window; generous for a loaded machine.
	if worst > outputFrameInterval+400*time.Millisecond {
		t.Fatal("a token reached the host after", worst)
	}
}
