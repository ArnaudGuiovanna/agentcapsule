package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/hostops"
)

// piReceipt is a host pi enable receipt for release, made by the helper of
// the CLI of release cli ("" for a helper older than the field).
func piReceipt(release, cli string) []byte {
	digest := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	receipt := map[string]any{"schema": "agentcapsule.pi-host/v1", "release": release, "signer": digest("f"),
		"packages": map[string]string{"pi-agent": piRegistry + "@" + digest("a"), "agentcapsule-corpus-builder": piRegistry + "@" + digest("b")},
		"system_image": map[string]any{"reference": "pi-linux@" + release[1:], "kernel_digest": digest("c"),
			"initrd_digest": digest("d"), "features": []string{"corpus.mount"}}}
	if cli != "" {
		receipt["cli_release"] = cli
	}
	raw, _ := json.Marshal(receipt)
	return raw
}

func withCLIRelease(t *testing.T, release string) {
	saved := hostops.Version
	hostops.Version = release
	t.Cleanup(func() { hostops.Version = saved })
}

// An older CLI's helper named the first installation's guest in
// pi-linux@<release>, and the approval is for good: pi import refuses a
// receipt that the CLI of the installed release did not make, before any
// request.
func TestPiImportNeedsTheReceiptOfTheInstalledReleaseCLI(t *testing.T) {
	for _, c := range []struct{ name, cli, release, made, want string }{
		{"receipt of an older helper", "v0.1.22", "v0.1.22", "", "made by a CLI older than v0.1.22"},
		{"receipt of another release's helper", "v0.1.22", "v0.1.22", "v0.1.21", "made by the CLI of v0.1.21"},
		{"development helper", "v0.1.22", "v0.1.22", "development", "made by the CLI of development"},
		{"another release's CLI", "v0.1.21", "v0.1.22", "v0.1.22", "this CLI is v0.1.21: run agentcapsule self update --to v0.1.22"},
	} {
		t.Run(c.name, func(t *testing.T) {
			withCLIRelease(t, c.cli)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Errorf("unexpected request %s", r.URL)
				http.NotFound(w, r)
			}))
			defer srv.Close()
			api := &client{http: srv.Client(), connection: connection{URL: srv.URL, Kind: "platform", Token: "test"}}
			err := (console{in: bytes.NewReader(piReceipt(c.release, c.made)), out: io.Discard, errout: io.Discard}).piImport(t.Context(), api, options{"file": "-"})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
		})
	}
}

// A development CLI imports what it is given; the release CLI imports its
// own release's receipt. pi-linux@<release> already approved with another
// pair is explained, with the recovery.
func TestPiImportExplainsAnImageApprovedWithAnotherPair(t *testing.T) {
	for _, c := range []struct{ cli, made string }{{"development", ""}, {"v0.1.22", "v0.1.22"}} {
		t.Run(c.cli, func(t *testing.T) {
			withCLIRelease(t, c.cli)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/version":
					io.WriteString(w, `{"api_major":1,"cli_protocol":1}`)
				case "/v1/platform/session":
					io.WriteString(w, `{"id":"approved"}`)
				case "/v1/system-images":
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusConflict)
					io.WriteString(w, `{"status":409,"code":"invalid_transition"}`)
				default:
					t.Errorf("unexpected request %s", r.URL)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			api := &client{http: srv.Client(), connection: connection{URL: srv.URL, Kind: "platform", Token: "test"}}
			err := (console{in: bytes.NewReader(piReceipt("v0.1.22", c.made)), out: io.Discard, errout: io.Discard}).piImport(t.Context(), api, options{"file": "-"})
			if err == nil || !strings.Contains(err.Error(), "pi-linux@0.1.22 is already approved with another kernel and initrd") ||
				!strings.Contains(err.Error(), "HTTP 409 invalid_transition") || !strings.Contains(err.Error(), "docs/pi.md") {
				t.Fatal(err)
			}
		})
	}
}

// The recovery from an image approved with the wrong pair: a template on
// the release's pair approved under another name.
func TestPiTemplateTakesAnotherSystemImage(t *testing.T) {
	template := func(image string) (map[string]any, error) {
		o := options{"release": "v0.1.22", "alias": "pi-model", "corpus": "compagnon", "corpus-version": "1"}
		if image != "" {
			o["system-image"] = image
		}
		b, err := piTemplate([]string{"lesson"}, o)
		if err != nil {
			return nil, err
		}
		var spec map[string]any
		if err = json.Unmarshal(b, &spec); err != nil {
			t.Fatal(err)
		}
		return spec, nil
	}
	for image, want := range map[string]string{"": "pi-linux@0.1.22", "pi-linux-guest@0.1.22": "pi-linux-guest@0.1.22"} {
		spec, err := template(image)
		if err != nil || spec["system_image"] != want || spec["harness"].(map[string]any)["version"] != "0.1.22" {
			t.Fatal(image, spec, err)
		}
	}
	for _, bad := range []string{"pi-linux", "a@b@c", "a b@1", "@1", "a@", strings.Repeat("a", 99) + "@1"} {
		if spec, err := template(bad); err == nil {
			t.Errorf("--system-image %q accepted: %v", bad, spec)
		}
	}
}
