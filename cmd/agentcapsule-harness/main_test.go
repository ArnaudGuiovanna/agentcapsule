package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/ociregistry"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/ociregistry/registrytest"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/sandbox"
)

// capture runs the CLI and returns what it printed.
func capture(t *testing.T, args ...string) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	runErr := run(args)
	os.Stdout = stdout
	w.Close()
	var out bytes.Buffer
	_, _ = io.Copy(&out, r)
	if runErr != nil {
		t.Fatal(args[0], runErr)
	}
	return strings.TrimSpace(out.String())
}

// A publisher packs, pushes and signs a harness with the CLI; a platform that
// trusts the generated public key imports it, and knows who signed it.
func TestPublisherSignsWhatThePlatformImports(t *testing.T) {
	reg := registrytest.New()
	defer reg.Close()
	reg.NoReferrers = true // like GHCR: the referrers tag schema is used
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "rootfs/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rootfs/bin/harness"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := "schema: agentcapsule.harness/v1\nname: echo\nversion: 1.0.0\nprotocol: capsule.v1\narchitecture: x86_64\nbase: agentcapsule-guest/1\nentrypoint: [/bin/harness]\n"
	if err := os.WriteFile(filepath.Join(dir, "harness.yaml"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	capture(t, "pack", "--manifest", filepath.Join(dir, "harness.yaml"), "--rootfs", filepath.Join(dir, "rootfs"), "--size-mib", "2", "--out", filepath.Join(dir, "package"))
	ref := capture(t, "push", "--dir", filepath.Join(dir, "package"), "--registry", reg.Host(), "--repository", "acme/echo", "--tag", "1.0.0", "--local")
	capture(t, "keygen", "--out", filepath.Join(dir, "publisher"))
	if st, err := os.Stat(filepath.Join(dir, "publisher.key")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal("private key not private", err)
	}
	if err := run([]string{"keygen", "--out", filepath.Join(dir, "publisher")}); err == nil {
		t.Fatal("keygen overwrote an existing key")
	}
	capture(t, "sign", "--key", filepath.Join(dir, "publisher.key"), "--ref", ref, "--local")

	pkgDir, keyPath, bundle := filepath.Join(dir, "package"), filepath.Join(dir, "publisher.pub"), filepath.Join(dir, "offline.json")
	var signed map[string]string
	text := capture(t, "sign-offline", "--dir", pkgDir, "--key", filepath.Join(dir, "publisher.key"), "--out", bundle, "--json")
	if err := json.Unmarshal([]byte(text), &signed); err != nil || signed["name"] != "echo" || signed["version"] != "1.0.0" ||
		signed["base"] != "agentcapsule-guest/1" || !strings.HasSuffix(ref, "@"+signed["digest"]) {
		t.Fatal("wrong offline package metadata", text, err)
	}
	if check := capture(t, "digest", "--dir", pkgDir, "--key", keyPath, "--bundle", bundle, "--json"); check != text {
		t.Fatal("offline verification differs from the signed identity", check)
	}
	capture(t, "keygen", "--out", filepath.Join(dir, "other"))
	if err := run([]string{"digest", "--dir", pkgDir, "--key", filepath.Join(dir, "other.pub"), "--bundle", bundle}); err == nil {
		t.Fatal("verified an offline bundle with an unrelated key")
	}
	capture(t, "attach", "--key", keyPath, "--bundle", bundle, "--ref", ref, "--local")

	// The publisher checks what the platform will see before handing it over.
	export := filepath.Join(dir, "verified")
	report := capture(t, "verify", "--ref", ref, "--key", keyPath, "--local", "--output", export)
	if !strings.Contains(report, `"signer": "sha256:`) || !strings.Contains(report, `"name": "echo"`) {
		t.Fatal("verify did not report the signed package", report)
	}
	if got := capture(t, "digest", "--dir", export); got != signed["digest"] {
		t.Fatalf("exported package digest = %q, want %q", got, signed["digest"])
	}
	if err := run([]string{"verify", "--ref", ref, "--key", keyPath, "--local", "--output", export}); err == nil {
		t.Fatal("verify replaced an existing directory")
	}
	rejected := filepath.Join(dir, "untrusted")
	if err := run([]string{"verify", "--ref", ref, "--key", filepath.Join(dir, "other.pub"), "--local", "--output", rejected}); err == nil {
		t.Fatal("verify accepted an unrelated key")
	}
	if _, err := os.Stat(rejected); !os.IsNotExist(err) {
		t.Fatal("failed verification left a package in the output directory", err)
	}

	pub, err := os.ReadFile(filepath.Join(dir, "publisher.pub"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := ociregistry.ParsePublisherKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ociregistry.ParseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	f, err := ociregistry.NewFetcher(ociregistry.Policy{RequireSignatures: true, Rules: []ociregistry.Rule{
		{Host: reg.Host(), Repositories: []string{"acme/"}, Local: true, Keys: []ociregistry.PublisherKey{key}}}}, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := f.Fetch(t.Context(), parsed, t.TempDir())
	if err != nil || pkg.Signer != key.ID {
		t.Fatal("the platform did not accept the publisher's signature", err)
	}
}

// REG-01: verify inspects the image in the sandbox, or not at all. Where the
// sandbox cannot be set up, it fails and names --unconfined; with that flag
// an account that is not root inspects without the sandbox, and root is
// refused it.
func TestVerifyNeverFallsBackToAnUnconfinedInspection(t *testing.T) {
	reg := registrytest.New()
	defer reg.Close()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "rootfs/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rootfs/bin/harness"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := "schema: agentcapsule.harness/v1\nname: echo\nversion: 1.0.0\nprotocol: capsule.v1\narchitecture: x86_64\nbase: agentcapsule-guest/1\nentrypoint: [/bin/harness]\n"
	if err := os.WriteFile(filepath.Join(dir, "harness.yaml"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	capture(t, "pack", "--manifest", filepath.Join(dir, "harness.yaml"), "--rootfs", filepath.Join(dir, "rootfs"), "--size-mib", "2", "--out", filepath.Join(dir, "package"))
	ref := capture(t, "push", "--dir", filepath.Join(dir, "package"), "--registry", reg.Host(), "--repository", "acme/echo", "--local")

	// This machine cannot set the sandbox up.
	check, euid := checkInspection, geteuid
	defer func() { checkInspection, geteuid = check, euid }()
	checkInspection = func(context.Context, sandbox.Options) error { return sandbox.ErrUnavailable }
	if err := run([]string{"verify", "--ref", ref, "--local"}); err == nil || !strings.Contains(err.Error(), "--unconfined") {
		t.Fatal("verify inspected without its sandbox, unasked:", err)
	}
	if report := capture(t, "verify", "--ref", ref, "--local", "--unconfined"); !strings.Contains(report, `"name": "echo"`) {
		t.Fatal("verify --unconfined did not report the package:", report)
	}
	geteuid = func() int { return 0 }
	if err := run([]string{"verify", "--ref", ref, "--local", "--unconfined"}); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatal("verify --unconfined ran as root:", err)
	}
}
