// agentcapsule-harness builds and publishes harness packages. It runs on a
// developer machine or in CI, never on the platform host:
//
//	agentcapsule-harness pack --manifest harness.yaml --rootfs ./rootfs --size-mib 64 --out ./package
//	agentcapsule-harness push --dir ./package --registry ghcr.io --repository org/echo --tag 1.0.0
//	agentcapsule-harness keygen --out ./publisher
//	agentcapsule-harness sign --key ./publisher.key --ref ghcr.io/org/echo@sha256:...
//	agentcapsule-harness verify --ref ghcr.io/org/echo@sha256:... --key ./publisher.pub
//
// push prints the reference pinned by digest, which the platform operator
// imports with POST /v1/harness-imports. sign attaches a signature in the
// cosign v3 format ("cosign sign --key" works as well); the operator trusts the
// matching public key. verify downloads a package and checks it as the
// platform's importer would, debugfs confined as on the platform; where this
// machine cannot confine it (no user namespaces), verify fails, unless it is
// given --unconfined and does not run as root. The registry password, if any,
// is read from AGENTCAPSULE_REGISTRY_PASSWORD, never from the command line.
package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/harnesspkg"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/ociregistry"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/sandbox"
)

// nobody is the account debugfs runs as when verify runs as root.
const nobody = 65534

// checkInspection and geteuid are replaced by the tests.
var (
	checkInspection = harnesspkg.CheckInspection
	geteuid         = os.Geteuid
)

// inspection confines debugfs as the platform's worker does (package
// sandbox), or fails when this machine cannot. unconfined (--unconfined)
// inspects without the sandbox instead, for a machine without it (a
// container without user namespaces, as in CI); never as root, where a flaw
// of e2fsprogs would act as root. The platform's worker has no such option.
func inspection(ctx context.Context, unconfined bool) (sandbox.Options, error) {
	if unconfined {
		if geteuid() == 0 {
			return sandbox.Options{}, errors.New("--unconfined is refused as root: run verify as another account, or confined")
		}
		fmt.Fprintln(os.Stderr, "warning: debugfs inspects the image unconfined (--unconfined)")
		return sandbox.Options{Unconfined: true}, nil
	}
	sb := sandbox.Options{UID: nobody, GID: nobody}
	if err := checkInspection(ctx, sb); err != nil {
		return sb, fmt.Errorf("debugfs cannot run confined on this machine: %w; "+
			"run verify as an account that is not root with --unconfined to inspect the image without the sandbox", err)
	}
	return sb, nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: agentcapsule-harness pack|push|keygen|sign|verify|digest|sign-offline|attach [flags]")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	switch args[0] {
	case "pack":
		return pack(ctx, args[1:])
	case "push":
		return push(ctx, args[1:])
	case "digest":
		return digestPackage(args[1:])
	case "sign-offline":
		return signOffline(args[1:])
	case "attach":
		return attachBundle(ctx, args[1:])
	case "keygen":
		return keygen(args[1:])
	case "sign":
		return signPackage(ctx, args[1:])
	case "verify":
		return verifyPackage(ctx, args[1:])
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func pack(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	manifest := fs.String("manifest", "harness.yaml", "harness manifest")
	rootfs := fs.String("rootfs", "", "directory whose content becomes the read-only harness filesystem")
	size := fs.Int("size-mib", 64, "filesystem size in MiB")
	out := fs.String("out", "", "new output directory for the package")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *rootfs == "" || *out == "" {
		return errors.New("--rootfs and --out are required")
	}
	raw, err := os.ReadFile(*manifest)
	if err != nil {
		return err
	}
	m, err := harnesspkg.ParseManifest(raw)
	if err != nil {
		return err
	}
	if err = os.Mkdir(*out, 0o755); err != nil {
		return err
	}
	if err = harnesspkg.BuildRootfs(ctx, m, *rootfs, filepath.Join(*out, harnesspkg.RootfsFile), *size); err != nil {
		return err
	}
	if err = harnesspkg.WritePackage(*out, m); err != nil {
		return err
	}
	fmt.Printf("packed %s %s into %s\n", m.Name, m.Version, *out)
	return nil
}

func push(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("push", flag.ContinueOnError)
	dir := fs.String("dir", "", "package directory written by pack")
	registry := fs.String("registry", "", "registry host, e.g. ghcr.io")
	repository := fs.String("repository", "", "repository, e.g. org/echo")
	tag := fs.String("tag", "", "optional tag; the digest is what the platform pins")
	username := fs.String("username", "", "registry user; password from AGENTCAPSULE_REGISTRY_PASSWORD")
	local := fs.Bool("local", false, "plain HTTP registry on a private network (development only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dir == "" || *registry == "" || *repository == "" {
		return errors.New("--dir, --registry and --repository are required")
	}
	rule := ociregistry.Rule{Host: *registry, Repositories: []string{*repository}, Local: *local,
		Username: *username, Password: os.Getenv("AGENTCAPSULE_REGISTRY_PASSWORD")}
	ref, err := ociregistry.Push(ctx, rule, *repository, *tag, *dir)
	if err != nil {
		return err
	}
	fmt.Println(ref.String())
	return nil
}

// keygen writes a new ECDSA P-256 publisher key pair: <out>.key (PKCS#8,
// private, never overwritten) and <out>.pub, the key operators trust.
func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "path prefix for <out>.key and <out>.pub")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("--out is required")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	pub, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return err
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})
	id, err := ociregistry.ParsePublisherKey(pubPEM)
	if err != nil {
		return err
	}
	if err = writeNew(*out+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}), 0o600); err != nil {
		return err
	}
	if err = writeNew(*out+".pub", pubPEM, 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %s.key (keep private) and %s.pub (key ID %s)\n", *out, *out, id.ID)
	return nil
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// signPackage signs a pushed package with an unencrypted PKCS#8 or EC private
// key and attaches the signature to it in the registry.
func signPackage(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	keyPath := fs.String("key", "", "PEM private key (PKCS#8 or EC), unencrypted")
	refText := fs.String("ref", "", "package reference pinned by digest, as printed by push")
	username := fs.String("username", "", "registry user; password from AGENTCAPSULE_REGISTRY_PASSWORD")
	local := fs.Bool("local", false, "plain HTTP registry on a private network (development only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *refText == "" {
		return errors.New("--key and --ref are required")
	}
	ref, err := ociregistry.ParseReference(*refText)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*keyPath)
	if err != nil {
		return err
	}
	key, err := parsePrivateKey(raw)
	if err != nil {
		return err
	}
	rule := ociregistry.Rule{Host: ref.Registry, Repositories: []string{ref.Repository}, Local: *local,
		Username: *username, Password: os.Getenv("AGENTCAPSULE_REGISTRY_PASSWORD")}
	digest, err := ociregistry.Sign(ctx, rule, ref, key)
	if err != nil {
		return err
	}
	fmt.Printf("signed %s (signature %s)\n", ref.String(), digest)
	return nil
}

func parsePrivateKey(raw []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("the key is not PEM (encrypted cosign keys: use cosign sign --key)")
	}
	switch block.Type {
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		if s, ok := k.(crypto.Signer); ok {
			return s, nil
		}
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)
	}
	return nil, errors.New("unsupported private key (encrypted cosign keys: use cosign sign --key)")
}

type keyFiles []string

func (k *keyFiles) String() string     { return strings.Join(*k, ",") }
func (k *keyFiles) Set(v string) error { *k = append(*k, v); return nil }

// verifyPackage downloads a package pinned by digest and runs the importer's
// checks: manifest digest and layout, blob digests, harness.yaml, ext4 image
// inspection, and, when keys are given, a signature by one of them.
func verifyPackage(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	refText := fs.String("ref", "", "package reference pinned by digest")
	export := fs.String("output", "", "retain the verified package in a new directory")
	ranges := fs.Bool("range-downloads", false, "fetch large blobs in bounded, retried byte ranges (requires registry range support)")
	var keys, blobHosts keyFiles
	fs.Var(&blobHosts, "blob-host", "approved blob redirect host; repeatable")
	fs.Var(&keys, "key", "trusted publisher public key (PEM); repeatable; requires a signature by one of them")
	username := fs.String("username", "", "registry user; password from AGENTCAPSULE_REGISTRY_PASSWORD")
	local := fs.Bool("local", false, "plain HTTP registry on a private network (development only)")
	maxMiB := fs.Int("max-mib", 1024, "largest harness.ext4 accepted")
	unconfined := fs.Bool("unconfined", false, "inspect the image without the sandbox, where this machine cannot set it up (never as root)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *refText == "" {
		return errors.New("--ref is required")
	}
	ref, err := ociregistry.ParseReference(*refText)
	if err != nil {
		return err
	}
	rule := ociregistry.Rule{Host: ref.Registry, Repositories: []string{ref.Repository}, Local: *local,
		Username: *username, Password: os.Getenv("AGENTCAPSULE_REGISTRY_PASSWORD")}
	rule.BlobHosts = blobHosts
	for _, path := range keys {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		key, err := ociregistry.ParsePublisherKey(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		rule.Keys = append(rule.Keys, key)
	}
	f, err := ociregistry.NewFetcher(ociregistry.Policy{Rules: []ociregistry.Rule{rule}, RequireSignatures: len(keys) > 0}, int64(*maxMiB)<<20)
	if err != nil {
		return err
	}
	if f.Sandbox, err = inspection(ctx, *unconfined); err != nil {
		return err
	}
	if *ranges {
		f.EnableRangeDownloads()
	}
	parent := ""
	if *export != "" {
		if _, err := os.Lstat(*export); !errors.Is(err, os.ErrNotExist) {
			if err == nil {
				return fmt.Errorf("output directory already exists: %s", *export)
			}
			return err
		}
		parent = filepath.Dir(*export)
	}
	dir, err := os.MkdirTemp(parent, "agentcapsule-verify-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	pkg, err := f.Fetch(ctx, ref, dir)
	if err != nil {
		return err
	}
	if *export != "" {
		if err = os.Rename(dir, *export); err != nil {
			return err
		}
	}
	out, err := json.MarshalIndent(map[string]any{"reference": ref.String(), "name": pkg.Manifest.Name, "version": pkg.Manifest.Version, "base": pkg.Manifest.Base,
		"entrypoint": pkg.Manifest.Entrypoint, "rootfs_digest": pkg.RootfsDigest, "rootfs_bytes": pkg.RootfsSize, "signer": pkg.Signer}, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(out))
	return nil
}
