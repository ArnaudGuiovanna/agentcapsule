package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/hostops"
)

const installHelp = `Usage: agentcapsule install [options]

Install the signed server bundle on this x86-64 Linux host with systemd and
KVM. This CLI selects its release tag, or the latest stable release for an
unversioned CLI. In a terminal, install asks for sudo if needed and reports
progress until the demonstration agent responds.

  --ssh USER@HOST        Connect from this workstation using SSH and sudo -n
  --to TAG               Select an exact release tag
  --profile FILE         Read the installation profile JSON on the target
  --plan-only            Verify release metadata and return the operation ID
  --json                 Print the operation receipt immediately (local root)
  --non-interactive      Run without prompts or a terminal progress display
  --offline DIR          Read release assets from this directory on the target
  --trusted-root FILE    Use this trusted Sigstore root for offline verification
  --development-key FILE Trust a local public key for an offline -dev.N build
  --allow-older          Install a release older than this CLI's, or than the
                         highest release the host has installed

  agentcapsule install
  agentcapsule install --ssh admin@host --plan-only
  agentcapsule install --ssh admin@host
  agentcapsule host operation wait host_ID --ssh admin@host

Repeat the plan's options without --plan-only to start installation.
`

const updateHelp = `Usage: agentcapsule update check [--to TAG]
       agentcapsule update plan [--to TAG] [--local-backup] [options]
       agentcapsule update apply --plan host_ID
       agentcapsule rollback plan --to TAG [--local-backup] [options]
       agentcapsule rollback apply --plan host_ID

Update the server on this host, or roll it back to an older signed release,
as root (sudo) or over SSH. A plan verifies the release and the database
history and returns its operation ID. Apply starts that operation: backup,
drain, switch, guest, services and a demonstration invocation. Follow it with
agentcapsule host operation wait host_ID.

The guest phase gives the worker the release's Firecracker and jailer, and
offers the release's kernel and initrd beside the pairs its agents boot.
An agent keeps its pair until a rollout moves it to a template on the new
one. agentcapsule host operation show host_ID prints the worker's guest
before and after the operation (guest).

  --ssh USER@HOST        Connect from this workstation using SSH and sudo -n
  --to TAG               Select an exact release tag (required by rollback)
  --profile FILE         Read the installation profile JSON on the target
  --offline DIR          Read release assets from this directory on the target
  --trusted-root FILE    Use this trusted Sigstore root for offline verification
  --development-key FILE Trust a local public key for an offline -dev.N build
  --allow-older          Update to a release older than the highest the host
                         has installed (update plan)
  --local-backup         Single-machine test installation only: back up on
                         this host instead of requiring off-host pgBackRest
                         repositories. Without pgbackrest_config in the
                         profile, a pg_dumpall of the managed PostgreSQL
                         cluster goes to /var/lib/agentcapsule-install/backups
                         (the three newest are kept). The backup does not
                         protect against losing this machine, and agent
                         volumes are not copied. The plan records the option;
                         apply cannot change it.

  sudo agentcapsule update plan
  sudo agentcapsule update plan --to TAG --local-backup
  sudo agentcapsule update apply --plan host_ID
  sudo agentcapsule host operation wait host_ID
`

const hostOIDCHelp = `Usage: agentcapsule host oidc COMMAND [--ssh USER@HOST]
                         [--admin NAME --admin-password-file FILE|-]

Manage the bundled Keycloak realm "agentcapsule" on the host, as root.

  client create NAME --redirect-uri URI [--redirect-uri URI ...] [--update]
      Create a public application client with the bundled monapp client's
      settings: code flow with S256 PKCE only, the application scopes on
      request, the agentcapsule-api audience. The origins of its redirect
      URIs may call the token endpoint from a browser, and its redirect URIs
      are its post-logout redirects. An identical client reports unchanged;
      a client with other settings is refused unless --update applies the
      profile and these redirect URIs. The answer gives the issuer and the
      fingerprints of its signing keys for app register --key-fingerprint.
  client list
  realm update
      Apply the bundled realm's brute-force detection and single-use
      refresh tokens, declare the application scopes and the members'
      names (profile) it lacks, give them to the application clients, and
      leave the names to administrators, in a realm imported from an
      earlier release.
  user create USERNAME --email EMAIL --password-file FILE|-
      [--temporary-password] [--first-name NAME --last-name NAME] [--update]
      Create an enabled member with a verified email. --temporary-password
      requires a new password at first sign-in. The names are the member's
      name in the PaaS, which only administrators change. An identical
      member reports unchanged and keeps its password. --update applies the
      email and names and sets this password.
  user disable USERNAME
      Disable a member and end its sessions.
  retire-bootstrap-admin

The bootstrap administrator from oidc.env signs in while it exists. After
retire-bootstrap-admin, name a permanent administrator of the master realm
with --admin NAME --admin-password-file FILE|-. Passwords are read on this
workstation from a private file or standard input and reach the host inside
the helper program, never as arguments.
`

const hostCapacityHelp = `Usage: agentcapsule host capacity show [--vm-vcpus N] [--vm-memory-mib N] [--ssh USER@HOST]
       agentcapsule host capacity set [--max-active N] [--storage-mib N] [--vm-vcpus N] [--vm-memory-mib N] [--ssh USER@HOST]

Change an existing installation's capacity, as root (sudo) or over SSH,
without an update. Show prints the installation's max_active and
storage_mib, the vCPUs and memory set checks against (budget), and how many
VMs of a size fit in them.

  --max-active N     VMs that may run at once on this host (1 to 1000).
                     Each slot must hold a VM of --vm-vcpus and
                     --vm-memory-mib (default 2 and 2048, the Pi template's)
                     with 256 MiB for its VMM, within the host's vCPUs and
                     its available memory less 10 % of the host's memory,
                     or the provisioning budgets of worker.json. The change
                     restarts the worker, which reads the value at start,
                     and waits for it to log that it started.
  --storage-mib N    Disk the agents' volumes may reserve on this host, in
                     MiB, at most the size of the file system that holds
                     them and at least what they reserve now.

Set runs as a host operation: it prints the operation's report, and
agentcapsule host operation show host_ID shows it later. It also records the
new values in the installed profile. An update plan made before the change
is refused: run update plan again.

  sudo agentcapsule host capacity show
  sudo agentcapsule host capacity set --max-active 3 --storage-mib 40960
`

const hostEnrollmentHelp = `Usage: agentcapsule host enrollment issue --output-file FILE [--ssh USER@HOST]

Issue a new single-use platform enrollment, valid 15 minutes, for the
installation's platform account. The proof is written only to FILE, a new
private file on this workstation. Then log in with it:

  agentcapsule --context CONTEXT login --enrollment-file FILE
`

var enrollmentProof = regexp.MustCompile(`^acpe_[A-Za-z0-9_-]{43}$`)

// hostPrivateInputs reads passwords on this workstation, from a private file
// or standard input, and removes their options from the helper's arguments.
func hostPrivateInputs(args []string, in io.Reader) ([]string, map[string]string, error) {
	files := map[string]string{"--password-file": "password", "--admin-password-file": "admin_password"}
	rest := make([]string, 0, len(args))
	input := map[string]string{}
	stdin := false
	for i := 0; i < len(args); i++ {
		name, path, inline := strings.Cut(args[i], "=")
		key, private := files[name]
		if !private {
			rest = append(rest, args[i])
			continue
		}
		if !inline {
			if i+1 == len(args) {
				return nil, nil, fmt.Errorf("%s requires a value", name)
			}
			i++
			path = args[i]
		}
		if _, dup := input[key]; dup {
			return nil, nil, fmt.Errorf("duplicate %s", name)
		}
		if path == "-" {
			if stdin {
				return nil, nil, errors.New("stdin can only have one reader")
			}
			stdin = true
		}
		data, err := readSource(path, in, true)
		if err != nil {
			return nil, nil, err
		}
		secret := strings.TrimRight(string(data), "\r\n")
		if secret == "" {
			return nil, nil, fmt.Errorf("%s is empty", name)
		}
		input[key] = secret
	}
	return rest, input, nil
}

type boundedBuffer struct {
	bytes.Buffer
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 1<<20 {
		return 0, errors.New("host answer exceeds size limit")
	}
	return b.Buffer.Write(p)
}

// hostEnrollment writes the helper's enrollment proof to a new private file
// and prints the rest of its answer.
func hostEnrollment(ctx context.Context, args []string, in io.Reader, out, errout io.Writer, allowPrompt bool) error {
	var path string
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		name, value, inline := strings.Cut(args[i], "=")
		if name != "--output-file" {
			rest = append(rest, args[i])
			continue
		}
		if !inline && i+1 < len(args) {
			i++
			value = args[i]
		}
		if path != "" || value == "" || value == "-" || strings.HasPrefix(value, "--") {
			return usageError{errors.New("expected one --output-file FILE")}
		}
		path = value
	}
	if path == "" {
		return usageError{errors.New("host enrollment issue writes the proof to a new private file: add --output-file FILE")}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	f, err := createPrivateFile(abs)
	if err != nil {
		return err
	}
	var answer boundedBuffer
	var receipt map[string]any
	err = hostops.Run(ctx, rest, in, &answer, errout, allowPrompt)
	if err == nil && json.Unmarshal(answer.Bytes(), &receipt) != nil {
		err = errors.New("invalid host answer")
	}
	proof, _ := receipt["enrollment_proof"].(string)
	if err == nil && !enrollmentProof.MatchString(proof) {
		err = errors.New("the host did not return an enrollment")
	}
	if err == nil {
		_, err = f.WriteString(proof)
	}
	if err = finishCredentialOutput(f, err); err != nil {
		return err
	}
	delete(receipt, "enrollment_proof")
	login := "agentcapsule --context CONTEXT login --enrollment-file " + shellWord(abs)
	receipt["enrollment_file"], receipt["next_step"] = abs, login
	fmt.Fprintln(errout, "Enrollment written to "+abs+". Within 15 minutes, run: "+login)
	return json.NewEncoder(out).Encode(receipt)
}

func shellWord(s string) string {
	if regexp.MustCompile(`^[A-Za-z0-9_./:@+-]+$`).MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func runHostCommand(ctx context.Context, args []string, in io.Reader, out, errout io.Writer) (bool, error) {
	forward := make([]string, 0, len(args))
	for _, arg := range args {
		if arg != "--json" && arg != "--non-interactive" {
			forward = append(forward, arg)
		}
	}
	if len(forward) == 0 {
		return false, nil
	}
	if slices.Equal(forward, []string{"help", "install"}) ||
		(forward[0] == "install" && (slices.Contains(forward, "--help") || slices.Contains(forward, "-h"))) {
		_, err := io.WriteString(out, installHelp)
		return true, err
	}
	if (forward[0] == "update" || forward[0] == "rollback") && (len(forward) == 1 || slices.Contains(forward, "--help") || slices.Contains(forward, "-h")) ||
		slices.Equal(forward, []string{"help", "update"}) || slices.Equal(forward, []string{"help", "rollback"}) {
		_, err := io.WriteString(out, updateHelp)
		return true, err
	}
	if len(forward) >= 2 && forward[0] == "host" && forward[1] == "pi" && (len(forward) == 2 || slices.Contains(forward, "--help") || slices.Contains(forward, "-h")) {
		_, err := io.WriteString(out, "Usage: agentcapsule host pi enable --corpus-repo OWNER/REPOSITORY [--ssh USER@HOST]\nPrompts for sudo in a local terminal. Writes an import receipt to stdout. See agentcapsule help pi.\n")
		return true, err
	}
	if len(forward) >= 2 && forward[0] == "host" && forward[1] == "capacity" && (len(forward) == 2 || slices.Contains(forward, "--help") || slices.Contains(forward, "-h")) {
		_, err := io.WriteString(out, hostCapacityHelp)
		return true, err
	}
	if len(forward) >= 2 && forward[0] == "host" && (forward[1] == "oidc" || forward[1] == "enrollment") &&
		(len(forward) == 2 || slices.Contains(forward, "--help") || slices.Contains(forward, "-h")) {
		help := hostOIDCHelp
		if forward[1] == "enrollment" {
			help = hostEnrollmentHelp
		}
		_, err := io.WriteString(out, help)
		return true, err
	}
	allowPrompt := !slices.Contains(args, "--json") && !slices.Contains(args, "--non-interactive")
	if len(forward) >= 2 && forward[0] == "host" && forward[1] == "oidc" {
		forward, input, err := hostPrivateInputs(forward, in)
		if err != nil {
			return true, usageError{err}
		}
		return true, hostops.RunWithInput(ctx, forward, input, in, out, errout, allowPrompt)
	}
	if len(forward) >= 3 && slices.Equal(forward[:3], []string{"host", "enrollment", "issue"}) {
		return true, hostEnrollment(ctx, forward, in, out, errout, allowPrompt)
	}
	switch forward[0] {
	case "install", "update", "rollback", "self", "host", "restore", "archive":
		return true, hostops.Run(ctx, forward, in, out, errout, allowPrompt)
	}
	return false, nil
}
