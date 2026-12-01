package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// fakeHost stands in for ssh: it records the arguments and the helper
// program, and answers with the given JSON.
func fakeHost(t *testing.T, answer string, status int) (argv, program string) {
	t.Helper()
	dir := t.TempDir()
	argv, program = filepath.Join(dir, "argv"), filepath.Join(dir, "program")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argv + "\ncat > " + program + "\nprintf '%s\\n' '" + answer + "'\nexit " + string(rune('0'+status)) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	return argv, program
}

func helperInput(t *testing.T, program string) map[string]string {
	t.Helper()
	data, _ := os.ReadFile(program)
	match := regexp.MustCompile(`(?m)^HELPER_INPUT=base64\.b64decode\('([A-Za-z0-9+/=]+)'\)$`).FindSubmatch(data)
	if match == nil {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(string(match[1]))
	var input map[string]string
	if err != nil || json.Unmarshal(raw, &input) != nil {
		t.Fatal("invalid helper input")
	}
	return input
}

func TestHostOIDCPasswordsStayOutOfArguments(t *testing.T) {
	argvFile, program := fakeHost(t, `{"status":"created"}`, 0)
	dir := t.TempDir()
	member, admin := filepath.Join(dir, "member"), filepath.Join(dir, "admin")
	const memberSecret, adminSecret = "member-secret-1", "admin-secret-2" // gitleaks:allow test fixture, not a credential
	if os.WriteFile(member, []byte(memberSecret+"\n"), 0600) != nil || os.WriteFile(admin, []byte(adminSecret), 0600) != nil {
		t.Fatal("fixtures")
	}
	var out, errout bytes.Buffer
	args := []string{"host", "oidc", "user", "create", "alice", "--email", "alice@example.net", "--password-file", member,
		"--admin", "ops-admin", "--admin-password-file=-", "--ssh", "admin@host"}
	if err := run(t.Context(), args, strings.NewReader(adminSecret+"\r\n"), &out, &errout); err != nil {
		t.Fatal(err, errout.String())
	}
	argv, _ := os.ReadFile(argvFile)
	for _, leaked := range []string{memberSecret, adminSecret, "password-file", member} {
		if strings.Contains(string(argv), leaked) || strings.Contains(out.String()+errout.String(), leaked) {
			t.Fatalf("%q reached the arguments or the console", leaked)
		}
	}
	lines := strings.Split(strings.TrimSpace(string(argv)), "\n")
	envelope, _ := base64.RawURLEncoding.DecodeString(lines[len(lines)-1])
	if !strings.Contains(string(envelope), `"--admin","ops-admin"`) {
		t.Fatalf("administrator name not forwarded: %s", envelope)
	}
	if input := helperInput(t, program); input["password"] != memberSecret || input["admin_password"] != adminSecret || len(input) != 2 {
		t.Fatal("passwords missing from the helper program")
	}
	if out.String() != "{\"status\":\"created\"}\n" {
		t.Fatal("unexpected output", out.String())
	}
}

func TestHostOIDCRefusesUnsafePasswordSources(t *testing.T) {
	argvFile, _ := fakeHost(t, `{}`, 0)
	dir := t.TempDir()
	public := filepath.Join(dir, "public")
	if err := os.WriteFile(public, []byte("member-secret-1"), 0644); err != nil { // gitleaks:allow test fixture, not a credential
		t.Fatal(err)
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"host", "oidc", "user", "create", "alice", "--email", "a@example.net", "--password-file", public, "--ssh", "h"},
		{"host", "oidc", "user", "create", "alice", "--email", "a@example.net", "--password-file", empty, "--ssh", "h"},
		{"host", "oidc", "user", "create", "alice", "--email", "a@example.net", "--password-file", "-", "--admin", "x", "--admin-password-file", "-", "--ssh", "h"},
		{"host", "oidc", "user", "create", "alice", "--email", "a@example.net", "--password-file", "-", "--password-file", "-", "--ssh", "h"},
		{"host", "oidc", "client", "list", "--ssh", "h", "--admin-password-file"},
	} {
		if err := run(t.Context(), args, strings.NewReader("p\n"), &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	if _, err := os.Stat(argvFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused command reached the host")
	}
}

func TestHostEnrollmentWritesTheProofOnlyToAPrivateFile(t *testing.T) {
	const proof = "acpe_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG" // gitleaks:allow test fixture, not a credential
	argvFile, program := fakeHost(t, `{"schema":"agentcapsule.host/v1","platform_account":"sysadmin","enrollment_proof":"`+proof+`","lifetime_minutes":15}`, 0)
	path := filepath.Join(t.TempDir(), "enrollment.token")
	var out, errout bytes.Buffer
	if err := run(t.Context(), []string{"host", "enrollment", "issue", "--ssh", "admin@host", "--output-file", path}, nil, &out, &errout); err != nil {
		t.Fatal(err, errout.String())
	}
	if strings.Contains(out.String()+errout.String(), proof) {
		t.Fatal("enrollment proof on the console")
	}
	data, err := readFile(path, true)
	if err != nil || string(data) != proof {
		t.Fatal("proof missing from the private file", err)
	}
	var receipt map[string]any
	if json.Unmarshal(out.Bytes(), &receipt) != nil || receipt["enrollment_file"] != path || receipt["platform_account"] != "sysadmin" ||
		receipt["next_step"] != "agentcapsule --context CONTEXT login --enrollment-file "+path {
		t.Fatal("unexpected receipt", out.String())
	}
	if !strings.Contains(errout.String(), "login --enrollment-file "+path) {
		t.Fatal("missing login hint", errout.String())
	}
	argv, _ := os.ReadFile(argvFile)
	lines := strings.Split(strings.TrimSpace(string(argv)), "\n")
	envelope, _ := base64.RawURLEncoding.DecodeString(lines[len(lines)-1])
	if !strings.HasSuffix(string(envelope), `"host","enrollment","issue"]`) {
		t.Fatalf("forwarded %s", envelope)
	}
	if helperInput(t, program) != nil {
		t.Fatal("enrollment needs no private input")
	}
	// The destination must be new; nothing runs otherwise.
	os.Remove(argvFile)
	if err := run(t.Context(), []string{"host", "enrollment", "issue", "--ssh", "admin@host", "--output-file", path}, nil, &out, &errout); !errors.Is(err, os.ErrExist) {
		t.Fatal("existing output accepted", err)
	}
	if _, err := os.Stat(argvFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("host contacted for an existing output")
	}
	if err := run(t.Context(), []string{"host", "enrollment", "issue", "--ssh", "admin@host"}, nil, &out, &errout); err == nil {
		t.Fatal("missing --output-file accepted")
	}
}

func TestHostEnrollmentRemovesTheFileOnFailure(t *testing.T) {
	for _, tc := range []struct {
		answer string
		status int
	}{{`{"schema":"agentcapsule.host/v1"}`, 0}, {`not json`, 0}, {`{"enrollment_proof":"acpe_short"}`, 0}, {`{}`, 1}} {
		fakeHost(t, tc.answer, tc.status)
		path := filepath.Join(t.TempDir(), "enrollment.token")
		var out bytes.Buffer
		if err := run(t.Context(), []string{"host", "enrollment", "issue", "--ssh", "admin@host", "--output-file", path}, nil, &out, &out); err == nil {
			t.Fatal("accepted", tc.answer)
		}
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("failed issue left an output file", tc.answer)
		}
	}
}

func TestUpdatePlanForwardsLocalBackupToTheHost(t *testing.T) {
	for _, args := range [][]string{
		{"update", "plan", "--to", "v0.1.21", "--local-backup", "--ssh", "admin@host"},
		{"rollback", "plan", "--ssh", "admin@host", "--to", "v0.1.20", "--local-backup"},
	} {
		argvFile, _ := fakeHost(t, `{"state":"planned","backup_scope":"on_host"}`, 0)
		var out, errout bytes.Buffer
		if err := run(t.Context(), args, nil, &out, &errout); err != nil {
			t.Fatal(args, err, errout.String())
		}
		argv, _ := os.ReadFile(argvFile)
		lines := strings.Split(strings.TrimSpace(string(argv)), "\n")
		envelope, _ := base64.RawURLEncoding.DecodeString(lines[len(lines)-1])
		var forwarded []string
		if err := json.Unmarshal(envelope, &forwarded); err != nil || !slices.Contains(forwarded, "--local-backup") ||
			slices.Contains(forwarded, "--ssh") || forwarded[1] != args[0] || forwarded[2] != "plan" {
			t.Fatalf("%v forwarded %s", args, envelope)
		}
		if !strings.Contains(out.String(), `"backup_scope":"on_host"`) {
			t.Fatal("receipt not printed", out.String())
		}
	}
}
