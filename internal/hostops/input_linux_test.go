package hostops

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// fakeSSH records the arguments and the program a host command sends.
func fakeSSH(t *testing.T) (argv, program string) {
	t.Helper()
	dir := t.TempDir()
	argv, program = filepath.Join(dir, "argv"), filepath.Join(dir, "program")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argv + "\ncat > " + program + "\necho '{\"schema\":\"agentcapsule.host/v1\"}'\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	return argv, program
}

func TestPrivateInputTravelsInsideTheProgram(t *testing.T) {
	argvFile, programFile := fakeSSH(t)
	const password = "member-secret-1" // gitleaks:allow test fixture, not a credential
	args := []string{"host", "oidc", "user", "create", "alice", "--email", "alice@example.net", "--ssh", "admin@host"}
	var out bytes.Buffer
	if err := RunWithInput(t.Context(), args, map[string]string{"password": password}, nil, &out, &out, false); err != nil {
		t.Fatal(err, out.String())
	}
	argv, _ := os.ReadFile(argvFile)
	program, _ := os.ReadFile(programFile)
	encoded := base64.StdEncoding.EncodeToString([]byte(`{"password":"` + password + `"}`))
	if strings.Contains(string(argv), password) || strings.Contains(string(argv), encoded) {
		t.Fatal("private input in the SSH arguments")
	}
	lines := strings.Split(string(argv), "\n")
	envelope, err := base64.RawURLEncoding.DecodeString(lines[len(lines)-2])
	var forwarded []string
	if err != nil || json.Unmarshal(envelope, &forwarded) != nil || strings.Join(forwarded[1:], " ") != "host oidc user create alice --email alice@example.net" {
		t.Fatalf("forwarded arguments: %s", envelope)
	}
	match := regexp.MustCompile(`(?m)^HELPER_INPUT=base64\.b64decode\('([A-Za-z0-9+/=]+)'\)$`).FindSubmatch(program)
	if match == nil || string(match[1]) != encoded {
		t.Fatal("private input missing from the program")
	}
	if !strings.Contains(string(program), "\nHELPER_SOURCE=") {
		t.Fatal("helper source missing")
	}
	if err := Run(t.Context(), args, nil, &out, &out, false); err != nil {
		t.Fatal(err)
	}
	if program, _ = os.ReadFile(programFile); strings.Contains(string(program), "HELPER_INPUT") {
		t.Fatal("a command without private input received HELPER_INPUT")
	}
}

func TestHelperSourceCarriesTheOIDCAdministration(t *testing.T) {
	_, programFile := fakeSSH(t)
	var out bytes.Buffer
	if err := Run(t.Context(), []string{"host", "oidc", "client", "list", "--ssh", "admin@host"}, nil, &out, &out, false); err != nil {
		t.Fatal(err)
	}
	program, _ := os.ReadFile(programFile)
	match := regexp.MustCompile(`HELPER_SOURCE=base64\.b64decode\('([A-Za-z0-9+/=]+)'\)`).FindSubmatch(program)
	if match == nil {
		t.Fatal("helper source missing")
	}
	source, err := base64.StdEncoding.DecodeString(string(match[1]))
	if err != nil {
		t.Fatal(err)
	}
	admin := bytes.Index(source, []byte("def oidc_admin(args)"))
	controller := bytes.Index(source, []byte("# Linux host controller."))
	if admin < 0 || controller < admin {
		t.Fatal("the OIDC administration must precede the controller")
	}
}

func TestRealmAndEnrollmentAskSudoForTheHelperOnly(t *testing.T) {
	for args, want := range map[string]bool{
		"host oidc client list": true, "host oidc user create alice": true, "host enrollment issue": true,
		"host oidc": true, "host pi enable": false, "host operation show host_1": false, "install": false, "host": false,
	} {
		if sudoHelperOnly(strings.Fields(args)) != want {
			t.Errorf("%s: want %v", args, want)
		}
	}
}
