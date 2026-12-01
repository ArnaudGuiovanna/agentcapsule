package main

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
)

func TestInstallHelpOnWorkstation(t *testing.T) {
	// Workstation help must work without a local Python or SSH executable.
	t.Setenv("PATH", t.TempDir())
	for _, args := range [][]string{{"install", "--help"}, {"install", "-h"}, {"help", "install"}, {"install", "--ssh", "admin@host", "--help"}} {
		var out bytes.Buffer
		if err := run(context.Background(), args, nil, &out, io.Discard); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		for _, flag := range []string{"--ssh", "--to", "--profile", "--plan-only", "--offline", "--trusted-root", "--development-key"} {
			if !strings.Contains(out.String(), flag) {
				t.Errorf("%v: missing install option %s", args, flag)
			}
		}
	}
}

func TestHostOIDCAndEnrollmentHelpOnWorkstation(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"host", "oidc"}, []string{"client create NAME --redirect-uri URI", "--update", "client list", "user create USERNAME --email EMAIL --password-file FILE|-", "--temporary-password", "user disable USERNAME", "realm update", "retire-bootstrap-admin", "--admin NAME --admin-password-file FILE|-", "--ssh USER@HOST", "app register --key-fingerprint"}},
		{[]string{"host", "oidc", "client", "create", "--help"}, []string{"client create NAME"}},
		{[]string{"host", "oidc", "user", "create", "-h", "--ssh", "admin@host"}, []string{"user create USERNAME"}},
		{[]string{"host", "enrollment"}, []string{"host enrollment issue --output-file FILE", "login --enrollment-file FILE"}},
		{[]string{"host", "enrollment", "issue", "--help"}, []string{"--ssh USER@HOST", "15 minutes"}},
		{[]string{"help"}, []string{"host oidc client create NAME --redirect-uri URI", "host oidc user create USERNAME --email EMAIL --password-file FILE|-", "host enrollment issue --output-file FILE", "app register NAME --config FILE [--issuer-ca PEM_FILE] [--key-fingerprint SHA256:...]"}},
	} {
		var out bytes.Buffer
		if err := run(context.Background(), tc.args, nil, &out, io.Discard); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		for _, want := range tc.want {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%v: help lacks %q", tc.args, want)
			}
		}
	}
}

func TestUpdateAndRollbackHelpOnWorkstation(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, args := range [][]string{{"update"}, {"update", "--help"}, {"update", "plan", "--help"}, {"help", "update"},
		{"update", "plan", "-h", "--ssh", "admin@host"}, {"rollback"}, {"rollback", "plan", "--help"}, {"help", "rollback"}} {
		var out bytes.Buffer
		if err := run(context.Background(), args, nil, &out, io.Discard); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		for _, want := range []string{"update plan [--to TAG]", "rollback plan --to TAG", "--local-backup", "--plan host_ID",
			"--ssh USER@HOST", "--allow-older", "protect against losing this machine", "pg_dumpall", "apply cannot change it"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%v: help lacks %q", args, want)
			}
		}
	}
	var out bytes.Buffer
	if err := run(context.Background(), []string{"help"}, nil, &out, io.Discard); err != nil || !strings.Contains(out.String(), "(see update --help)") {
		t.Fatalf("command list: %v %q", err, out.String())
	}
}

func TestHostCapacityHelpOnWorkstation(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, args := range [][]string{{"host", "capacity"}, {"host", "capacity", "--help"}, {"host", "capacity", "set", "-h", "--ssh", "admin@host"}} {
		var out bytes.Buffer
		if err := run(context.Background(), args, nil, &out, io.Discard); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		for _, want := range []string{"host capacity show", "host capacity set", "--max-active N", "--storage-mib N", "--vm-vcpus N", "--vm-memory-mib N",
			"restarts the worker", "host operation show", "update plan", "--ssh USER@HOST"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%v: help lacks %q", args, want)
			}
		}
	}
	var out bytes.Buffer
	if err := run(context.Background(), []string{"help"}, nil, &out, io.Discard); err != nil || !strings.Contains(out.String(), "host capacity show|set") {
		t.Fatalf("command list: %v %q", err, out.String())
	}
}
