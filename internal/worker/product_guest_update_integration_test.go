//go:build linux && cgo && kvm_integration && kvm_product_integration

package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/runtime"
)

// An update offers the release's guest beside the pair an installation began
// with (ADR 025, "Delivering the guest to an installation"): the worker starts
// again with the new pair in its system images. An agent pinned to the first
// pair keeps it, its running VM adopted across the restart and its next boot
// on the same initrd. A rollout to a template on the new pair moves the agent,
// with its volume, and its VM then boots the new initrd.
func TestProductWorkerMovesAnAgentToTheReleaseGuest(t *testing.T) {
	lab := newProductPeerLab(t)
	identity, _, platform := lab.installTenant(t)
	owner := func() string { return identity.token(t, "alice") }
	member := func() string { return identity.token(t, "bob") }
	ctx := t.Context()
	cfg := config(t)
	kernel, first := digest(t, cfg.Kernel), digest(t, cfg.Initrd)
	// The release's guest: the first initrd followed by NUL bytes, which the
	// kernel skips between two cpio archives. Another digest, the same programs.
	firstBytes, err := os.ReadFile(cfg.Initrd)
	if err != nil {
		t.Fatal(err)
	}
	nextBytes := append(append([]byte{}, firstBytes...), make([]byte, 4096)...)
	nextPath := filepath.Join(t.TempDir(), "product-next.initrd")
	if err = os.WriteFile(nextPath, nextBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	next := digest(t, nextPath)

	var agent string
	var restarted *Placements
	t.Cleanup(func() {
		if agent != "" {
			cleanup, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			if err := lab.worker.host.Retire(cleanup, agent, ^uint64(0)); err != nil {
				t.Error(err)
			}
			cancel()
		}
		if restarted != nil {
			restarted.Close()
		}
	})

	installed := controlplane.SystemImage{ID: "product@1", ImageDigests: controlplane.ImageDigests{Kernel: "sha256:" + kernel, Initrd: "sha256:" + first}}
	lab.request(platform, "POST", "/v1/system-images", "first-guest", installed, 201, nil)
	spec := controlplane.TemplateSpec{Name: "moving", SystemImage: installed.ID, Harness: controlplane.HarnessReference{Name: "reference", Version: "1.0.0"},
		Resources: controlplane.AgentResources{VCPUs: 1, MemoryMiB: 256, DataVolumeMiB: 128}}
	var tmpl controlplane.TemplateRevision
	lab.request(owner(), "POST", "/v1/templates", "first-template", spec, 201, &tmpl)
	var plan controlplane.DeploymentPlan
	lab.request(owner(), "POST", "/v1/deployment-plans", "plan", controlplane.DeploymentRequest{Template: tmpl.Reference, Count: 1}, 201, &plan)
	if !plan.Admitted {
		details, _ := json.Marshal(plan.Checks)
		t.Fatalf("admission refusal: %s", details)
	}
	lab.request(owner(), "POST", "/v1/deployment-plans/"+plan.ID+"/apply", "apply", struct{}{}, 202, nil)
	if err = lab.db.QueryRow(ctx, "SELECT agent_id FROM agent_deployment_members WHERE deployment_id=$1", plan.ID).Scan(&agent); err != nil {
		t.Fatal(err)
	}
	lab.awaitFor("deployment", true, 5*time.Minute, func() bool {
		var d controlplane.DeploymentStatus
		lab.request(owner(), "GET", "/v1/deployments/"+plan.ID, "", nil, 200, &d)
		return d.Status == "ready"
	})
	var bob controlplane.Member
	lab.request(owner(), "POST", "/v1/members", "bob", controlplane.CreateMemberInput{Issuer: identity.trust.Issuer, Subject: "bob", DisplayName: "Bob", Role: "agent_user"}, 201, &bob)
	lab.request(owner(), "POST", "/v1/agents/"+agent+"/assignments", "assign", controlplane.CreateAssignmentInput{PrincipalID: bob.PrincipalID, Permissions: []string{"read_metadata", "invoke", "read_content"}}, 201, nil)

	registered := func() runtime.HostAgent {
		t.Helper()
		var registry struct {
			Agents map[string]runtime.HostAgent `json:"agents"`
		}
		data, err := os.ReadFile(filepath.Join(lab.root, "registry.json"))
		if err != nil || json.Unmarshal(data, &registry) != nil {
			t.Fatal("registry", err)
		}
		return registry.Agents[agent]
	}
	// The initrd the agent's running VM booted, as its jail holds it: the
	// image, then the boot's own files.
	booted := func() []byte {
		t.Helper()
		var vm string
		if err := lab.db.QueryRow(ctx, `SELECT vm_id FROM agent_placements WHERE agent_id=$1 AND state='RUNNING' AND NOT fence_only`, agent).Scan(&vm); err != nil {
			t.Fatal("running placement", err)
		}
		data, err := os.ReadFile(filepath.Join(lab.root, "jails", "firecracker", vm, "root", "initrd"))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	onFirst := func(stage string) {
		t.Helper()
		if image := booted(); !bytes.HasPrefix(image, firstBytes) || bytes.HasPrefix(image, nextBytes) {
			t.Fatal(stage, ": the VM did not boot the first initrd")
		}
	}
	pinned := func(stage, initrd string) runtime.HostAgent {
		t.Helper()
		a := registered()
		if a.SystemImage == nil || *a.SystemImage != (runtime.BootImageID{Kernel: kernel, Initrd: initrd}) {
			t.Fatal(stage, ": agent pinned to", a.SystemImage)
		}
		return a
	}

	if _, answer := lab.ask(member, agent, "first-guest", "on the first guest"); !strings.Contains(answer, "on the first guest") {
		t.Fatal("no answer on the first guest")
	}
	before := pinned("installed", first)
	onFirst("installed")

	// The update: the worker starts again with the release's pair offered
	// beside its default one. The running VM keeps its guest.
	previous := lab.worker
	previous.Close()
	options := opts(t, lab.root)
	options.AuthenticatedControl, options.Ready, options.BootTimeout = true, nil, time.Minute
	options.SystemImages = []runtime.BootImage{{Kernel: cfg.Kernel, Initrd: nextPath, KernelSHA256: kernel, InitrdSHA256: next}}
	restarted, err = NewProvisioningPlacements(lab.store, previous.hostID, "updated-worker", 2*time.Minute, options, previous.provisioning.keys, previous.authority, previous.provisioning.config)
	if err != nil {
		t.Fatal(err)
	}
	lab.worker = restarted
	if err = lab.worker.EnableTransit(ctx, previous.transit.Load()); err != nil {
		t.Fatal(err)
	}
	var offered int
	if err = lab.db.QueryRow(ctx, "SELECT count(*) FROM host_system_images WHERE host_id=$1", previous.hostID).Scan(&offered); err != nil || offered != 2 {
		t.Fatal("pairs the worker reports", offered, err)
	}
	if _, err = os.Stat(filepath.Join(lab.root, "bin", "initrd-"+next)); err != nil {
		t.Fatal("the release's initrd is not cached", err)
	}
	if _, answer := lab.ask(member, agent, "after-update", "after the update"); !strings.Contains(answer, "after the update") {
		t.Fatal("no answer after the update")
	}
	pinned("after the update", first)
	onFirst("after the update")
	// Its next boot takes its pinned pair, not the release's.
	var sleep controlplane.AgentCreation
	lab.request(owner(), "POST", "/v1/agents/"+agent+"/sleep", "sleep", struct{}{}, 202, &sleep)
	lab.awaitOperation(owner, sleep.OperationID)
	if _, answer := lab.ask(member, agent, "next-boot", "next boot"); !strings.Contains(answer, "next boot") {
		t.Fatal("no answer at the next boot")
	}
	onFirst("next boot")

	// The move: the release's guest, its built-in harness, a template on it.
	if _, err = lab.store.RegisterLocalRelease(ctx, controlplane.HarnessReference{Name: "reference", Version: "2.0.0"}, "sha256:"+next); err != nil {
		t.Fatal(err)
	}
	release := controlplane.SystemImage{ID: "product@2", ImageDigests: controlplane.ImageDigests{Kernel: "sha256:" + kernel, Initrd: "sha256:" + next}}
	lab.request(platform, "POST", "/v1/system-images", "release-guest", release, 201, nil)
	spec.SystemImage, spec.Harness.Version = release.ID, "2.0.0"
	var revision controlplane.TemplateRevision
	lab.request(owner(), "POST", "/v1/templates", "release-template", spec, 201, &revision)
	var rollout controlplane.Rollout
	lab.request(owner(), "POST", "/v1/deployments/"+plan.ID+"/rollouts", "move", controlplane.RolloutInput{Template: revision.Reference, MaxUnavailable: 1}, 202, &rollout)
	var done controlplane.Rollout
	lab.awaitFor("rollout to the release's guest", true, 5*time.Minute, func() bool {
		lab.request(owner(), "GET", "/v1/rollouts/"+rollout.ID, "", nil, 200, &done)
		if done.Status == "paused" {
			t.Fatal("rollout paused:", done.Reason)
		}
		return done.Status == "completed"
	})
	if done.Booted != 1 || done.Updated != 1 {
		t.Fatal(done)
	}
	after := pinned("after the rollout", next)
	if after.Volume != before.Volume || after.Inode != before.Inode || after.UID != before.UID {
		t.Fatal("the rollout changed the agent's volume or UID")
	}
	if _, answer := lab.ask(member, agent, "release-guest", "on the release's guest"); !strings.Contains(answer, "on the release's guest") {
		t.Fatal("no answer on the release's guest")
	}
	if !bytes.HasPrefix(booted(), nextBytes) {
		t.Fatal("the VM did not boot the release's initrd")
	}
	t.Logf("first_initrd=%s release_initrd=%s pairs_offered=%d rollout=%s booted=%d", first[:12], next[:12], offered, done.Template, done.Booted)
}
