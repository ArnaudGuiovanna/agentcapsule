package controlplane

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// The procedure of docs/pi.md for an existing Pi agent: pin it to the new
// release, resize it to 2 vCPUs and 2 GiB, then grow its disk to 10 GiB. Each
// step keeps its volume; the growth waits for the resize, and the resize
// for the growth.
func TestExistingAgentMovesToTheTooledSizeKeepingItsVolume(t *testing.T) {
	l, c, owner, _ := deploymentLab(t)
	ctx := t.Context()
	if _, err := l.s.RegisterLocalRelease(ctx, HarnessReference{"reference", "2.0.0"}, "sha256:"+strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	id := activateTenantAgent(t, l, c, owner, "pi-existing")
	before, err := l.s.VolumeEnrollment(ctx, id, c.host)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.ChangeAgentRelease(ctx, owner, id, "release", ReleaseChange{Harness: HarnessReference{"reference", "2.0.0"}}); err != nil {
		t.Fatal("release", err)
	}
	target := ComputeResources{2, 2048}
	u := requestTestResize(t, c, owner, id, target) // also refuses a growth meanwhile
	if _, _, err = l.s.NextRollout(ctx, c.host); err != nil {
		t.Fatal(err)
	}
	st, err := l.s.RolloutStep(ctx, u.ID, id, c.host, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = l.s.InstallRolloutSpec(ctx, st); err != nil {
		t.Fatal(err)
	}
	p, err := l.s.ClaimRolloutPlacement(ctx, id, c.host, "worker", u.ID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	checkResizeBoot(t, l.s, st, p)
	resized, err := l.s.VolumeEnrollment(ctx, id, c.host)
	if err != nil || resized.VolumeID != before.VolumeID || resized.Resources.VCPUs != 2 || resized.Resources.MemoryMiB != 2048 ||
		resized.Resources.DataVolumeMiB != before.Resources.DataVolumeMiB {
		t.Fatal("resize", before, resized, err)
	}
	view, err := c.GetTenantAgent(ctx, owner, id)
	if err != nil || view.Harness.Version != "2.0.0" {
		t.Fatal("release not kept through the resize", view.Harness, err)
	}

	// The host's storage limit bounds the growth (host capacity set --storage-mib).
	if err = l.s.ConfigureHostStorage(ctx, c.host, 8192); err != nil {
		t.Fatal(err)
	}
	if _, err = c.RequestGrowth(ctx, owner, id, "too-big", GrowthInput{10240}); !errors.Is(err, ErrStorageCapacity) {
		t.Fatal("growth past the host's storage limit", err)
	}
	if err = l.s.ConfigureHostStorage(ctx, c.host, 32768); err != nil {
		t.Fatal(err)
	}
	if _, err = c.RequestGrowth(ctx, owner, id, "grow", GrowthInput{10240}); err != nil {
		t.Fatal("growth", err)
	}
	if _, err = c.ResizeAgent(ctx, owner, id, "resize-during-growth", ComputeResources{4, 4096}); !errors.Is(err, ErrTransition) {
		t.Fatal("resize admitted during a growth", err)
	}
	var reserved int
	if err = l.s.pool.QueryRow(ctx, "SELECT reserved_growth_mib FROM agent_specs WHERE agent_id=$1", id).Scan(&reserved); err != nil ||
		reserved != 10240-before.Resources.DataVolumeMiB {
		t.Fatal("growth reserve", reserved, err)
	}
	if after, err := l.s.VolumeEnrollment(ctx, id, c.host); err != nil || after.VolumeID != before.VolumeID {
		t.Fatal("volume changed", after, err)
	}
}
