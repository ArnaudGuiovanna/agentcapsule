package controlplane

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Review R2 #3: each release approves its own guest pair, and the corpus
// builder boots the newest approved one that the host offers, not the one
// whose ID sorts first.
func TestCorpusBuilderBootsTheNewestApprovedGuest(t *testing.T) {
	l, c, p := agentLab(t)
	ctx := t.Context()
	if _, err := l.s.pool.Exec(ctx, `INSERT INTO harness_releases(id,name,version,artifact_digest,source,reference,rootfs_digest,rootfs_bytes,base)
        VALUES('hrn-builder','builder','2','sha256:'||repeat('d',64),'oci','registry.example/builder','sha256:'||repeat('e',64),4096,'agentcapsule-guest/2')`); err != nil {
		t.Fatal(err)
	}
	pair := func(k, i string) ImageDigests {
		return ImageDigests{"sha256:" + strings.Repeat(k, 64), "sha256:" + strings.Repeat(i, 64)}
	}
	older := SystemImage{ID: "pi-linux@0.1.10", ImageDigests: pair("1", "2"), Features: []string{FeatureCorpusMount}}
	newer := SystemImage{ID: "pi-linux@0.1.22", ImageDigests: pair("3", "4"), Features: []string{FeatureCorpusMount}}
	if err := l.s.ReportDeploymentHost(ctx, "local", HostProvisioningBudget{MaxActive: 8, VCPUs: 16, MemoryMiB: 16384, UIDSlots: 1000},
		[]ImageDigests{older.ImageDigests, newer.ImageDigests}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ApproveSystemImage(ctx, l.platform, "image-old", older); err != nil {
		t.Fatal(err)
	}
	if _, err := l.s.pool.Exec(ctx, `UPDATE system_images SET created_at=created_at-interval '30 days' WHERE id=$1`, older.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ApproveSystemImage(ctx, l.platform, "image-new", newer); err != nil {
		t.Fatal(err)
	}
	var corpus Corpus
	r, err := l.a.CreateCorpus(ctx, p, "create", CreateCorpusInput{Name: "course", Source: CorpusSource{Kind: "github", URL: "https://github.com/school/course", Ref: "main"}})
	if err != nil || json.Unmarshal(r.Body, &corpus) != nil {
		t.Fatal(err)
	}
	if _, err = l.a.RequestCorpusBuild(ctx, p, corpus.ID, "request", RequestCorpusBuildInput{Commit: strings.Repeat("a", 40)}); err != nil {
		t.Fatal(err)
	}
	j, err := l.s.ClaimCorpusWork(ctx, "local", "worker", "builder@2", true, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err = l.s.CompleteCorpusDownload(ctx, j, map[string]any{"bytes": 4096, "sha256": strings.Repeat("a", 64)}); err != nil {
		t.Fatal(err)
	}
	if j, err = l.s.ClaimCorpusWork(ctx, "local", "worker", "builder@2", false, time.Hour); err != nil {
		t.Fatal(err)
	}
	id, _, _, err := l.s.EnsureCorpusBuilder(ctx, j, HarnessReference{"builder", "2"}, AgentResources{1, 256, 64})
	if err != nil {
		t.Fatal(err)
	}
	var image string
	if err = l.s.pool.QueryRow(ctx, `SELECT system_image FROM agent_specs WHERE agent_id=$1`, id).Scan(&image); err != nil {
		t.Fatal(err)
	}
	if image != newer.ID {
		t.Fatal("the corpus builder boots", image)
	}
}
