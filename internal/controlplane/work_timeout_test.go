package controlplane

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// A tooled Pi task runs for at most an hour (the product owner's decision of
// v0.1.22). The adapter stops Pi at its own bound; the platform's default
// work timeout must outlast that bound by enough to return up to 2 GiB of
// produced files in 512 KiB segments and post the outcome (ADR 025), or a
// task that used its whole hour would fail with work_timeout instead of
// completing.
func TestDefaultWorkTimeoutOutlastsThePiTask(t *testing.T) {
	raw, err := os.ReadFile("../../examples/pi-agent/adapter.json")
	if err != nil {
		t.Fatal(err)
	}
	var adapter struct {
		TimeoutSeconds int `json:"timeout_seconds"`
	}
	if err = json.Unmarshal(raw, &adapter); err != nil {
		t.Fatal(err)
	}
	run := time.Duration(adapter.TimeoutSeconds) * time.Second
	if run != time.Hour {
		t.Fatalf("the Pi adapter stops a run after %v, not after the hour a task may last", run)
	}
	if DefaultWorkTimeout < run+30*time.Minute {
		t.Fatalf("default work timeout %v leaves less than 30 minutes after the Pi run's bound %v", DefaultWorkTimeout, run)
	}
	if DefaultWorkTimeout < MinWorkTimeout || DefaultWorkTimeout > MaxWorkTimeout || DefaultWorkTimeout%time.Second != 0 {
		t.Fatal("default work timeout outside the accepted range", DefaultWorkTimeout)
	}
}

// An invocation sent without work_timeout_seconds gets the default: still
// working, neither expired nor put to sleep, after the adapter's hour, until
// its files and its outcome have had time to arrive.
func TestWorkingInvocationOutlastsAnHourByDefault(t *testing.T) {
	il := newInvocationLab(t)
	alice := il.invoker(t, "alice")
	il.run(t)
	il.idle(t, 60, "idle")
	inv, _, err := il.create(t, alice, "hour", "an hour of work")
	if err != nil {
		t.Fatal(err)
	}
	il.ackWorking(t, inv.ID)
	var seconds int
	var span float64
	if err = il.s.pool.QueryRow(t.Context(), `SELECT work_timeout_seconds,extract(epoch FROM result_due_at-working_since)::float8
        FROM owner_instructions WHERE operation_id=$1`, inv.ID).Scan(&seconds, &span); err != nil {
		t.Fatal(err)
	}
	if seconds != int(DefaultWorkTimeout/time.Second) || span < DefaultWorkTimeout.Seconds()-1 || span > DefaultWorkTimeout.Seconds()+1 {
		t.Fatalf("work timeout %d s, due %.0f s after working, want %v", seconds, span, DefaultWorkTimeout)
	}
	later := time.Now().Add(time.Hour + 20*time.Minute)
	if n, err := il.s.ExpireWorkingInvocations(t.Context(), &later, 10); err != nil || n != 0 {
		t.Fatal("expired 80 minutes into the work", n, err)
	}
	il.idleSleeps(t, time.Now())
	if n := il.idleSleeps(t, later); n != 0 {
		t.Fatal("an agent still working after an hour was put to sleep", n)
	}
	if v := mustGet(t, il, alice, inv.ID); v.State != "working" {
		t.Fatal("not working after an hour", v)
	}
	end := time.Now().Add(DefaultWorkTimeout + time.Minute)
	if n, err := il.s.ExpireWorkingInvocations(t.Context(), &end, 10); err != nil || n != 1 {
		t.Fatal("not expired after the default work timeout", n, err)
	}
}
