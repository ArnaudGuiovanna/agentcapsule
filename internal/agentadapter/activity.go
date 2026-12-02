package agentadapter

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol/wire"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/harnessstore"
)

// The activity of a request's run (ADR 026): its steps while it runs, and
// the journal of the workspace before the reply. Both are best effort: the
// reply never waits on them beyond their short bounds, and an older guest or
// platform that refuses them stops them for the run.
const (
	// activityInterval is the shortest time between two activity calls.
	activityInterval = time.Second
	// maxActivityBacklog bounds the steps not yet sent.
	maxActivityBacklog = 1000
	// activityCloseTimeout bounds the last steps' sending; journalTimeout
	// the journal's.
	activityCloseTimeout = 10 * time.Second
	journalTimeout       = 15 * time.Second
)

// requestActivityAPI is the platform's side: in the guest, the
// *capsuleprotocol.PlatformClient.
type requestActivityAPI interface {
	ReportRequestActivity(context.Context, string, capsuleprotocol.RequestActivity) error
}

const journalSchema = `CREATE TABLE IF NOT EXISTS adapter_journal_bases(
 work TEXT PRIMARY KEY,
 snapshot BLOB NOT NULL
);`

// refused reports a platform's final refusal of the activity: a guest or a
// platform without the call, a request no longer worked on, a revoked VM.
func refused(err error) bool {
	var remote *capsuleprotocol.PlatformError
	if errors.As(err, &remote) {
		switch remote.Code {
		case "invalid", "not_found", "unsupported", "transition", "unauthorized", "expired":
			return true
		}
	}
	return errors.Is(err, capsuleprotocol.ErrProtocol)
}

// activitySender sends a run's steps in batches from one goroutine; the
// agent never waits for it.
type activitySender struct {
	api     requestActivityAPI
	request string
	run     int

	mu      sync.Mutex
	pending []capsuleprotocol.ActivityStep
	seq     int
	ended   bool
	stopped bool // refused for good
	wake    chan struct{}
	done    chan struct{}
}

func startActivity(ctx context.Context, api requestActivityAPI, request string, run int) *activitySender {
	a := &activitySender{api: api, request: request, run: run, wake: make(chan struct{}, 1), done: make(chan struct{})}
	go a.loop(ctx)
	return a
}

// step takes a step of the run.
func (a *activitySender) step(s Step) {
	a.mu.Lock()
	if a.stopped || a.seq >= wire.MaxRunSteps || len(a.pending) >= maxActivityBacklog {
		a.mu.Unlock()
		return
	}
	a.seq++
	a.pending = append(a.pending, capsuleprotocol.ActivityStep{Run: a.run, Seq: a.seq, Call: s.Call, Tool: s.Tool, Phase: s.Phase,
		Status: s.Status, DurationMS: s.DurationMS, Path: s.Path})
	a.mu.Unlock()
	notify(a.wake)
}

func (a *activitySender) loop(ctx context.Context) {
	defer close(a.done)
	var last time.Time
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		a.mu.Lock()
		batch := a.pending[:min(len(a.pending), wire.MaxActivitySteps)]
		ended, stopped := a.ended, a.stopped
		a.mu.Unlock()
		if stopped || ended && len(batch) == 0 {
			return
		}
		if wait := time.Until(last.Add(activityInterval)); len(batch) > 0 && (wait <= 0 || ended) {
			last = time.Now()
			err := a.api.ReportRequestActivity(ctx, a.request, capsuleprotocol.RequestActivity{Steps: batch})
			a.mu.Lock()
			switch {
			case err == nil:
				a.pending = a.pending[len(batch):]
			case refused(err):
				a.stopped, a.pending = true, nil
			}
			a.mu.Unlock()
			if err != nil && ctx.Err() != nil {
				return
			}
			continue
		}
		var due <-chan time.Time
		if len(batch) > 0 {
			timer.Reset(time.Until(last.Add(activityInterval)))
			due = timer.C
		}
		select {
		case <-ctx.Done():
			return
		case <-a.wake:
		case <-due:
		}
		timer.Stop()
	}
}

// close sends the steps left, within ctx.
func (a *activitySender) close(ctx context.Context) {
	a.mu.Lock()
	a.ended = true
	a.mu.Unlock()
	notify(a.wake)
	select {
	case <-a.done:
	case <-ctx.Done():
	}
}

// journal posts the run's journal, trying again a few times while the
// platform is unavailable.
func (a *activitySender) journal(ctx context.Context, j wire.WorkJournal) {
	a.mu.Lock()
	stopped := a.stopped
	a.mu.Unlock()
	if stopped {
		return
	}
	for try := range 3 {
		err := a.api.ReportRequestActivity(ctx, a.request, capsuleprotocol.RequestActivity{Journal: &j})
		if err == nil || refused(err) || ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(1<<try) * time.Second):
		}
	}
}

// runRequest runs a request's job with its activity: the steps go to the
// platform as they come, and the journal of the workspace, compared with
// its state before the request's first run, before the reply. A run
// interrupted by a stop is no outcome: it posts no journal.
func (h *Engine) runRequest(ctx context.Context, requestID string, job Job) Output {
	api, ok := h.platform.(requestActivityAPI)
	running := h.running.Load()
	if !ok || running == nil {
		return h.run(ctx, job)
	}
	run, base, ok := h.journalBase(ctx, running)
	if !ok {
		return h.run(ctx, job)
	}
	sender := startActivity(ctx, api, requestID, run)
	job.Step = sender.step
	out := h.run(ctx, job)
	closing, cancel := context.WithTimeout(ctx, activityCloseTimeout)
	sender.close(closing)
	cancel()
	if ctx.Err() != nil {
		return out
	}
	j := compareSnapshots(base, takeSnapshot(h.workspaceRoot()))
	j.Run, j.Outcome = run, "failed"
	if out.Completed {
		j.Outcome = "completed"
	}
	posting, cancel := context.WithTimeout(ctx, journalTimeout)
	sender.journal(posting, j)
	cancel()
	return out
}

// journalBase is the run's number (the work's attempts, from 1) and the
// workspace before the request's first run, taken now and kept in the
// harness store if this is the first. ok is false when the store is fenced
// or unreadable: the run then reports nothing.
func (h *Engine) journalBase(ctx context.Context, running *runningJob) (int, workspaceSnapshot, bool) {
	var run int
	var stored []byte
	err := h.store.Local(ctx, running.subjects, func(tx harnessstore.SQL) error {
		if _, err := tx.ExecContext(ctx, journalSchema); err != nil {
			return err
		}
		// The bases of work that ended are no longer needed.
		if _, err := tx.ExecContext(ctx, `DELETE FROM adapter_journal_bases WHERE work NOT IN (SELECT id FROM adapter_work WHERE state='pending')`); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT attempts FROM adapter_work WHERE id=?`, running.work).Scan(&run); err != nil {
			return err
		}
		err := tx.QueryRowContext(ctx, `SELECT snapshot FROM adapter_journal_bases WHERE work=?`, running.work).Scan(&stored)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return 0, workspaceSnapshot{}, false
	}
	run = min(max(run, 1), wire.MaxActivityRuns)
	var base workspaceSnapshot
	if stored != nil && json.Unmarshal(stored, &base) == nil && base.Files != nil {
		return run, base, true
	}
	base = takeSnapshot(h.workspaceRoot())
	encoded, err := json.Marshal(base)
	if err != nil {
		return 0, workspaceSnapshot{}, false
	}
	err = h.store.Local(ctx, running.subjects, func(tx harnessstore.SQL) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO adapter_journal_bases(work,snapshot) VALUES(?,?) ON CONFLICT(work) DO NOTHING`, running.work, encoded)
		return err
	})
	if err != nil {
		return 0, workspaceSnapshot{}, false
	}
	return run, base, true
}
