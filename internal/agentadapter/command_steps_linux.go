//go:build linux

package agentadapter

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"time"
)

// readSteps gives cmd the steps descriptor when the job takes steps, and
// reads it while the command runs. The returned function, called once the
// command and its group are gone, closes the descriptor and waits, at most
// two seconds, for its last lines: a process that left the group and keeps
// the descriptor open does not hold the job.
func readSteps(cmd *exec.Cmd, extra map[string]string, step func(Step)) func() {
	if step == nil {
		return func() {}
	}
	r, w, err := os.Pipe()
	if err != nil {
		return func() {}
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles, w)
	extra["AGENTCAPSULE_STEPS_FD"] = strconv.Itoa(StepsFD + len(cmd.ExtraFiles) - 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		scanSteps(r, step)
	}()
	return func() {
		w.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		r.Close()
		<-done
	}
}

// scanSteps reads lines until r ends, passing at most maxRunStepLines valid
// steps on and draining the rest.
func scanSteps(r io.Reader, step func(Step)) {
	b := bufio.NewReaderSize(r, maxStepLine+1)
	read := 0
	for {
		line, err := b.ReadSlice('\n')
		long := errors.Is(err, bufio.ErrBufferFull)
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = b.ReadSlice('\n') // the rest of a line too long
		}
		if !long && len(line) > 0 && read < maxRunStepLines {
			read++
			if s, ok := parseStep(bytes.TrimSuffix(line, []byte("\n"))); ok {
				step(s)
			}
		}
		if err != nil {
			return
		}
	}
}
