// Command files-agent is a small command agent that returns files: it knows
// nothing about Agent Capsule but the directory named in
// AGENTCAPSULE_OUTPUTS_DIR, where it leaves what it makes (ADR 025). It reads
// one instruction per line on its standard input:
//
//	write <name> <bytes>   a file of that size, the line "files-agent <name>" repeated
//	link <name> <target>   a symbolic link
//	dir <name>             a folder
//
// and prints what it did. Any other line is ignored. The KVM test
// TestProductWorkerTenantAgentReturnsFiles runs it in a microVM.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func main() {
	if err := run(os.Stdin, os.Stdout, os.Getenv("AGENTCAPSULE_OUTPUTS_DIR")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// Content is the bytes of a file of that name and size.
func Content(name string, size int64) []byte {
	line := []byte("files-agent " + name + "\n")
	return bytes.Repeat(line, int(size)/len(line)+1)[:size]
}

func run(in io.Reader, out io.Writer, dir string) error {
	if dir == "" {
		return errors.New("no outputs directory")
	}
	lines := bufio.NewScanner(in)
	done := 0
	for lines.Scan() {
		f := strings.Fields(lines.Text())
		var err error
		switch {
		case len(f) == 3 && f[0] == "write":
			var size int64
			if size, err = strconv.ParseInt(f[2], 10, 64); err == nil {
				err = writeFile(filepath.Join(dir, f[1]), f[1], size)
			}
		case len(f) == 3 && f[0] == "link":
			err = os.Symlink(f[2], filepath.Join(dir, f[1]))
		case len(f) == 2 && f[0] == "dir":
			err = os.Mkdir(filepath.Join(dir, f[1]), 0o700)
		default:
			continue
		}
		if err != nil {
			return err
		}
		done++
	}
	if err := lines.Err(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(out, "files-agent made %d entries\n", done)
	return err
}

// writeFile writes the content in pieces, so that a large file needs no
// large buffer.
func writeFile(path, name string, size int64) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	line := []byte("files-agent " + name + "\n")
	block := bytes.Repeat(line, (1<<20)/len(line)+1)
	block = block[:len(block)/len(line)*len(line)]
	w := bufio.NewWriter(f)
	for left := size; left > 0; {
		n := min(left, int64(len(block)))
		if _, err = w.Write(block[:n]); err != nil {
			f.Close()
			return err
		}
		left -= n
	}
	if err = w.Flush(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
