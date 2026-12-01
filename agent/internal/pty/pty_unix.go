//go:build !windows

package pty

import (
	"os"
	"os/exec"

	cpty "github.com/creack/pty"
)

type unixTerminal struct {
	f   *os.File
	cmd *exec.Cmd
}

// Start runs the login shell ($SHELL, else bash, else sh) on a new PTY.
func Start(cols, rows int) (Terminal, error) {
	cols, rows = clamp(cols, rows)
	shell := os.Getenv("SHELL")
	if shell == "" {
		shell = "/bin/bash"
		if _, err := os.Stat(shell); err != nil {
			shell = "/bin/sh"
		}
	}
	cmd := exec.Command(shell, "-l")
	cmd.Env = append(os.Environ(), "TERM=xterm-256color")
	if os.Getenv("HOME") == "" {
		cmd.Env = append(cmd.Env, "HOME=/root")
	}
	f, err := cpty.StartWithSize(cmd, &cpty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
	if err != nil {
		return nil, err
	}
	return &unixTerminal{f: f, cmd: cmd}, nil
}

func (t *unixTerminal) Read(p []byte) (int, error)  { return t.f.Read(p) }
func (t *unixTerminal) Write(p []byte) (int, error) { return t.f.Write(p) }
func (t *unixTerminal) Wait() error                 { return t.cmd.Wait() }

func (t *unixTerminal) Resize(cols, rows int) error {
	cols, rows = clamp(cols, rows)
	return cpty.Setsize(t.f, &cpty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
}

func (t *unixTerminal) Close() error {
	if t.cmd.Process != nil {
		_ = t.cmd.Process.Kill()
	}
	return t.f.Close()
}
