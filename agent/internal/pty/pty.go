// Package pty starts the host's interactive shell on a pseudo-terminal, for the
// live Shell session: a ConPTY on Windows, a Unix PTY on Linux and macOS.
package pty

import "io"

// Terminal is a running shell attached to a pseudo-terminal.
type Terminal interface {
	io.ReadWriter
	Resize(cols, rows int) error
	// Close ends the shell and releases the terminal; Read then returns EOF.
	Close() error
	// Wait blocks until the shell exits.
	Wait() error
}

func clamp(cols, rows int) (int, int) {
	if cols <= 0 || cols > 1000 {
		cols = 120
	}
	if rows <= 0 || rows > 1000 {
		rows = 32
	}
	return cols, rows
}
