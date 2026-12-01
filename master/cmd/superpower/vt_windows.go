//go:build windows

package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// enableVT lets the Windows console interpret the remote terminal's escape
// sequences (colours, cursor moves); it returns a function that restores it.
func enableVT() func() {
	h := windows.Handle(os.Stdout.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) != nil {
		return func() {}
	}
	_ = windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING|windows.ENABLE_PROCESSED_OUTPUT)
	return func() { _ = windows.SetConsoleMode(h, mode) }
}
