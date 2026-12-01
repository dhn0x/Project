//go:build !windows

package desktop

import (
	"errors"

	"superpower/master/shared"
)

var errUnsupported = errors.New("remote desktop is only available in the Windows CLI + Remote Desktop edition")

// Session is a remote-desktop session (Windows only).
type Session struct{}

// SetServiceMode is a no-op outside Windows.
func SetServiceMode(bool) {}

// Start always fails outside Windows.
func Start(func([]byte), func(string), func(string)) (*Session, error) { return nil, errUnsupported }

func (*Session) Input(shared.InputEvent) {}
func (*Session) Close()                  {}

// RunHelper always fails outside Windows.
func RunHelper() error { return errUnsupported }
