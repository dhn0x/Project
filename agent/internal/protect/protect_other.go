//go:build !windows && !linux

package protect

import "errors"

// macOS (launchd) cannot refuse an unload by root, so protection is not offered.
func lock() (bool, error)        { return false, nil }
func release() error             { return nil }
func releaseForUninstall() error { return nil }
func stopService() error         { return errors.New("approved stop is not supported on this OS") }

// SetServiceMode is only used on Windows.
func SetServiceMode(bool) {}
