//go:build !windows

package main

import (
	"context"
	"fmt"
)

// On Linux and macOS the service is systemd / launchd, set up by the install script.
func runAsService(func(ctx context.Context, server string) error) bool { return false }

func setupWizard() bool { return false }

func setupWizardElevated(bool) { fmt.Println("setup is only for Windows; use the install script") }

// The uninstall script stops and removes the systemd / launchd service.
func stopAndRemoveService() error { return nil }

func cmdInstall([]string) error {
	return fmt.Errorf("install is for Windows; on Linux/macOS use the one-line installer from the Master GUI (Organizations)")
}
