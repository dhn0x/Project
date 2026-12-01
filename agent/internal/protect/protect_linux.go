//go:build linux

package protect

import (
	"os"
	"os/exec"
	"path/filepath"
)

// Protection is a systemd drop-in that sets RefuseManualStop=yes, so
// `systemctl stop superpower-agent` is refused. A release adds a runtime drop-in
// (gone at reboot) that switches it off until the agent locks again; later
// file names win, so 50-… overrides 10-….
const (
	protectDropIn = "/etc/systemd/system/superpower-agent.service.d/10-superpower-protect.conf"
	releaseDropIn = "/run/systemd/system/superpower-agent.service.d/50-superpower-release.conf"
)

func underSystemd() bool { return os.Getenv("INVOCATION_ID") != "" }

func reload() error { return exec.Command("systemctl", "daemon-reload").Run() }

func writeFile(path, body string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(body), 0o644)
}

func lock() (bool, error) {
	if !underSystemd() {
		return false, nil
	}
	changed := false
	if _, err := os.Stat(protectDropIn); err != nil {
		if err := writeFile(protectDropIn, "# SuperPower agent tamper protection: stop only with master approval.\n[Unit]\nRefuseManualStop=yes\n"); err != nil {
			return true, err
		}
		changed = true
	}
	if _, err := os.Stat(releaseDropIn); err == nil {
		if err := os.Remove(releaseDropIn); err != nil {
			return true, err
		}
		changed = true
	}
	if changed {
		return true, reload()
	}
	return true, nil
}

func release() error {
	if err := writeFile(releaseDropIn, "[Unit]\nRefuseManualStop=no\n"); err != nil {
		return err
	}
	return reload()
}

func stopService() error {
	if err := release(); err != nil {
		return err
	}
	return exec.Command("systemctl", "stop", "--no-block", "superpower-agent").Run()
}

// releaseForUninstall removes protection for good (uninstall was authorized).
func releaseForUninstall() error {
	_ = os.RemoveAll(filepath.Dir(protectDropIn))
	_ = os.RemoveAll(filepath.Dir(releaseDropIn))
	return reload()
}

// SetServiceMode is only used on Windows.
func SetServiceMode(bool) {}
