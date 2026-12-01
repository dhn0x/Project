package update

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"superpower/agent/internal/config"
)

// An update stays "pending" until the new version has connected to the master.
// If it keeps failing to start, or cannot connect within confirmWithin, the
// previous binary (kept as <exe>.old) is put back and the agent restarts on it,
// so a bad update never leaves a machine unreachable. (Updates made by agents
// 1.7.2 and newer; older ones do not keep the previous binary on Linux.)
const (
	confirmWithin = 15 * time.Minute
	maxStarts     = 3
)

type pending struct {
	From   string    `json:"from"`
	To     string    `json:"to"`
	At     time.Time `json:"at"`
	Starts int       `json:"starts"`
}

var (
	confirmOnce sync.Once
	confirmed   = make(chan struct{})
)

func pendingPath() string { return filepath.Join(config.StateDir(), "update-pending.json") }

func readPending() (pending, bool) {
	var p pending
	b, err := os.ReadFile(pendingPath())
	if err != nil || json.Unmarshal(b, &p) != nil {
		return p, false
	}
	return p, true
}

func writePending(p pending) error {
	b, _ := json.Marshal(p)
	return os.WriteFile(pendingPath(), b, 0o600)
}

// Startup runs first when the agent starts. Without a pending update it only
// cleans up; with one it counts the start, rolls back after maxStarts failed
// starts, and otherwise arms the confirmWithin deadline.
func Startup() {
	p, ok := readPending()
	if !ok {
		Cleanup()
		return
	}
	if p.To != config.Version { // the update did not take, or was rolled back already
		_ = os.Remove(pendingPath())
		Cleanup()
		return
	}
	p.Starts++
	if p.Starts > maxStarts {
		rollback(p, "failed to start")
		return
	}
	_ = writePending(p)
	wait := time.Until(p.At.Add(confirmWithin))
	if wait < 2*time.Minute {
		wait = 2 * time.Minute
	}
	log.Printf("update: %s (from %s) must reach the master within %s, else %s is restored", p.To, p.From, wait.Round(time.Second), p.From)
	go func() {
		select {
		case <-confirmed:
		case <-time.After(wait):
			rollback(p, "could not connect to the master")
		}
	}()
}

// Confirm is called once the agent is connected: the update is good.
func Confirm() {
	confirmOnce.Do(func() {
		close(confirmed)
		if p, ok := readPending(); ok {
			_ = os.Remove(pendingPath())
			Cleanup()
			log.Printf("update: %s confirmed (connected); previous version removed", p.To)
		}
	})
}

// rollback puts <exe>.old back and exits so the service manager restarts it.
func rollback(p pending, why string) {
	_ = os.Remove(pendingPath())
	exe, err := os.Executable()
	if err != nil {
		log.Printf("update: cannot roll back: %v", err)
		return
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	old := exe + ".old"
	if _, err := os.Stat(old); err != nil {
		log.Printf("update: %s %s but no previous version to restore", p.To, why)
		return
	}
	if runtime.GOOS == "windows" { // a running exe can be renamed, not overwritten
		failed := exe + ".failed"
		_ = os.Remove(failed)
		if err := os.Rename(exe, failed); err != nil {
			log.Printf("update: roll back failed: %v", err)
			return
		}
		if err := os.Rename(old, exe); err != nil {
			_ = os.Rename(failed, exe)
			log.Printf("update: roll back failed: %v", err)
			return
		}
	} else if err := os.Rename(old, exe); err != nil {
		log.Printf("update: roll back failed: %v", err)
		return
	}
	log.Printf("update: %s %s; restored %s and restarting", p.To, why, p.From)
	os.Exit(3) // the service manager starts the restored binary
}

// copyFile copies src to dst with the given mode (the previous binary on Linux/macOS).
func copyFile(src, dst string, mode os.FileMode) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, mode)
}
