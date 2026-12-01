// Package protect is the agent's tamper protection: the installed service
// cannot be stopped, reconfigured or removed locally unless the SuperPower
// master approves it (an operator action in the GUI, or an authorized
// uninstall with a one-time uninstall code).
//
// Honest scope: this makes stopping the agent require master approval and
// leaves an audit trail. A determined local administrator can still take
// ownership of the service or boot into Safe Mode; macOS (launchd) is not
// protected.
package protect

import (
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"superpower/agent/internal/config"
	"superpower/master/shared"
)

const (
	defaultRelease = 15 * time.Minute
	maxRelease     = 24 * time.Hour
)

var (
	mu       sync.Mutex
	relockAt *time.Timer
)

// Handle applies a control action the master approved.
func Handle(p shared.ControlPayload) {
	switch p.Action {
	case "release":
		d := time.Duration(p.Minutes) * time.Minute
		if d <= 0 {
			d = defaultRelease
		}
		if d > maxRelease {
			d = maxRelease
		}
		if err := release(); err != nil {
			log.Printf("protection: release failed: %v", err)
			return
		}
		log.Printf("protection: local stop/uninstall allowed for %s (approved by the master)", d)
		mu.Lock()
		if relockAt != nil {
			relockAt.Stop()
		}
		relockAt = time.AfterFunc(d, func() { Lock("release window ended") })
		mu.Unlock()
	case "lock":
		Lock("locked by the master")
	case "stop":
		log.Printf("protection: stopping the service (approved by the master)")
		if err := stopService(); err != nil {
			log.Printf("protection: stop failed: %v", err)
		}
	default:
		log.Printf("protection: unknown action %q ignored", p.Action)
	}
}

// Lock (re)applies protection: at service start and when a release ends.
func Lock(why string) {
	mu.Lock()
	if relockAt != nil {
		relockAt.Stop()
		relockAt = nil
	}
	mu.Unlock()
	on, err := lock()
	if err != nil {
		log.Printf("protection: lock failed: %v", err)
		return
	}
	if on && why != "" {
		log.Printf("protection: on (%s)", why)
	}
}

// ReleaseForUninstall lifts protection after the master authorized an
// uninstall (called by `superpower-agent uninstall`, which runs as root/admin).
func ReleaseForUninstall() error { return releaseForUninstall() }

// --- tamper reports (sent to the master's audit trail) ---

var (
	tmu        sync.Mutex
	tamperSink func(what string) error
	pending    []string
)

// SetTamperSink is set by the transport while connected (nil when not); reports
// made while offline are kept (up to 50) and sent on the next connection.
func SetTamperSink(f func(what string) error) {
	tmu.Lock()
	tamperSink = f
	queued := pending
	pending = nil
	tmu.Unlock()
	for _, w := range queued {
		Tampered(w)
	}
}

// Tampered records that someone changed something protection guards.
func Tampered(what string) {
	log.Printf("protection: TAMPER: %s", what)
	tmu.Lock()
	f := tamperSink
	if f == nil {
		if len(pending) < 50 {
			pending = append(pending, time.Now().Format("2006-01-02 15:04:05")+" "+what)
		}
		tmu.Unlock()
		return
	}
	tmu.Unlock()
	if err := f(what); err != nil {
		tmu.Lock()
		if len(pending) < 50 {
			pending = append(pending, what)
		}
		tmu.Unlock()
	}
}

// running.flag exists while the agent runs: found at start-up, it means the
// last run did not end cleanly (process killed, crash or power loss).
func runningFlag() string { return filepath.Join(config.StateDir(), "running.flag") }

// StartMarker reports an unclean previous exit and marks this run.
func StartMarker() {
	if _, err := os.Stat(runningFlag()); err == nil {
		Tampered("the agent was restarted after its process ended unexpectedly (killed, crashed or power loss)")
	}
	_ = os.WriteFile(runningFlag(), []byte(time.Now().Format(time.RFC3339)), 0o600)
}

// CleanExit marks an expected end (approved stop, shutdown, self-update).
func CleanExit() { _ = os.Remove(runningFlag()) }
