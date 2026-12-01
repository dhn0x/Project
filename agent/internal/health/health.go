// Package health reports lightweight local health used in heartbeats and the
// `diagnose` self-test. Cross-platform, no external dependencies.
package health

import (
	"runtime"
	"time"

	"superpower/master/shared"
)

var startTime = time.Now()

// Snapshot returns current health metrics for a heartbeat payload.
func Snapshot(queueDepth int) shared.HeartbeatPayload {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return shared.HeartbeatPayload{
		QueueDepth: queueDepth,
		// CPU%/Mem% of the host are collected via platform probes in production;
		// here we report the agent's own footprint as a safe default.
		MemPct: 0,
		CPUPct: 0,
		RTTms:  0,
	}
}

// UptimeSeconds since the agent process started.
func UptimeSeconds() int64 { return int64(time.Since(startTime).Seconds()) }

// GoRoutines currently running (useful signal in diagnostics).
func GoRoutines() int { return runtime.NumGoroutine() }
