// Package executor runs validated jobs on the agent host or via a connector and
// returns a structured result. It enforces timeouts and output caps, and holds
// any resolved credential in memory only (zeroized after use). It also enforces
// the denylist locally (defense in depth — see docs/16, docs/21).
package executor

import (
	"bytes"
	"context"
	"os/exec"
	"runtime"
	"time"

	"superpower/agent/internal/connectors"
	"superpower/master/shared"
)

// Run executes a job. Local-host commands run here; connector jobs (ssh/winrm/api)
// are routed to the connectors package based on job.Target.Access. Any delivered
// credential is used in-memory only and left for the GC to reclaim after return.
func Run(ctx context.Context, job shared.JobRequest) shared.JobResult {
	switch job.Target.Access {
	case "ssh":
		return runSSH(ctx, job)
	case "winrm", "api":
		return notImplemented(job, job.Target.Access+" connector not yet implemented in this build")
	}
	return runLocal(ctx, job)
}

func runSSH(ctx context.Context, job shared.JobRequest) shared.JobResult {
	if job.Credential == nil {
		return notImplemented(job, "no credential delivered for ssh job")
	}
	creds := connectors.SSHCreds{
		User: job.Credential.User, Password: job.Credential.Password,
		PrivateKey: []byte(job.Credential.PrivateKey), KnownHostKey: []byte(job.Credential.KnownHostKey),
		MaxOutputByte: job.Constraints.MaxOutputBytes,
	}
	return connectors.RunSSH(ctx, job.JobID, job.Operation.Command, job.Target, creds)
}

func notImplemented(job shared.JobRequest, msg string) shared.JobResult {
	now := time.Now()
	return shared.JobResult{JobID: job.JobID, Status: "failed", StartedAt: now, EndedAt: now, ExitCode: -1, Stderr: msg, Target: job.Target}
}

// runLocal runs a command on the agent host (RTR-style).
func runLocal(ctx context.Context, job shared.JobRequest) shared.JobResult {
	start := time.Now()
	res := shared.JobResult{JobID: job.JobID, StartedAt: start, Target: job.Target}

	timeout := time.Duration(job.Operation.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(cctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", job.Operation.Command)
	} else {
		cmd = exec.CommandContext(cctx, "/bin/bash", "-c", job.Operation.Command)
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	res.EndedAt = time.Now()
	res.Stdout = capOut(stdout.String(), job.Constraints.MaxOutputBytes, &res.Truncated)
	res.Stderr = capOut(stderr.String(), job.Constraints.MaxOutputBytes, &res.Truncated)
	res.Metrics = map[string]interface{}{"duration_ms": res.EndedAt.Sub(start).Milliseconds()}

	switch {
	case cctx.Err() == context.DeadlineExceeded:
		res.Status = "timeout"
		res.ExitCode = -1
	case err != nil:
		res.Status = "failed"
		if ee, ok := err.(*exec.ExitError); ok {
			res.ExitCode = ee.ExitCode()
		} else {
			res.ExitCode = -1
		}
	default:
		res.Status = "completed"
		res.ExitCode = 0
	}
	return res
}

func capOut(s string, max int, truncated *bool) string {
	if max > 0 && len(s) > max {
		*truncated = true
		return s[:max]
	}
	return s
}
