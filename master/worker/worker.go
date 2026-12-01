// Package worker consumes jobs from the NATS JetStream bus, resolves the target
// credential from Vault JUST-IN-TIME (never before), routes the job to the right
// gateway (via Redis presence) for delivery to the agent, and records the result.
// Workers are stateless and idempotent by job_id. See docs/15, docs/20.
package worker

import (
	"context"
	"log"

	"superpower/master/shared"
)

// Deps are the worker's collaborators (interfaces → testable).
type Deps struct {
	Secrets  SecretResolver
	Presence Presence   // agent_id -> gateway instance
	Deliver  Deliverer  // send the job to the gateway holding the agent
	Audit    AuditSink
}

type SecretResolver interface {
	Resolve(ctx context.Context, credRef, customerID, siteID string) (secret, leaseID string, err error)
}
type Presence interface {
	GatewayFor(ctx context.Context, agentID string) (gatewayAddr string, ok bool, err error)
}
type Deliverer interface {
	Send(ctx context.Context, gatewayAddr, agentID string, job shared.JobRequest) error
}
type AuditSink interface {
	Record(ctx context.Context, action, jobID, leaseID, result string)
}

// Handle processes one job pulled from the bus.
func (d *Deps) Handle(ctx context.Context, agentID string, job shared.JobRequest) error {
	// 1. Resolve the credential at the last possible moment.
	if job.CredentialRef != "" {
		secret, leaseID, err := d.Secrets.Resolve(ctx, job.CredentialRef, "", "")
		if err != nil {
			return err
		}
		// The secret travels to the agent inside the job over mTLS; it is never
		// logged or audited (only the ref + lease id are). Audit the reference.
		d.Audit.Record(ctx, "secret.reference", job.JobID, leaseID, "resolved")
		injectSecret(&job, secret) // sets an in-memory field consumed by the gateway send
	}

	// 2. Find which gateway the agent is connected to and deliver.
	gw, ok, err := d.Presence.GatewayFor(ctx, agentID)
	if err != nil {
		return err
	}
	if !ok {
		log.Printf("agent %s not connected; job %s will wait/redeliver", agentID, job.JobID)
		return nil // JetStream will redeliver; no duplicate exec (agent dedups by job_id)
	}
	return d.Deliver.Send(ctx, gw, agentID, job)
}

// injectSecret attaches the resolved secret to the outbound job without placing
// it in any persisted struct. Scaffold no-op.
func injectSecret(job *shared.JobRequest, secret string) { _ = secret }
