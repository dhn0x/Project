// Package orchestrator turns intents (from operators, workflows, or Claude) into
// policy-gated, audited jobs, dispatches them via the job bus, and collects
// results. It is the meeting point of the policy engine, approvals, secrets, and
// the Claude reasoning loop. See docs/11, docs/12, docs/30.
package orchestrator

import (
	"context"
	"errors"
	"time"

	"superpower/master/policy"
	"superpower/master/shared"
)

// Intent is a proposed tool call before it becomes a job. It names a target by
// infra_id — never a host/credential directly; the orchestrator resolves those.
type Intent struct {
	CorrelationID string
	Tool          string
	InfraID       string
	Command       string
	Args          map[string]interface{}
	RequestedBy   string // user_id, or "claude" (with OnBehalfOf set)
	OnBehalfOf    string // the operator Claude is acting for
	Reason        string // why — for audit and approval UI
}

// Dependencies the orchestrator needs (interfaces → testable, swappable).
type Deps struct {
	Policy    *policy.Engine
	RBAC      RBAC
	Inventory Inventory
	Secrets   SecretResolver
	Approvals ApprovalStore
	Bus       JobBus
	Audit     AuditSink
}

type RBAC interface {
	Allowed(user, action, customerID, siteID, infraID string) bool
}
type Inventory interface {
	Resolve(infraID string) (host string, port int, access, credRef, agentID, customerID, siteID string, err error)
}
type SecretResolver interface {
	// Resolve returns a short-lived credential for the ref at dispatch time.
	// The value is handed to the agent over mTLS and never persisted/audited.
	Resolve(ctx context.Context, credRef, customerID, siteID string) (secret string, leaseID string, err error)
}
type ApprovalStore interface {
	Create(ctx context.Context, job shared.JobRequest, reason, requestedBy string, dualControl bool) (approvalID string, err error)
}
type JobBus interface {
	Dispatch(ctx context.Context, agentID string, job shared.JobRequest) error
}
type AuditSink interface {
	Record(ctx context.Context, action string, obj map[string]interface{}, reason string,
		class shared.Classification, approvalID, result string)
}

var ErrDenied = errors.New("denied by policy")

// Submit evaluates an intent end-to-end and either dispatches it or opens an
// approval. This is the chokepoint that enforces "Claude proposes, master disposes".
func (d *Deps) Submit(ctx context.Context, in Intent) (jobID, approvalID string, err error) {
	host, port, access, credRef, agentID, customerID, siteID, err := d.Inventory.Resolve(in.InfraID)
	if err != nil {
		return "", "", err
	}

	// RBAC is evaluated against the human principal (Claude acts on behalf of them).
	actor := in.RequestedBy
	if in.OnBehalfOf != "" {
		actor = in.OnBehalfOf
	}
	// The relevant permission depends on the action; readonly vs propose-highrisk
	// is decided after classification. Start with a coarse gate here.
	if !d.RBAC.Allowed(actor, "job.run.readonly", customerID, siteID, in.InfraID) {
		d.Audit.Record(ctx, "job.denied", map[string]interface{}{"infra_id": in.InfraID}, in.Reason, "", "", "rbac")
		return "", "", ErrDenied
	}

	op := shared.Operation{Tool: in.Tool, Command: in.Command, Args: in.Args, TimeoutSec: 30}
	dec := d.Policy.Evaluate(op)
	op.Classification = dec.Classification

	if dec.Gate == policy.GateDeny {
		d.Audit.Record(ctx, "job.denied", map[string]interface{}{"infra_id": in.InfraID, "command": in.Command},
			in.Reason, dec.Classification, "", dec.DenyReason)
		return "", "", ErrDenied
	}

	jobID = newULID()
	job := shared.JobRequest{
		JobID:         jobID,
		IssuedBy:      "orchestrator",
		CorrelationID: in.CorrelationID,
		Target:        shared.Target{InfraID: in.InfraID, Access: access, Host: host, Port: port},
		CredentialRef: credRef, // resolved to a real secret only at dispatch, by the worker
		Operation:     op,
		Constraints: shared.Constraints{
			ExpiresAt: time.Now().Add(60 * time.Second), RequiresConnected: true, MaxOutputBytes: 1 << 20,
		},
	}

	if dec.Gate == policy.GateApproval {
		if !d.RBAC.Allowed(actor, "job.propose.highrisk", customerID, siteID, in.InfraID) {
			return "", "", ErrDenied
		}
		dual := policy.RequiresDualControl(dec.Classification, false)
		approvalID, err = d.Approvals.Create(ctx, job, in.Reason, in.RequestedBy, dual)
		if err != nil {
			return "", "", err
		}
		d.Audit.Record(ctx, "approval.requested", map[string]interface{}{"job_id": jobID, "infra_id": in.InfraID, "command": in.Command},
			in.Reason, dec.Classification, approvalID, "pending")
		return jobID, approvalID, nil // job waits; dispatched on approval
	}

	// Auto-gated: dispatch now (the worker resolves the secret just-in-time).
	job.Approval = shared.Approval{Status: "not_required"}
	if err := d.Bus.Dispatch(ctx, agentID, job); err != nil {
		return jobID, "", err
	}
	d.Audit.Record(ctx, "job.dispatch", map[string]interface{}{"job_id": jobID, "infra_id": in.InfraID, "command": in.Command},
		in.Reason, dec.Classification, "", "dispatched")
	return jobID, "", nil
}

// newULID is a placeholder; production uses a real ULID generator.
func newULID() string { return "JOB-" + time.Now().UTC().Format("20060102T150405.000000000") }
