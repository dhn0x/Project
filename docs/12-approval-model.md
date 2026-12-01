# 12 — Command Classification & Approval Model (Deliverables 10, 12)

## Command classification

Every tool call is classified before it can run. Classification drives whether approval
is required and who can approve.

| Class | Meaning | Default gate |
|---|---|---|
| `READ_ONLY` | Reads state, zero side effects. `cat`, `Get-Content`, API GETs. | Auto-run (if RBAC allows). |
| `DIAGNOSTIC` | Inspects live system, no change. `systemctl status`, `df -h`, `free -m`, `ss -lntp`, `journalctl`, `Get-Service`, `Get-Process`, `Get-NetTCPConnection`. | Auto-run. |
| `LOW_RISK` | Minor, reversible change. restart a non-critical service, clear a cache, rotate a log. | Auto-run or single approval (policy-configurable per customer). |
| `HIGH_RISK` | Impactful/hard to reverse. restart critical service, kill process, config edit, firewall rule add. | **Explicit approval required.** |
| `DESTRUCTIVE` | Data loss / outage potential. `rm`, `shutdown`, `reboot`, user deletion, firewall modification, service deletion, disk ops, credential changes. | **Explicit approval required; dual-control configurable.** |

Classification method (defense in depth, most-restrictive wins):
1. **Tool-level base class** (e.g. `agent.get_service` is DIAGNOSTIC).
2. **Allowlist / regex rules** per connector and target type (e.g. `^systemctl status` →
   DIAGNOSTIC; `^systemctl (stop|disable|mask)` → HIGH_RISK; `\brm\b|mkfs|dd ` → DESTRUCTIVE).
3. **Denylist** (hard-blocked patterns regardless of approval).
4. **Target sensitivity multiplier** (a prod FortiSIEM can bump a class up one level).

Rules are data, versioned, and live in [`master/policy`](../master/policy) +
`workflows/` plugin manifests.

## Policy Engine flow

```
Claude / operator / workflow proposes a tool call
        │
        ▼
Policy Engine
  1. RBAC: is the requester allowed this tool on this customer/site/infra?
  2. Classify the command (table above).
  3. Denylist check → hard deny if matched.
  4. Rate limit / concurrency / target maintenance window check.
  5. Decide gate:
        READ_ONLY/DIAGNOSTIC/(LOW_RISK*) → auto-approve
        HIGH_RISK/DESTRUCTIVE/(LOW_RISK*) → create approval request
        (* depends on per-customer policy)
        │
        ├─ auto-approve → create job (approved) → dispatch
        └─ approval required → create approval, notify approvers, job=pending_approval
                 │
                 ▼
        Administrator approves (or rejects) in GUI → Approvals
                 │
                 ├─ approved → job dispatched to agent → executed
                 └─ rejected → job terminal (denied), audited
```

> **Claude proposes, the Master disposes.** Claude can only emit *tool requests*; it can
> never move a job past the policy engine. See [docs/08.. Claude integration in 01](01-architecture-overview.md)
> and [the Claude tool layer](../master/claude).

## Approval object

```json
{
  "approval_id": "APR-01J...",
  "job_id": "JOB-01J...",
  "classification": "DESTRUCTIVE",
  "requested_by": "claude",
  "reason": "FortiSOAR celery worker stuck; propose restart to restore playbook execution",
  "target": { "infra_id": "INF-SOAR-01", "host": "10.10.10.20" },
  "command": "systemctl restart rabbitmq-server",
  "required_approvers": 1,
  "dual_control": false,
  "state": "pending",             // pending | approved | rejected | expired
  "decisions": [],                // [{approver, decision, at, comment}]
  "expires_at": "2026-10-03T08:45:00Z",
  "created_at": "2026-10-03T08:15:10Z"
}
```

## Controls

- **Expiry** — an unapproved approval expires; its job never runs (no stale execution).
- **Dual control** — DESTRUCTIVE actions on flagged targets can require 2 distinct approvers.
- **Separation of duties** — the requester cannot approve their own request.
- **Maintenance windows** — a customer/site/infra can be put in a window that blocks or
  auto-queues HIGH_RISK/DESTRUCTIVE actions.
- **Full audit** — proposal, classification, every decision, and execution are audit events.
