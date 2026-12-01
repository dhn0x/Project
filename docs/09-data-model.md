# 09 — Data Model: Customer / Site / Agent, Inventory, Jobs (Deliverables 9, 10, 11)

Conceptual model. Physical DDL is in [26-database-schema.md](26-database-schema.md)
and [master/migrations/0001_init.sql](../master/migrations/0001_init.sql).

## 9. Customer / Site / Agent

```
customer (1) ──< site (1) ──< agent
                      └──< infrastructure
```

**customer** — top tenancy boundary.
`customer_id` (PK), `name`, `status`, `created_at`, metadata.

**site** — a network location belonging to a customer.
`site_id` (PK), `customer_id` (FK), `name`, `region`, `status`.

**agent** — an installed endpoint agent inside a site.
`agent_id` (PK), `site_id` (FK), `customer_id` (denormalized FK for fast scoping),
`hostname`, `os`, `agent_version`, `capabilities` (jsonb), `cert_fingerprint`,
`status` (enrolled/online/offline/reconnecting/revoked), `last_seen_at`,
`connection_state`, `health` (jsonb: rtt, queue_depth, cpu, mem), `enrolled_at`.

## 10. Infrastructure inventory

A **target** reachable *through* one or more agents in the same site. Credentials are
**never** stored here — only a Vault reference.

**infrastructure**
`infra_id` (PK), `site_id` (FK), `customer_id`, `name` (e.g. "FortiSOAR-01"),
`type` (FortiSIEM/FortiSOAR/FortiGate/FortiAnalyzer/EDR/WindowsServer/LinuxServer/Database/NetworkService),
`access_method` (ssh/winrm/api/tcp), `host`, `port`,
`credential_ref` (Vault path, **not** the secret),
`preferred_agent_id` (FK, nullable — else any capable agent in the site),
`tags` (jsonb), `status`, `last_checked_at`.

Example record:

```yaml
name: FortiSOAR-01
type: FortiSOAR
site: SITE-ACME-DELHI
access_method: ssh
host: 10.10.10.20
port: 22
credential_ref: vault:kv/superpower/CUSTOMER-ACME/SITE-DELHI/fortisoar#ssh
agent: AGT-ACME-001
```

> **Hard rule:** credentials are referenced, never embedded in commands, jobs, prompts,
> or this table. See [15-secrets.md](15-secrets.md).

## 11. Job execution model

A **job** is the unit of execution: one tool call against one target via one agent,
fully classified, policy-checked, optionally approval-gated, and audited.

**job**
`job_id` (PK, ULID), `correlation_id` (workflow run or chat turn), `customer_id`,
`site_id`, `agent_id`, `infra_id` (nullable for local/agent-host ops),
`tool` (e.g. `agent.ssh_command`), `command`, `args` (jsonb),
`classification` (READ_ONLY/DIAGNOSTIC/LOW_RISK/HIGH_RISK/DESTRUCTIVE),
`requested_by` (user or `claude`/`orchestrator`), `reason` (why — for audit),
`approval_id` (nullable FK), `status`, `expires_at`,
`started_at`, `ended_at`, `exit_code`, `stdout_ref`, `stderr_ref`, `metrics` (jsonb),
`created_at`.

> Large stdout/stderr are stored in object storage (or a `job_output` side table) and
> referenced by `stdout_ref`/`stderr_ref` to keep the hot table small.

### Job state machine

```
created → policy_eval ─┬─ denied (terminal, audited)
                       ├─ pending_approval → approved → dispatched
                       └─ auto_approved      → dispatched
dispatched → accepted → running → (completed | failed | timeout | cancelled)
dispatched → rejected (agent-side, e.g. disconnected + high-risk)
any active state + expires_at passed → expired
```

### Relationships

```
customer ─< site ─< agent
                 └─< infrastructure
job  → agent, infrastructure, (approval)
approval → job, approver(user)
audit_event → any of the above by (object_type, object_id)
workflow_run ─< job   (correlation_id)
```

### Supporting tables (summary; DDL in doc 26)

- `user`, `role`, `user_role`, `permission`, `role_permission` — RBAC ([13](13-rbac.md)).
- `approval` — approval requests/decisions ([12](12-approval-model.md)).
- `audit_event` — append-only who/what/where/when/why/approval/result ([14](14-audit.md)).
- `enrollment_token` — one-time tokens ([08](08-enrollment.md)).
- `workflow`, `workflow_run`, `workflow_step_run` — workflow engine ([17](17-workflow-engine.md)).
- `secret_ref` — logical→Vault path mapping with scope ([15](15-secrets.md)).
