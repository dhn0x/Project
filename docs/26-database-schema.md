# 26 — Database Schema (Deliverable 26)

PostgreSQL. Full DDL in [master/migrations/0001_init.sql](../master/migrations/0001_init.sql).
This page is the annotated overview.

## Entity map

```
customer ─< site ─< agent
               └─< infrastructure
app_user ─< user_role >─ role ─< role_permission >─ permission
job ──> agent, infrastructure, approval, workflow_run
approval ──> job, app_user(approver)
audit_event ──> (object_type, object_id)   [polymorphic]
enrollment_token
secret_ref
workflow ─< workflow_run ─< workflow_step_run
```

## Tables

| Table | Purpose | Key columns |
|---|---|---|
| `customer` | Top tenant | `customer_id` PK, `name`, `status` |
| `site` | Location under a customer | `site_id` PK, `customer_id` FK, `name`, `region` |
| `agent` | Installed endpoint agent | `agent_id` PK, `site_id`, `customer_id`, `hostname`, `os`, `agent_version`, `capabilities` jsonb, `cert_fingerprint`, `status`, `connection_state`, `last_seen_at`, `health` jsonb |
| `infrastructure` | Target reachable via agent | `infra_id` PK, `site_id`, `customer_id`, `name`, `type`, `access_method`, `host`, `port`, `credential_ref`, `preferred_agent_id`, `tags` jsonb, `status` |
| `app_user` | Operator | `user_id` PK, `email`, `display_name`, `status`, `oidc_sub` |
| `role` | Role | `role_id` PK, `name` |
| `permission` | Permission | `permission_id` PK, `name` |
| `role_permission` | Role↔perm | `role_id`, `permission_id` |
| `user_role` | Scoped grant | `user_id`, `role_id`, `scope_type`(global/customer/site), `scope_id` |
| `enrollment_token` | One-time enroll | `token_id` PK, `token_hash`(argon2id), `customer_id`, `site_id`, `expires_at`, `used`, `created_by` |
| `secret_ref` | Logical→Vault map | `ref_id` PK, `logical_name`, `vault_path`, `customer_id`, `site_id`, `scope` |
| `job` | Unit of execution | `job_id` PK(ULID), `correlation_id`, `customer_id`, `site_id`, `agent_id`, `infra_id`, `tool`, `command`, `args` jsonb, `classification`, `requested_by`, `reason`, `approval_id`, `status`, `expires_at`, `started_at`, `ended_at`, `exit_code`, `stdout_ref`, `stderr_ref`, `metrics` jsonb |
| `approval` | Approval request | `approval_id` PK, `job_id`, `classification`, `requested_by`, `reason`, `required_approvers`, `dual_control`, `state`, `expires_at` |
| `approval_decision` | One decision | `decision_id` PK, `approval_id`, `approver`, `decision`, `comment`, `decided_at` |
| `audit_event` | Append-only log | `event_id` PK, `ts`, `actor` jsonb, `action`, `object_type`, `object_id`, `customer_id`, `reason`, `classification`, `approval` jsonb, `result` jsonb, `prev_hash`, `hash` |
| `workflow` | Plugin registry | `workflow_id` PK, `name`, `version`, `applies_to` jsonb, `spec` jsonb |
| `workflow_run` | An execution | `run_id` PK, `workflow_id`, `customer_id`, `site_id`, `infra_id`, `status`, `findings` jsonb, `started_at`, `ended_at` |
| `workflow_step_run` | Per-step | `step_run_id` PK, `run_id`, `step_id`, `job_id`, `status`, `severity`, `result` jsonb |

## Indexing & partitioning

- `job (customer_id, status, created_at)`, `job (agent_id)`, `job (correlation_id)`.
- `audit_event (customer_id, ts)`, `audit_event (object_type, object_id)`.
- Partition `job` and `audit_event` **by month** (range on `created_at`/`ts`) for retention
  + performance at scale.
- Large `stdout`/`stderr` stored in object storage; only refs + digests in the DB.

## Integrity rules

- `credential_ref` columns store Vault pointers only; a CHECK/trigger can reject values
  that look like secrets.
- `audit_event` has no UPDATE/DELETE grant for app roles (append-only); `hash`/`prev_hash`
  form a tamper-evident chain.
- `enrollment_token.token_hash` only; set `used=true` atomically on redemption.
- FKs cascade-restrict so you cannot orphan jobs/audit by deleting a customer (archive instead).
