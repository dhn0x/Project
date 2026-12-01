# 13 — RBAC Model (Deliverable 13)

## Principals

- **Users** — human operators (SSO/OIDC-backed in production, local accounts for break-glass).
- **Service principals** — the orchestrator, workers (internal, cert/JWT authenticated).
- **Claude** — a constrained principal that can only emit tool requests; it is *never*
  granted roles that let it approve, manage users, or read secrets.

## Model: Role-Based with scope

```
user ──< user_role >── role ──< role_permission >── permission
                         │
                 scope: global | customer | site
```

A `user_role` binding carries a **scope**: a role can be granted globally, for one
customer, or for one site. Permission checks are evaluated as:

```
allow(user, action, object) =
    exists user_role ur, role_permission rp :
        ur.user = user
        AND rp.role = ur.role
        AND rp.permission = action
        AND scope_covers(ur.scope, object)   // global ⊇ customer ⊇ site
```

## Permissions (examples)

| Permission | Guards |
|---|---|
| `dashboard.view` | Dashboard |
| `customer.manage` | Create/edit customers, sites |
| `agent.enroll` | Generate enrollment tokens |
| `agent.revoke` | Revoke agents |
| `infra.manage` | Register/edit infrastructure |
| `job.run.readonly` | Run READ_ONLY/DIAGNOSTIC tools |
| `job.run.lowrisk` | Run LOW_RISK tools |
| `job.propose.highrisk` | Propose HIGH_RISK/DESTRUCTIVE (creates approval) |
| `approval.approve` | Approve HIGH_RISK |
| `approval.approve.destructive` | Approve DESTRUCTIVE (often dual-control) |
| `terminal.use` | Interactive terminal interface |
| `ai.use` | Use the AI Assistant / Claude |
| `workflow.run` | Execute troubleshooting workflows |
| `audit.view` | Read audit log |
| `secret.reference` | Reference (not read) a secret in a target config |
| `rbac.manage` | Manage users/roles |
| `settings.manage` | System settings |

## Built-in roles

| Role | Typical grant | Key permissions |
|---|---|---|
| **Super Admin** | global | all (incl. `rbac.manage`, `settings.manage`) |
| **Customer Admin** | per customer | manage customer's sites/infra/agents, approve up to HIGH_RISK |
| **SOC Operator** | per customer/site | `ai.use`, `workflow.run`, `job.run.readonly`, `job.propose.highrisk`, `terminal.use` |
| **Approver** | per customer | `approval.approve`, `approval.approve.destructive` |
| **Auditor** | global or per customer | `dashboard.view`, `audit.view`, read-only everything |
| **Read-Only** | per site | `dashboard.view`, `job.run.readonly` |

## Enforcement points (defense in depth)

1. **API** — every endpoint checks `allow(user, action, object)` server-side. The GUI
   never grants access the API wouldn't.
2. **Policy Engine** — re-checks RBAC when converting a proposal into a job (so a Claude
   proposal is bounded by the *requesting operator's* permissions, not Claude's).
3. **Approval** — approver must hold the matching `approval.approve[.destructive]` for the
   object's scope, and cannot be the requester (separation of duties).

## Claude's effective authority

Claude acts **on behalf of** the operator who is chatting with it, bounded by the
intersection of (a) that operator's RBAC scope and (b) the fixed set of exposed tools.
Claude can *propose* anything in that set; HIGH_RISK/DESTRUCTIVE still route to human
approval. Claude is never an approver and never a secret reader.
