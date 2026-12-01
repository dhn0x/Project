# 25 — API Specification (Deliverable 25)

REST + WebSocket. All endpoints under `/api/v1`. Auth: `Authorization: Bearer <session JWT>`
(OIDC-backed). All responses JSON. Every mutating call is RBAC-checked and audited.
Errors: `{ "error": { "code", "message", "details" } }`.

## Auth

| Method | Path | Perm | Body / notes |
|---|---|---|---|
| POST | `/auth/login` | — | OIDC code exchange → session JWT (+ refresh). |
| POST | `/auth/logout` | auth | Revoke session. |
| GET | `/auth/me` | auth | Current user, roles, scopes. |

## Dashboard

| GET | `/dashboard/summary` | `dashboard.view` | Counts: customers, sites, agents, online/offline, active/failed jobs, pending approvals, recent incidents. |

## Customers / Sites

| GET/POST | `/customers` | `dashboard.view` / `customer.manage` | List / create. |
| GET/PATCH/DELETE | `/customers/{id}` | ... | Read / update / archive. |
| GET/POST | `/customers/{id}/sites` | ... | List / create sites. |
| GET/PATCH/DELETE | `/sites/{id}` | ... | Site CRUD. |

## Agents

| GET | `/agents` | `dashboard.view` | List (filter by customer/site/status). |
| GET | `/agents/{id}` | `dashboard.view` | Detail: state, last_seen, version, capabilities, health. |
| POST | `/agents/enroll` | `agent.enroll` | Body `{customer_id, site_id}` → `{token, expires_at}` (shown once). |
| POST | `/agents/{id}/revoke` | `agent.revoke` | Revoke cert + session. |
| POST | `/enroll` | — (token auth) | **Agent-facing.** Body `{token, csr, hostname, os, version, capabilities}` → `{certificate, ca_chain, agent_id, gateway_url}`. |

## Infrastructure

| GET/POST | `/sites/{id}/infrastructure` | `dashboard.view` / `infra.manage` | List / register target. |
| GET/PATCH/DELETE | `/infrastructure/{id}` | ... | CRUD. `credential_ref` only — never a secret. |
| POST | `/infrastructure/{id}/check` | `job.run.readonly` | Quick reachability check. |

## Jobs & Terminal

| POST | `/jobs` | depends on classification | Create a job (tool call). Body: `{tool, target:{infra_id}, args, reason}`. Returns job with `status` (may be `pending_approval`). |
| GET | `/jobs` | `dashboard.view` | List/filter (customer, site, agent, status, correlation_id). |
| GET | `/jobs/{id}` | `dashboard.view` | Full record incl. command, context, target, times, exit code, stdout/stderr refs, approval status. |
| POST | `/jobs/{id}/cancel` | `job.run.*` | Cancel in-flight. |
| WS | `/ws/jobs/{id}` | `dashboard.view` | Stream `job.output` + final `job.result`. |
| WS | `/ws/terminal` | `terminal.use` | Interactive terminal session bound to an agent+target; frames: command → streamed output; each command is a classified, audited job. |

## AI Assistant (Claude)

| POST | `/ai/chat` | `ai.use` | Body `{conversation_id?, message, context:{customer_id?, site_id?, infra_id?}}`. Streams Claude's reasoning + any **proposed** tool calls (which become jobs/approvals). |
| GET | `/ai/conversations/{id}` | `ai.use` | History incl. tool calls and their job results. |

## Workflows

| GET | `/workflows` | `workflow.run` | List available plugins (filter by infra type). |
| POST | `/workflows/{id}/run` | `workflow.run` | Body `{inputs:{infra_id,...}}` → `workflow_run`. |
| GET | `/workflow-runs/{id}` | `dashboard.view` | Run status, per-step results, findings, proposed remediations. |
| WS | `/ws/workflow-runs/{id}` | `dashboard.view` | Live step progress. |

## Approvals

| GET | `/approvals` | `dashboard.view` | List (filter: pending/mine/customer). |
| GET | `/approvals/{id}` | `dashboard.view` | Detail: classification, command, target, reason, requester. |
| POST | `/approvals/{id}/approve` | `approval.approve[.destructive]` | Body `{comment?}`. Dual-control aware. |
| POST | `/approvals/{id}/reject` | `approval.approve` | Body `{comment}`. |

## Audit & Logs

| GET | `/audit` | `audit.view` | Query by actor/object/action/time; paginated; hash-chain verifiable. |
| GET | `/audit/{event_id}` | `audit.view` | Single event. |
| GET | `/logs` | `dashboard.view` | Operational/system logs (non-audit). |

## Users & RBAC

| GET/POST | `/users` | `rbac.manage` | List / create. |
| PATCH/DELETE | `/users/{id}` | `rbac.manage` | Update / deactivate. |
| GET | `/roles` | `rbac.manage` | List roles + permissions. |
| POST | `/users/{id}/roles` | `rbac.manage` | Grant role at scope `{role, scope:{type, id}}`. |
| DELETE | `/users/{id}/roles/{binding}` | `rbac.manage` | Revoke. |

## Settings

| GET/PATCH | `/settings` | `settings.manage` | System config: policy defaults, approval rules, maintenance windows, SIEM export, retention. |

## WebSocket channels (summary)

```
/ws/jobs/{id}            job output + result
/ws/terminal             interactive terminal
/ws/workflow-runs/{id}   workflow step progress
/ws/agents               agent presence/status stream (dashboard live tiles)
/agent                   AGENT-FACING gateway endpoint (mTLS, protocol in docs/07)
```

An OpenAPI 3.1 document is generated from the Go handlers (`master/api`) and served at
`/api/v1/openapi.json`.
