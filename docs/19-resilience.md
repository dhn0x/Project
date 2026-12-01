# 19 — Failure & Reconnection Handling / Offline Site Behavior (Deliverable 19, 13-spec)

## Connection states

```
         ┌──────────────┐  connect ok   ┌───────────┐
         │ Disconnected │ ────────────► │ Connected │
         └──────▲───────┘               └─────┬─────┘
                │        connection lost       │
                │ backoff expired   ┌──────────▼─────────┐
                └──────────────────►│   Reconnecting     │
                                    └────────────────────┘
```

Tracked on both ends. The GUI shows per-agent state + `last_seen_at`.

## Reconnection (agent side)

- **Heartbeat** every 15s; if 3 missed → treat as lost, move to `Reconnecting`.
- **Exponential backoff with jitter**: `delay = min(60s, base * 2^attempt) ± jitter`,
  `base = 1s`. Prevents thundering herd when the master or a link flaps.
- On reconnect: re-handshake mTLS, `register` again (identity + capabilities + version),
  resume. Certs auto-rotate independently ([08](08-enrollment.md)).
- The gateway recognizes a returning `agent_id`, reconciles session, resumes dispatch.

## Offline site behavior (agent when Master unreachable)

The agent keeps the **site** safe and observable while the control plane is away.

| Behavior | Rule |
|---|---|
| High-risk commands | **Never execute queued HIGH_RISK/DESTRUCTIVE jobs while disconnected.** They stay pending and are re-validated on reconnect (and re-checked against `expires_at`). |
| Stale commands | A job past its `expires_at` is dropped, never run. "Never allow a stale command to execute after an unsafe delay." |
| Local health monitoring | Continues — agent keeps collecting local health (disk, services, cpu/mem) into a ring buffer. |
| Limited local queue | Optional, bounded (size + TTL). Only READ_ONLY/DIAGNOSTIC results and health telemetry are buffered. |
| Telemetry sync | On reconnect, approved/non-sensitive buffered telemetry is synchronized; anything expired is discarded. |
| Audit | Agent keeps a local append-only ring buffer of what it did offline; mirrored up on reconnect. |

### Decision on reconnect for a queued job

```
on reconnect, for each queued job:
   if now > job.expires_at                → drop + audit "expired"
   elif job.classification in {HIGH_RISK, DESTRUCTIVE}
        and (now - job.issued_at) > safe_window     → drop + require re-proposal
   elif job.classification in {HIGH_RISK, DESTRUCTIVE}
        → re-confirm approval still valid with Master before executing
   else (READ_ONLY/DIAGNOSTIC and not expired)      → execute
```

## Master-side failure handling

- **Gateway instance failure** — agents reconnect (LB routes to a healthy gateway); agent
  sessions are recoverable because session state lives in Redis/NATS, not the gateway's
  memory ([20](20-scaling.md)).
- **Worker failure** — jobs are durable in NATS JetStream; another worker picks up. Jobs
  are idempotent-keyed by `job_id`; the agent dedups by `job_id` so a redelivered job
  isn't run twice.
- **DB failover** — Postgres with replica/failover; the gateway degrades gracefully
  (accepts connections, queues registration writes).
- **Claude/orchestrator outage** — agents and the gateway stay up; no infra access is lost,
  only new AI reasoning pauses. In-flight approved jobs still complete.

## Timeouts everywhere

Per-job `timeout_sec`, per-connector dial timeout, per-approval expiry, per-job
`expires_at`, heartbeat miss threshold. No operation can hang indefinitely.
