# 07 — Agent Communication Protocol (Deliverable 7)

## Transport

- **WebSocket Secure (WSS)** over **TLS 1.3**, with **mutual TLS**.
- Single persistent, agent-initiated, full-duplex connection on **TCP/443**.
- Chosen over gRPC (needs HTTP/2 end-to-end, trips some corporate proxies) and HTTPS
  long-polling (no clean server-push, higher latency/overhead). WSS traverses nearly
  every outbound-443 proxy and gives us server-initiated job delivery for free.

Connection lifecycle: `CONNECT (mTLS handshake) → REGISTER → steady state
(heartbeat + jobs + results) → graceful CLOSE or reconnect`.

## Message framing

All frames are JSON (MessagePack is an optional negotiated optimization). Every frame:

```json
{
  "v": 1,                         // protocol version
  "type": "job.request",          // message type (see table)
  "id": "msg-7f3a...",            // ULID, unique per message
  "ts": "2026-10-03T08:15:04Z",   // sender timestamp (UTC)
  "nonce": "b64...",              // replay protection, see below
  "payload": { }                  // type-specific
}
```

### Message types

| Direction | Type | Purpose |
|---|---|---|
| Agent→Master | `register` | Identity + capabilities + version on (re)connect. |
| Master→Agent | `register.ack` | Accept; returns session id, server time, config. |
| Agent→Master | `heartbeat` | Liveness + health metrics (every 15s). |
| Master→Agent | `heartbeat.ack` | Server time; optional clock-skew correction. |
| Master→Agent | `job.request` | A job to execute (command/connector call). |
| Agent→Master | `job.accepted` | Job validated locally, queued/running. |
| Agent→Master | `job.output` | Streaming partial stdout/stderr (optional). |
| Agent→Master | `job.result` | Final structured result (exit code, stdout, stderr, timing). |
| Agent→Master | `job.rejected` | Agent-side refusal (e.g. disconnected + high-risk). |
| Master→Agent | `job.cancel` | Cancel an in-flight job. |
| Master→Agent | `config.update` | Push config (heartbeat interval, allowed connectors). |
| Master→Agent | `cert.rotate` | Deliver a renewed client certificate. |
| Agent→Master | `event` | Unsolicited telemetry (e.g. local health alert). |
| both | `error` | Protocol/semantic error with code. |

## job.request payload

```json
{
  "job_id": "JOB-01J...",
  "issued_by": "orchestrator",
  "correlation_id": "RUN-abc (workflow or chat turn)",
  "target": {
    "infra_id": "INF-SOAR-01",
    "access": "ssh",                 // ssh | winrm | api | local | tcp | dns | icmp
    "host": "10.10.10.20",
    "port": 22
  },
  "credential_ref": "vault:kv/superpower/CUSTOMER-ACME/SITE-DELHI/fortisoar#ssh",
  "operation": {
    "tool": "agent.ssh_command",     // the named tool (see docs/16)
    "command": "systemctl status fortisoar-postgresql",
    "args": {},
    "classification": "DIAGNOSTIC",  // echoed from policy engine
    "timeout_sec": 30
  },
  "constraints": {
    "expires_at": "2026-10-03T08:16:04Z",   // job expiration (replay/stale guard)
    "requires_connected": true,
    "max_output_bytes": 1048576
  },
  "approval": {
    "status": "not_required",        // not_required | approved
    "approval_id": null,
    "approved_by": null
  }
}
```

The agent **re-validates** every job locally before executing:
- `expires_at` not passed (reject stale jobs).
- classification vs. connection state (reject HIGH_RISK/DESTRUCTIVE if not `connected`).
- approval present when the server marked it required.
- target/credential_ref are ones it is allowed to use.

## job.result payload

```json
{
  "job_id": "JOB-01J...",
  "status": "completed",            // completed | failed | timeout | rejected | cancelled
  "started_at": "2026-10-03T08:15:05Z",
  "ended_at":   "2026-10-03T08:15:06Z",
  "exit_code": 0,
  "stdout": "● fortisoar-postgresql.service - ... active (running) ...",
  "stderr": "",
  "truncated": false,
  "target": { "infra_id": "INF-SOAR-01", "host": "10.10.10.20", "access": "ssh" },
  "metrics": { "duration_ms": 842, "bytes_out": 1204 }
}
```

## Security properties

- **mTLS** — both ends present certs; the gateway maps the client cert's
  subject/SAN to an `agent_id` and refuses mismatches.
- **Replay protection** — each frame carries a monotonic `nonce` (per-connection
  counter) + timestamp; the gateway rejects out-of-window or already-seen nonces.
- **Job expiration** — `expires_at` on every job; both gateway and agent drop expired jobs.
- **Binding** — `job_id` is single-use; a result for an unknown/closed job is dropped and audited.
- **Backpressure** — the agent advertises `queue_depth` in heartbeats; the orchestrator
  throttles dispatch per agent.
- **No credentials in the clear at rest** — `credential_ref` is a Vault pointer; the
  secret is fetched just-in-time (see [15-secrets.md](15-secrets.md)).

## Versioning

`v` is the wire version. The gateway supports N and N-1. Agents report `agent_version`
in `register`; the orchestrator can gate features and drive staged upgrades.
