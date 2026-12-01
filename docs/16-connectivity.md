# 16 — SSH / WinRM / API Connectivity & Exposed Tools (Deliverables 9 (Claude tools), 16)

The agent is the site's connectivity layer. It reaches internal, non-public systems from
*inside* the network. All target access goes through a fixed set of **named tools** — the
only surface Claude (or an operator) can invoke.

## Connectors

| Connector | Library (Go) | Use |
|---|---|---|
| SSH | `golang.org/x/crypto/ssh` | FortiSOAR, FortiSIEM, Linux servers. Prefer Vault-signed short-lived certs over static keys ([15](15-secrets.md)). |
| WinRM | `github.com/masterzen/winrm` | Windows servers (HTTPS/5986, NTLM/Kerberos). |
| HTTPS/API | `net/http` + per-vendor client | FortiGate, FortiAnalyzer, EDR REST APIs. |
| TCP check | `net.DialTimeout` | Port reachability. |
| DNS | `net.Resolver` | Resolution checks. |
| ICMP | raw socket (where permitted) | Ping/latency. |
| Local | `os/exec` + PowerShell/bash | Commands on the agent host itself. |

Connection pooling + per-target concurrency limits live in
[`agent/internal/connectors`](../agent/internal/connectors).

## Exposed tool catalog (what Claude/operators can call)

Every tool is classified ([12](12-approval-model.md)), RBAC-checked ([13](13-rbac.md)),
and audited ([14](14-audit.md)). Base classification shown; command content can escalate it.

| Tool | Base class | Description |
|---|---|---|
| `agent.get_system_info` | DIAGNOSTIC | OS, uptime, kernel, hostname of a target/agent host. |
| `agent.get_processes` | DIAGNOSTIC | Process list (ps / Get-Process). |
| `agent.get_disk` | DIAGNOSTIC | Disk usage (df -h / Get-PSDrive). |
| `agent.get_network` | DIAGNOSTIC | Interfaces, routes, listening sockets (ss / Get-NetTCPConnection). |
| `agent.check_port` | READ_ONLY | TCP connect check host:port. |
| `agent.check_service` | DIAGNOSTIC | Service status (systemctl status / Get-Service). |
| `agent.collect_logs` | DIAGNOSTIC | Tail/collect a bounded log window (journalctl / Event Log). |
| `agent.execute_command` | *classified per command* | Run a command on the agent host (policy-classified). |
| `agent.ssh_command` | *classified per command* | Run a command on an SSH target. |
| `agent.winrm_command` | *classified per command* | Run a command on a WinRM target. |
| `agent.api_call` | *classified per method* | Call a target REST API (GET→READ_ONLY; mutating→higher). |

> `*classified per command*` means the raw command/method is run through the policy
> engine's allowlist/denylist/regex rules; e.g. `agent.ssh_command "df -h"` → DIAGNOSTIC,
> `agent.ssh_command "rm -rf /var"` → DESTRUCTIVE (and likely denylisted).

### Tool call shape (what the orchestrator sends)

```json
{
  "tool": "agent.ssh_command",
  "target": { "infra_id": "INF-SOAR-01" },
  "args": { "command": "systemctl status fortisoar-postgresql", "timeout_sec": 30 }
}
```

The orchestrator resolves `infra_id` → host/port/credential_ref/agent, classifies, gates,
and dispatches the concrete `job.request` ([07](07-agent-protocol.md)).

## Connectivity examples

```
AGT-ACME-001 (SITE-ACME-DELHI)
 ├── SSH   → FortiSOAR-01  10.10.10.20:22
 ├── SSH   → FortiSIEM-01  10.10.10.30:22
 ├── HTTPS → FortiGate-01  10.10.10.1:443   (/api/v2/...)
 ├── HTTPS → EDR-Console   edr.local:443    (vendor API)
 └── WinRM → WIN-DC-01     10.10.10.50:5986
```

## Safety on the connector path

- Per-target timeouts and output caps (`max_output_bytes`) prevent runaway jobs.
- Host key verification for SSH (pinned known_hosts per target, managed in inventory).
- TLS verification for API/WinRM (no `InsecureSkipVerify` in production; pin CA per target).
- Denylist is enforced on the agent too (defense in depth) — the agent refuses denylisted
  patterns even if a job somehow reaches it.
