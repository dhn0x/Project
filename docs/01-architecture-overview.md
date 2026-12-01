# 01 — Architecture Overview (Deliverables 1–6)

## 1. Core architecture

SuperPower is a hub-and-spoke system. The **Master Node** is the hub (single logical
control plane, horizontally scalable). Each customer site runs one or more **Agents**
(the spokes). Claude lives only on the hub.

```
                         ┌─────────────────────────────┐
                         │        MASTER NODE          │
                         │  Web GUI (Next.js)          │
                         │  Claude Orchestrator        │
                         │  API Server (REST/WS)       │
                         │  Agent Gateway (WSS/mTLS)   │
                         │  Job Orchestrator           │
                         │  Policy Engine              │
                         │  Auth / RBAC                │
                         │  Audit System               │
                         │  Postgres · NATS · Vault    │
                         └──────────────┬──────────────┘
                                        │  HTTPS / WSS, TLS 1.3, mTLS
                                        │  (agent-initiated, outbound 443)
                ┌───────────────────────┼───────────────────────┐
         ┌──────▼──────┐         ┌──────▼──────┐         ┌──────▼──────┐
         │   SITE A    │         │   SITE B    │         │   SITE C    │
         │   Agent     │         │   Agent     │         │   Agent     │
         └──────┬──────┘         └──────┬──────┘         └──────┬──────┘
          SSH/WinRM/API           SSH/WinRM/API           SSH/WinRM/API
         SIEM·Win·SOAR           SIEM·Win·SOAR           SIEM·Win·SOAR
```

**Separation of duties:**
- The Agent is the only component that can touch customer infrastructure. It holds
  *connectivity + execution*, not intelligence.
- Claude is the only component that *reasons about what to do*. It holds *intelligence*,
  not credentials or connectivity.
- The Master Node mediates: every Claude intent becomes a job, every job passes the
  Policy Engine, every result is audited.

**Trust boundaries** (detailed in [21-threat-model.md](21-threat-model.md)):
1. Customer network ↔ Agent (agent is a trusted resident of the site).
2. Agent ↔ Master Gateway (mTLS, mutually authenticated).
3. Claude ↔ Master API (Claude is an untrusted actor behind the policy engine).
4. Operator ↔ Web GUI (RBAC + session auth).

## 2. Agent connectivity model

**Rule: the Master never initiates a connection into a customer network.** The agent
always dials out.

```
Customer Network
      │  outbound TCP/443  (WSS, TLS 1.3, mTLS)
      ▼
Master Agent Gateway
```

The only firewall rule a customer needs:

```
ALLOW  src=<agent host>  dst=<master gateway>  proto=TCP  port=443  dir=OUTBOUND
```

No inbound rules. No public SSH. The agent reaches internal, non-publicly-exposed
systems *from inside* the site.

The persistent connection provides, continuously:

| Capability | Mechanism |
|---|---|
| Heartbeat | Agent sends `heartbeat` frame every 15s; gateway tracks `last_seen`. |
| Reconnect | Automatic, with exponential backoff + jitter (1s → 60s cap). |
| Connection state | `connected` / `reconnecting` / `disconnected` tracked both sides. |
| Last-seen | Persisted per agent in Postgres; surfaced in GUI. |
| Registration | First connect after enrollment registers identity + capabilities. |
| Cert auth | mTLS client cert issued at enrollment identifies the agent. |
| Agent identity | `agent_id`, `site_id`, `customer_id`, hostname, OS. |
| Health monitoring | RTT, queue depth, resource usage reported in heartbeat. |
| Version reporting | `agent_version` on connect; drives upgrade campaigns. |
| Capability reporting | Declares supported connectors (SSH/WinRM/API) + platform tools. |

Protocol framing and message types: [07-agent-protocol.md](07-agent-protocol.md).
Reconnection/offline behavior: [19-resilience.md](19-resilience.md).

## 3. Agent registration & enrollment

Each agent has a unique identity:

```json
{
  "agent_id":    "AGT-ACME-001",
  "site_id":     "SITE-ACME-DELHI",
  "customer_id": "CUSTOMER-ACME",
  "hostname":    "SOC-LINUX-01",
  "os":          "Linux",
  "agent_version": "1.0.0",
  "capabilities": ["ssh", "winrm", "api", "tcp_check", "dns", "icmp", "bash", "systemd"]
}
```

Enrollment is a one-time-token → certificate exchange (full detail in
[08-enrollment.md](08-enrollment.md)):

```
Master GUI ──generate──► one-time enrollment token (scoped to customer/site, expiring)
Admin installs agent ──► agent presents token over TLS
Master validates ──────► issues short-lived agent client certificate (mTLS)
Agent ─────────────────► persistent mTLS connection using the cert
```

Enrollment tokens are **single-use, expiring, scoped to a customer+site, and never
stored in plaintext after use** (stored as Argon2id hashes; cleared on redemption).

## 4. Agent responsibilities

The agent is deliberately small. **It does not contain Claude, LLM logic, or
decision-making.** It:

**Executes locally** (on its own host):
- Windows: PowerShell, CMD, Windows services, Event Logs, WinRM (local/remote), network diagnostics.
- Linux: Bash, systemd, journalctl, process/service inspection, network diagnostics.

**Connects to infrastructure inside its site:**
```
Agent
 ├── SSH   → FortiSOAR, FortiSIEM, Linux servers
 ├── WinRM → Windows servers
 ├── HTTPS → FortiGate API, EDR API, FortiAnalyzer API
 └── checks→ TCP connect, DNS resolve, ICMP (where permitted)
```

**Returns structured results** to the Master (never free-form shell dumps only —
every result carries exit code, stdout, stderr, timing, and target metadata).

What the agent must **not** do: originate its own commands, cache long-lived target
credentials in plaintext, or execute high-risk jobs while disconnected. See
[19-resilience.md](19-resilience.md).

## 5. Master Control Web GUI

Primary navigation:

```
Dashboard · Customers · Sites · Agents · Infrastructure · AI Assistant ·
Jobs · Terminal · Troubleshooting · Approvals · Logs · Audit · Users & RBAC · Settings
```

**Dashboard tiles:** Total Customers, Total Sites, Total Agents, Online Agents,
Offline Agents, Active Jobs, Failed Jobs, Pending Approvals, Recent Incidents.

GUI architecture: Next.js (App Router) + React + TypeScript, server components for
data fetching, a WebSocket channel to the API for live job/terminal/agent-status
streaming, TanStack Query for cache, Tailwind + a component library for the enterprise
look. RBAC is enforced server-side (GUI only hides what the API would also refuse).
Details and screen-by-screen spec: [25-api-spec.md](25-api-spec.md) + the `gui/` scaffold.

## 6. Customer / Site / Agent hierarchy

```
Customer
  ├── Site
  │    ├── Agent
  │    ├── Agent
  │    └── Infrastructure (targets reachable via the site's agents)
  └── Site
       ├── Agent
       └── Infrastructure
```

Worked example:

```
ACME  (customer_id = CUSTOMER-ACME)
 ├── Delhi  (site_id = SITE-ACME-DELHI)
 │    ├── Agent-001   (AGT-ACME-001)
 │    ├── Agent-002   (AGT-ACME-002)
 │    ├── FortiSIEM   (infra, SSH via AGT-ACME-001)
 │    └── FortiSOAR   (infra, SSH via AGT-ACME-001)
 └── Noida  (site_id = SITE-ACME-NOIDA)
      ├── Agent-003   (AGT-ACME-003)
      └── FortiGate   (infra, HTTPS/API via AGT-ACME-003)
```

Every object (customer, site, agent, infra, job, approval, audit event) is scoped to a
customer, which is the top-level tenancy boundary for RBAC and data isolation. The
relational model is in [09-data-model.md](09-data-model.md) and
[26-database-schema.md](26-database-schema.md).
