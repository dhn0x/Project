# 23 — Recommended Technology Stack (Deliverable 15-spec, 23)

Each choice is justified against the spec's evaluation list.

## Agent — **Go**

Evaluated: Go vs Rust.

| Criterion | Go | Rust |
|---|---|---|
| Single static cross-platform binary | ✅ trivial (`GOOS`/`GOARCH`) | ✅ (slightly more effort) |
| No runtime/Python on target | ✅ | ✅ |
| SSH/WinRM/WebSocket libs | ✅ mature (`x/crypto/ssh`, `winrm`, `gorilla`/`nhooyr` ws) | ⚠️ good but thinner WinRM |
| Concurrency for many connectors | ✅ goroutines | ✅ async, steeper |
| Team velocity | ✅ simpler | ⚠️ slower to build |
| Memory safety | GC | ✅ best |

**Decision: Go.** Memory safety is good enough with Go's GC and careful handling; the
ecosystem (SSH, WinRM, WebSocket, cross-compile) and development speed win for a lightweight
agent. Rust remains a valid future option for the most security-critical core if needed.

Builds: `scripts/build-agent.sh` produces `agent-windows-amd64.exe`, `agent-linux-amd64`,
`agent-linux-arm64`.

## Master backend — **Go**

Evaluated: Go vs Python/FastAPI vs Node.js.

- The hardest part of this system is the **high-concurrency persistent-connection gateway**
  (thousands–tens of thousands of long-lived WSS/mTLS sockets). Go excels here; Python and
  Node are workable but less efficient and more operationally fiddly at 10k+ connections.
- Using **one language (Go) for agent + gateway + API + workers** reduces cognitive load,
  shares the protocol/types package, and simplifies hiring and builds.
- **Claude integration** uses the Anthropic SDK; a Go HTTP client to the Claude API is
  straightforward, and the orchestrator stays in-process with the policy engine.

**Decision: Go** for gateway, API, orchestrator, policy, workers. (FastAPI was the main
contender for the Claude/orchestration layer on developer-velocity grounds; if the team is
Python-heavy, splitting *only* the orchestrator into FastAPI is a supported variant — the
gateway must stay Go.)

## Communication — **WebSocket Secure (WSS)**

Evaluated: WebSocket vs gRPC vs HTTPS long-polling.

| | WSS | gRPC | Long-poll |
|---|---|---|---|
| Firewall/proxy traversal on 443 | ✅ excellent | ⚠️ needs HTTP/2 end-to-end; some proxies break it | ✅ |
| Full-duplex server push | ✅ | ✅ | ❌ (awkward) |
| Overhead/latency | ✅ low | ✅ low | ❌ higher |
| Simplicity for outbound-only agent | ✅ | ⚠️ | ✅ |

**Decision: WSS over TLS 1.3 + mTLS.** Best fit for agent-initiated, outbound-443,
full-duplex, proxy-friendly connectivity. (gRPC is reserved for internal master↔worker if
ever useful; NATS covers that today.)

## Database — **PostgreSQL**

Evaluated: PostgreSQL (as specified). Relational integrity for customer/site/agent/infra/
jobs/RBAC/audit; `jsonb` for flexible fields; partitioning for `audit`/`job`; replicas for
scale. **Decision: PostgreSQL.**

## Queue — **NATS (JetStream)**

Evaluated: Redis vs NATS.

- **NATS JetStream**: purpose-built messaging, durable streams, consumer groups, subjects
  that map cleanly to `jobs.<customer>.<site>`, clustering/supercluster for 10k+ scale,
  built-in backpressure/replay.
- **Redis**: excellent for **session/presence/cache** (which we do use), but Streams are
  less ergonomic than NATS for this fan-out + durability pattern.

**Decision: NATS JetStream for the job/result bus; Redis for session/presence/cache.**
(Complementary, not either/or.)

## Secret management — **HashiCorp Vault**

Evaluated: Vault vs cloud secret manager vs HSM/KMS. See [15-secrets.md](15-secrets.md).
**Decision: Vault** (dynamic SSH/DB engines + PKI are the differentiators), with cloud
KMS/HSM *under* Vault for auto-unseal/key wrapping, and cloud secret managers as an
acceptable substitute only in single-cloud, static-secret deployments.

## Frontend — **Next.js + React + TypeScript**

Evaluated: React vs Next.js vs TypeScript (all compatible). **Decision: Next.js (App
Router) + React + TypeScript**, Tailwind + a component library, TanStack Query, a WS client
for live job/terminal/agent-status streaming. Next.js gives SSR/RSC for fast, RBAC-aware
data fetching and a production-grade build.

## Summary

```
Agent:        Go
Gateway/API/Orchestrator/Policy/Workers: Go
Transport:    WSS / TLS 1.3 / mTLS
DB:           PostgreSQL
Bus:          NATS JetStream   (+ Redis for session/presence/cache)
Secrets:      HashiCorp Vault  (+ cloud KMS/HSM for unseal)
Frontend:     Next.js + React + TypeScript
AI:           Claude via Anthropic SDK, centralized, tool-gated
Deploy:       Docker + Kubernetes (Helm); systemd/Windows service for agents
Observability: OpenTelemetry → Prometheus/Grafana + logs to the SIEM
```
