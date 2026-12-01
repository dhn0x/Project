# 20 — Scaling Architecture (Deliverable 16-spec, 20)

Target range: **10 → 100 → 1,000 → 10,000+ agents.** The design keeps the Agent Gateway
stateless-at-the-edge so it scales horizontally, with shared state in Redis/NATS/Postgres.

## Topology

```
                         Load Balancer (L4/TLS passthrough for mTLS)
                                   │
          ┌────────────────────────┼────────────────────────┐
          │                        │                        │
     ┌────▼─────┐            ┌─────▼────┐             ┌─────▼────┐
     │Gateway-01│            │Gateway-02│             │Gateway-03│   (N, autoscaled)
     └────┬─────┘            └─────┬────┘             └─────┬────┘
          └────────────────────────┼────────────────────────┘
                                   │  publish job / consume results
                              ┌────▼─────┐
                              │   NATS    │  (JetStream: durable job + result streams)
                              └────┬─────┘
                ┌──────────────────┼──────────────────┐
           ┌────▼────┐        ┌────▼────┐         ┌────▼────┐
           │ Worker  │        │ Worker  │   ...   │ Worker  │  (autoscaled consumers)
           └────┬────┘        └────┬────┘         └────┬────┘
                └──────────────────┼──────────────────┘
                   ┌───────────────┼───────────────┐
              ┌────▼────┐     ┌────▼────┐      ┌────▼────┐
              │Postgres │     │  Redis  │      │  Vault  │
              │(primary │     │(session/│      │(secrets)│
              │ +replica)│    │ presence)│     └─────────┘
              └─────────┘     └─────────┘
```

## Why each piece scales

| Component | Scaling strategy |
|---|---|
| **Agent Gateway** | Stateless w.r.t. business logic. Holds live WSS sockets only. Add instances behind the LB; each handles ~10–50k connections (Go, epoll). Agent↔gateway affinity is not required because routing goes through NATS. |
| **Session/presence** | An agent's "which gateway am I on" + last-seen lives in **Redis**. Any gateway can look up where an agent is connected to deliver a job; results flow back via NATS regardless of origin gateway. |
| **Job bus** | **NATS JetStream** — durable, partitioned subjects (`jobs.<customer>.<site>`), consumer groups for workers. Backpressure + replay built in. |
| **Workers** | Stateless consumers; autoscale on queue depth. Idempotent by `job_id`. |
| **Postgres** | Primary + read replicas; inventory/jobs/audit. Hot job table kept small (output offloaded to object store). Partition `audit_event` and `job` by month. |
| **Claude/orchestrator** | Stateless API workers; scale on request rate. Reasoning context is per-run, cached. |
| **GUI/API** | Stateless Next.js/API pods behind the LB. |

## Session recovery if a gateway fails

```
Gateway-02 dies
   → its agents' sockets drop
   → agents (exponential backoff) reconnect → LB → Gateway-01/03
   → new gateway re-registers the agent, updates Redis presence (agent → new gateway)
   → NATS redelivers any unacked jobs; workers continue
   → no job lost (JetStream durability), no duplicate exec (agent dedups by job_id)
```

## Capacity guideposts

| Scale | Gateways | Workers | Notes |
|---|---|---|---|
| 10 | 1 | 1 | single node / docker-compose fine |
| 100 | 2 (HA) | 2–3 | add Redis + managed Postgres |
| 1,000 | 3–5 | 5–10 | NATS cluster (3), Postgres replica |
| 10,000+ | autoscale 10+ | autoscale 20+ | NATS supercluster, Postgres partitioning, regional gateways near customers, object-store audit offload |

## Multi-region / data residency

Gateways can be placed per-geography (agents dial the nearest). The control plane
(orchestrator/DB) can be regionalized per data-residency requirement, with customers
pinned to a region. Audit export goes to the customer's own SIEM for residency.
