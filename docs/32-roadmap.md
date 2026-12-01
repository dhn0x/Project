# 32 — Development Roadmap (Deliverable 32)

Phased, each phase shippable and demonstrable. Durations are rough engineering estimates
for a small team (2–4 engineers).

## Phase 0 — Foundations (2–3 wks)
- Repo, CI, lint, build pipeline for Go (agent+master) and Next.js (gui).
- `shared/protocol.go` wire types; Postgres migrations; docker-compose dev stack.
- PKI/CA bootstrap (`pki/`, `scripts/init-ca.sh`).
- **Exit:** `go build` all; DB migrates; CA issues a test cert.

## Phase 1 — Secure connectivity MVP (3–4 wks)
- Agent: WSS/mTLS client, framing, heartbeat, reconnect (backoff+jitter), register.
- Master: gateway (accept mTLS, map cert→agent), enrollment endpoint + one-time tokens.
- GUI: login (OIDC), Dashboard tiles, Agents list with live status/last-seen.
- **Exit:** enroll an agent on Windows + Linux; it connects, heartbeats, survives a restart
  and a master restart (reconnects).

## Phase 2 — Jobs, execution, audit (3–4 wks)
- Agent: local executor (bash/powershell), SSH connector, structured results, job re-validation.
- Master: orchestrator + NATS job/result bus, worker, Vault JIT secret resolution.
- Policy engine v1 (classification + denylist); audit (append-only, hash-chained).
- GUI: Infrastructure inventory CRUD, Jobs list/detail, basic Terminal.
- **Exit:** run a DIAGNOSTIC `systemctl status` against a real FortiSOAR via SSH, audited end-to-end.

## Phase 3 — Approvals & RBAC (2–3 wks)
- Policy engine v2: HIGH_RISK/DESTRUCTIVE gating, approval objects, dual-control, expiry.
- RBAC: roles/permissions/scoped grants; enforcement at API + policy + approval.
- GUI: Approvals screen, Users & RBAC.
- **Exit:** a destructive action is blocked, routed to approval, approved by a second user, executed, audited.

## Phase 4 — Claude integration (3–4 wks)
- Claude tool layer (fixed catalog), orchestrator reasoning loop, AI Assistant GUI.
- Prompt-injection safeguards; every Claude proposal re-enters policy/approval.
- **Exit:** the FortiSOAR playbook-failure example ([30](30-e2e-examples.md)) runs from a chat prompt.

## Phase 5 — Workflow engine & plugins (3–4 wks)
- YAML plugin loader, step/assert/remediation execution, findings report.
- Ship the initial workflow library (FortiSOAR/FortiSIEM/Windows/Linux/network/db/cert).
- GUI: Troubleshooting screen, workflow runs with live progress.
- **Exit:** one-click FortiSOAR Health Check produces findings + gated remediations.

## Phase 6 — Connectivity breadth (2–3 wks)
- WinRM connector, API connector (FortiGate/FortiAnalyzer/EDR clients), TCP/DNS/ICMP checks.
- Dynamic Vault SSH (signed certs) + DB creds.
- **Exit:** Windows via WinRM and FortiGate via API both operable + audited.

## Phase 7 — Scale & resilience hardening (3–4 wks)
- Multiple gateways + Redis presence; NATS cluster; session recovery on gateway loss.
- Offline-site behavior (bounded queue, stale-job rejection, telemetry sync).
- Cert auto-rotation; agent staged upgrades.
- Load test to 1,000+ simulated agents.
- **Exit:** kill a gateway under load → agents reconnect, no job lost/duplicated.

## Phase 8 — Production readiness (3–4 wks)
- K8s/Helm, Vault HA + KMS unseal, Postgres HA + partitioning, object-store output offload.
- Full observability (OTel/Prometheus/Grafana), audit export to SIEM.
- Security review / pen test against [21-threat-model.md](21-threat-model.md); SBOM, binary signing.
- Runbooks, DR/backup, docs.
- **Exit:** externally reviewed, HA deployment with DR tested.

## Beyond v1
- Multi-region gateways + data residency.
- More workflow plugins; community/partner plugin SDK.
- Scheduled/proactive health runs and anomaly alerting.
- Agent self-update fleet campaigns; fine-grained per-command allowlist UI.
- Scale validation to 10,000+ agents (NATS supercluster, regional control planes).

## Milestone view

```
M1 (Phases 0–1): Agents connect securely.                 ~7 wks
M2 (Phases 2–3): Audited, approved execution + RBAC.      ~+6 wks
M3 (Phases 4–5): Claude + workflows (the product's edge). ~+7 wks
M4 (Phases 6–8): Breadth, scale, production hardening.    ~+9 wks
```
