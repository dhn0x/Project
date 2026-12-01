# 24 — Project Directory Structure (Deliverable 24)

```
superpower/
├── README.md                       # overview, deliverable index, quickstart
├── docs/                           # the 32 deliverables (this folder)
│
├── agent/                          # Go endpoint agent — one static binary
│   ├── go.mod
│   ├── cmd/agent/
│   │   └── main.go                 # entrypoint: flags, enroll-or-connect, run loop
│   └── internal/
│       ├── transport/              # WSS/mTLS client, framing, heartbeat, reconnect
│       │   ├── client.go
│       │   └── frames.go
│       ├── executor/               # local command execution (bash/powershell), classify guard
│       │   └── executor.go
│       ├── connectors/             # ssh / winrm / api / tcp / dns / icmp
│       │   ├── ssh.go
│       │   ├── winrm.go
│       │   └── api.go
│       ├── enroll/                 # one-time token → CSR → cert
│       │   └── enroll.go
│       ├── health/                 # local health monitor, metrics for heartbeat
│       │   └── health.go
│       └── queue/                  # bounded offline queue + ring-buffer audit
│           └── queue.go
│
├── master/                         # Go master node
│   ├── go.mod
│   ├── gateway/                    # WSS/mTLS agent gateway (horizontally scalable)
│   │   └── gateway.go
│   ├── api/                        # REST/WS API for the GUI
│   │   └── server.go
│   ├── orchestrator/               # job orchestration + workflow engine + Claude loop
│   │   ├── orchestrator.go
│   │   └── workflow.go
│   ├── policy/                     # classification + approval decision engine
│   │   └── policy.go
│   ├── claude/                     # Claude tool definitions + reasoning integration
│   │   └── tools.go
│   ├── worker/                     # NATS consumers that dispatch jobs + resolve secrets
│   │   └── worker.go
│   ├── shared/                     # protocol types shared with the agent
│   │   └── protocol.go
│   └── migrations/                 # PostgreSQL schema
│       └── 0001_init.sql
│
├── gui/                            # Next.js master control web GUI
│   ├── package.json
│   ├── app/                        # App Router pages (dashboard, agents, jobs, ...)
│   │   ├── layout.tsx
│   │   └── page.tsx
│   ├── components/                 # UI components (StatCard, AgentTable, Terminal, ...)
│   └── lib/                        # api client, ws client, rbac helpers
│
├── workflows/                      # troubleshooting workflow plugins (YAML)
│   ├── fortisoar_health_check.yaml
│   ├── fortisiem_log_ingestion.yaml
│   └── ...
│
├── deploy/
│   ├── docker/                     # docker-compose for dev (pg, nats, vault, redis)
│   │   └── docker-compose.yml
│   ├── systemd/                    # Linux agent service unit
│   │   └── superpower-agent.service
│   ├── windows/                    # Windows agent service install
│   │   └── install-agent.ps1
│   └── k8s/                        # Helm/manifests for the master
│       └── README.md
│
├── pki/                            # CA material + openssl config (never commit real keys)
│   └── README.md
│
└── scripts/                        # build + ops
    ├── build-agent.sh
    ├── init-ca.sh
    └── enroll-agent.sh
```

Conventions:
- `shared/protocol.go` is the single source of truth for wire types, imported by both
  agent and master (via a small shared module or copied package) to prevent drift.
- `internal/` packages are not importable outside their module (Go enforces).
- Workflows are data (`workflows/*.yaml`) loaded at runtime; code plugins live in
  `orchestrator/` behind the `Workflow` interface.
