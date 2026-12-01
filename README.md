# SuperPower — AI-assisted remote operations platform (Agent + Master Control)

A centralized, AI-assisted technical operations platform with distributed site agents.

SuperPower lets an operations team remotely troubleshoot and operate enterprise
security infrastructure (FortiSIEM, FortiSOAR, FortiGate, FortiAnalyzer, EDR,
Windows/Linux servers, databases, network services) across many customer sites —
**without ever opening an inbound firewall port into a customer network**.

- A lightweight **Endpoint Agent** runs inside each customer site and dials *out* to the Master.
- A central **Master Node** holds the API, orchestration, policy engine, RBAC, audit, and the Claude integration.
- A **Master Control Web GUI** is the operator cockpit.
- **Claude** reasons centrally and can only act through policy-gated tools — it never holds credentials or shell access.

```
   Customer Network                         Master Node (your cloud/DC)
  ┌─────────────────┐                      ┌───────────────────────────┐
  │  SuperPower Agent   │   outbound 443       │  Agent Gateway (WSS/mTLS) │
  │  SSH │ WinRM │API│ ───── TLS 1.3 ─────► │  API · Orchestrator       │
  │  to local infra │   mTLS, persistent   │  Policy Engine · RBAC     │
  └─────────────────┘                      │  Audit · Claude · Web GUI │
                                           └───────────────────────────┘
```

## Why this shape

| Concern | Decision |
|---|---|
| Firewall posture | Agent dials out on TCP/443 only. No inbound rules into customer networks. No public SSH. |
| Transport | WebSocket Secure (WSS) over TLS 1.3 with mutual TLS. Chosen over gRPC/long-poll for clean 443/proxy traversal + full-duplex. |
| Agent language | **Go** — single static binary, cross-compiles to Windows/Linux, strong SSH/WinRM/concurrency ecosystem, no Python on target. |
| Gateway + API | **Go** — one language for the high-concurrency connection layer and the API. |
| Claude integration | Anthropic SDK inside the Orchestrator; Claude gets **tools**, never secrets. |
| Database | **PostgreSQL** — relational inventory, jobs, audit, RBAC. |
| Queue / bus | **NATS (JetStream)** — gateway↔worker fan-out, durable job streams, horizontal scale. |
| Secrets | **HashiCorp Vault** — dynamic/leased credentials, never stored in prompts or jobs. |
| Frontend | **Next.js + React + TypeScript**. |

Full rationale: [docs/23-technology-stack.md](docs/23-technology-stack.md).

## Repository layout

```
superpower/
├── agent/            Go endpoint agent (cross-platform binary)
│   ├── cmd/agent/    main entrypoint
│   └── internal/     transport · executor · connectors · enroll · health · queue
├── master/           Go master node
│   ├── gateway/      WSS/mTLS agent gateway (horizontally scalable)
│   ├── api/          REST/GraphQL API for the GUI
│   ├── orchestrator/ job orchestration + Claude integration
│   ├── policy/       command classification + approval engine
│   ├── worker/       job executors consuming from NATS
│   ├── claude/       Claude tool definitions + reasoning loop
│   └── migrations/   PostgreSQL schema
├── gui/              Next.js master control web GUI
├── workflows/        troubleshooting workflow plugins (YAML/Go)
├── deploy/           docker · systemd · windows · k8s
├── pki/              CA + enrollment tooling
├── scripts/          build / install / ops scripts
└── docs/             the 32 deliverables
```

## The 32 deliverables

| # | Deliverable | Document |
|---|---|---|
| 1–6 | Core, network, agent, master, GUI, Claude architecture | [docs/01-architecture-overview.md](docs/01-architecture-overview.md) |
| 7 | Agent communication protocol | [docs/07-agent-protocol.md](docs/07-agent-protocol.md) |
| 8 | mTLS enrollment process | [docs/08-enrollment.md](docs/08-enrollment.md) |
| 9–11 | Data model: customer/site/agent, inventory, jobs | [docs/09-data-model.md](docs/09-data-model.md) |
| 12 | Command approval model | [docs/12-approval-model.md](docs/12-approval-model.md) |
| 13 | RBAC model | [docs/13-rbac.md](docs/13-rbac.md) |
| 14 | Audit model | [docs/14-audit.md](docs/14-audit.md) |
| 15 | Secret management design | [docs/15-secrets.md](docs/15-secrets.md) |
| 16 | SSH/WinRM/API connectivity | [docs/16-connectivity.md](docs/16-connectivity.md) |
| 17–18 | Workflow engine + plugin architecture | [docs/17-workflow-engine.md](docs/17-workflow-engine.md) |
| 19 | Failure / reconnection handling | [docs/19-resilience.md](docs/19-resilience.md) |
| 20 | Scaling architecture | [docs/20-scaling.md](docs/20-scaling.md) |
| 21–22 | Threat model + security controls | [docs/21-threat-model.md](docs/21-threat-model.md) |
| 23 | Recommended technology stack | [docs/23-technology-stack.md](docs/23-technology-stack.md) |
| 24 | Project directory structure | this README + [docs/24-directory-structure.md](docs/24-directory-structure.md) |
| 25 | API specification | [docs/25-api-spec.md](docs/25-api-spec.md) |
| 26 | Database schema | [docs/26-database-schema.md](docs/26-database-schema.md) · [master/migrations](master/migrations) |
| 27–29 | Agent install (Win/Linux) + Master deploy | [docs/27-deployment.md](docs/27-deployment.md) |
| 30–31 | End-to-end FortiSIEM + FortiSOAR examples | [docs/30-e2e-examples.md](docs/30-e2e-examples.md) |
| 32 | Development roadmap | [docs/32-roadmap.md](docs/32-roadmap.md) |

| 33 | Code signing & AV reputation (not flagged) | [docs/33-code-signing-and-av.md](docs/33-code-signing-and-av.md) |
| 34 | Install & uninstall codes | [docs/34-install-uninstall-codes.md](docs/34-install-uninstall-codes.md) |

## The SuperPower Agent (working binary)

The site agent is **SuperPower Agent** — a single signed Go binary (like a CrowdStrike
Falcon sensor): it dials out on 443, and the Master runs commands through it on the host
and on in-site targets (SSH/WinRM/API), **RTR-style**. It has two CLI faces:

- **Local management CLI** (`superpower-agent enroll | run | status | diagnose | uninstall | version`).
- **Remote command channel** — Master-dispatched, policy-gated commands that run here.

**Join requires an INSTALL CODE and removal requires an UNINSTALL CODE**, both minted in
the Master GUI (single-use, scoped, expiring) — see [docs/34](docs/34-install-uninstall-codes.md).
AV/Defender reputation (code signing + Microsoft submission, no evasion) — see
[docs/33](docs/33-code-signing-and-av.md).

## Build the agent

```bash
bash scripts/build-agent.sh 1.0.0
# → dist/superpower-agent-windows-amd64.exe  (+ superpower-agent.exe)
#   dist/superpower-agent-linux-amd64, dist/superpower-agent-linux-arm64, dist/SHA256SUMS.txt
# Embeds Windows version info + manifest; signs the .exe if SIGNTOOL/CERT_THUMBPRINT are set.
```

## Quick start (local end-to-end — verified working)

```bash
# 1. Dev CA (issues the mTLS certs)
bash scripts/init-ca.sh

# 2. Build agent + master
bash scripts/build-agent.sh 1.0.0
go build -o dist/master.exe ./master/cmd/master

# 3. Start the master (console + API :9443, agents :443). On first start it creates the
#    operator 'admin' and writes its password to data/initial-admin-password.txt.
./dist/master.exe --gateway-url "wss://localhost:8443/agent" --gui-origin http://localhost:3000

# 4. Log in, then mint an INSTALL CODE (what the GUI's Agents → Enroll does).
#    Every operator API call needs the session token; agent/installer routes do not.
TOKEN=$(curl -s -X POST http://localhost:8080/api/v1/auth/login -H "Content-Type: application/json" \
     -d '{"username":"admin","password":"<PASSWORD>"}' | sed -E 's/.*"token":"([^"]+)".*/\1/')
curl -s -X POST http://localhost:8080/api/v1/agents/enroll \
     -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
     -d '{"customer_id":"CUSTOMER-ACME","site_id":"SITE-ACME-DELHI"}'

# 5. Enroll the agent with that code → it receives an mTLS certificate
dist/superpower-agent.exe enroll --server http://localhost:8080 --code <CODE>
dist/superpower-agent.exe status

# 6. Decommission: mint an UNINSTALL CODE, then authorize removal
curl -s -X POST http://localhost:8080/api/v1/agents/AGT-ACME-001/uninstall-code -H "Authorization: Bearer $TOKEN"
dist/superpower-agent.exe uninstall --code <UNINSTALL_CODE> --remove-state
```

GUI: `cd gui && npm install && npm run dev` for development; the master serves the
built console from `gui/out` (`cd gui && npm run build`).

## Running the master (production, SuperPower office PC)

The live master is `dist\master.exe` in `C:\superpower`, started by
**`start-master.cmd`** (all live settings are in that file). The console's **Guide → Server**
page has the same notes for operators.

| Task | How |
|---|---|
| Start | Double-click `start-master.cmd`. **Keep the window open** — closing it stops the server. Agents reconnect on their own within a minute. |
| Check | `curl.exe -k https://localhost/healthz` → `{"ok":true}`; console `https://192.168.1.100:9443` (LAN/VPN only) |
| Stop | Close the window / Ctrl+C, or `Stop-Process -Name master` |
| Start on boot (optional, admin) | `schtasks /Create /TN "SuperPower master" /TR "C:\superpower\start-master.cmd" /SC ONSTART /RU SYSTEM /RL HIGHEST` |
| Logs | `data\logs\master.log` (appends, rotates at 20 MB; also on the Logs page) |

Update the master:

```bat
cd C:\superpower
go build -o dist\master.new.exe ./master/cmd/master
copy /Y dist\master.exe dist\master.exe.bak
cd gui && npm run build && cd ..          &rem only when the GUI changed
rem stop the master, then:
move /Y dist\master.new.exe dist\master.exe
start-master.cmd
```

Roll back: stop, copy `dist\master.exe.bak` over `dist\master.exe`, start. Agents are updated
from the console (Agents → Update) or `superpower update --all` (asks for the approval password).

Ports:

| Port | Purpose | Exposure |
|---|---|---|
| 443 | Agent gateway (mTLS WSS + `/agent/link` secure link), enroll, installers, short links `/i/<code>`, `/download/`, `/cli/setup.*` | Internet (FortiGate VIP → this PC) |
| 9443 | Console + full API (browser, `superpower` CLI, Claude MCP) | Office LAN / VPN only |
| 8443 | Legacy gateway for agents enrolled before the move to 443 | Internet until no such agents remain |
| 8080 | Legacy plain-HTTP install routes | LAN only |

`start-master.cmd` flags: `--public-url`/`--gateway-url` (`superpower.example.com`),
`--tls-hosts` (extra names/IPs on the SuperPower cert), `--gui-cert`/`--gui-key` (`*.example.com`
for the console), `--link-host`/`--link-cert`/`--link-key` (SSL-inspection-proof secure link),
`--link-cert-names` (names on 443 that present the public cert — **one-domain step 2** changes it
to `superpower.example.com` once all agents run 1.8.2), `--link-privacy encrypted`.
Run `dist\master.exe -h` for all flags.

Files to back up and protect:

| Path | Contents |
|---|---|
| `data\` | users, login sessions, agents, orgs, audit (`audit\audit-YYYY-MM.jsonl`), recordings (90 days), shell transcripts, short install links |
| `pki\out\` | SuperPower CA + link signing key — **secret** |
| `pki\public\` | `*.example.com` certificate + key — renew before it expires, replace files, restart |
| `dist\` | master, agent and `superpower` CLI builds served to hosts, `SHA256SUMS.txt`, `VERSION` |

Passwords (on the master PC only):

- First start writes the `admin` password to `data\initial-admin-password.txt` — sign in,
  change it, delete the file.
- `dist\master.exe new-approval-password <user>` — new random approval password written to
  `data\approval-password-<user>.txt` (read it, store it, delete the file).
- `dist\master.exe reset-approval-password <user>` — clears it (the user sets a new one on
  Account & passwords).

### Operator authentication

- Operator accounts live in `data/users.json` (bcrypt), roles **admin** / **operator**.
  Logins last 7 days and survive restarts (`data/auth-sessions.json`, token hashes only);
  Audit → Who is connected lists them with IP/device and can sign one out.
- **Approval password** (separate from the login password) is required for sensitive
  actions: remove/restore/update/decommission agents, install/uninstall codes, deleting
  orgs/groups, pause, tamper settings, signing users out. Browser: one confirmation lasts
  5 minutes; `superpower` CLI: asked for every action; Claude/MCP: always refused.
- Public routes (no login): `/healthz`, `/api/v1/auth/login`, agent enrollment
  (`/api/v1/enroll`, install code), uninstall authorization (uninstall code),
  `/install/{token}` and `/i/{code}` (org token), `/download/`, `/installers/`, `/cli/setup.*`.
- 5 failed logins from one IP lock that IP out for 15 minutes; 20 unknown `/i/` codes
  from one IP → blocked for 10 minutes.
- Every API change, login, command, shell and desktop session is in the audit log with
  user, IP and client/device (Audit page).

Full platform dependencies (Postgres/NATS/Vault) for the production master:
`docker compose -f deploy/docker/docker-compose.yml up -d` and
`psql "$DATABASE_URL" -f master/migrations/0001_init.sql`.

## Status

The **agent is a working, buildable production binary** (enroll/run/status/diagnose/
uninstall), and the **install-code / uninstall-code flow is implemented and verified
end-to-end** against an MVP master (in-memory store + dev CA). The production master
(Postgres, Vault, NATS, full gateway dispatch, OIDC/RBAC) follows the phased build in
[docs/32-roadmap.md](docs/32-roadmap.md). Windows binaries must be **code-signed** for a
clean Defender/SmartScreen run — [docs/33](docs/33-code-signing-and-av.md).

Security posture, do's and don'ts, and the threat model are mandatory reading before
any production deployment: [docs/21-threat-model.md](docs/21-threat-model.md).
