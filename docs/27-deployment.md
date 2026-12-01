# 27 — Deployment: Agent (Windows & Linux) + Master Node (Deliverables 27, 28, 29)

## 28. Linux agent install

Prereqs: a Linux host inside the site with **outbound 443** to the master. No inbound
rules. No Python required (single Go binary).

```bash
# 1. Place the binary
sudo install -m 0755 agent-linux-amd64 /usr/local/bin/superpower-agent

# 2. Create a dedicated unprivileged user + state dir
sudo useradd -r -s /usr/sbin/nologin superpower || true
sudo install -d -o superpower -g superpower -m 0750 /var/lib/superpower /etc/superpower

# 3. First-run enrollment (one-time token from the GUI → Agents → Enroll)
sudo -u superpower-agent enroll \
     --server https://master.example.com \
     --token  <ONE_TIME_TOKEN>
#   → generates keypair, posts CSR, stores cert+key 0600 under /etc/superpower

# 4. Install + start the service
sudo cp deploy/systemd/superpower-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now superpower-agent
sudo systemctl status superpower-agent          # should show active + "connected"
```

See [deploy/systemd/superpower-agent.service](../deploy/systemd/superpower-agent.service).
The agent runs unprivileged; grant only the specific sudo rules its diagnostics need
(documented per deployment), never blanket root.

## 27. Windows agent install

Prereqs: Windows host with **outbound 443**. Single `.exe`; runs as a Windows service.

```powershell
# Run elevated. install-agent.ps1 handles enroll + service registration.
.\deploy\windows\install-agent.ps1 `
    -Server  "https://master.example.com" `
    -Token   "<ONE_TIME_TOKEN>" `
    -InstallDir "C:\Program Files\SuperPower"
# → copies agent.exe, enrolls (DPAPI-protected cert store), registers "SuperPowerAgent" service
Get-Service SuperPowerAgent      # Running
```

See [deploy/windows/install-agent.ps1](../deploy/windows/install-agent.ps1). The cert +
key are protected with **DPAPI** (machine scope) so only the service account can read them.

### Agent upgrade

Staged by version from the GUI: push `config.update`/`cert.rotate`, then a signed binary
URL; the agent verifies the signature, swaps the binary, and restarts the service. Rollout
is cohort-based (canary → percentage → all).

## 29. Master Node deployment

### Dev (single box)

```bash
docker compose -f deploy/docker/docker-compose.yml up -d   # postgres, nats, vault, redis
psql "$DATABASE_URL" -f master/migrations/0001_init.sql
cd master && go run ./...                                   # gateway+api+orchestrator+worker
cd gui && npm install && npm run dev
```

### Production (Kubernetes)

```
Namespace: superpower
├── Deployment: superpower-gateway   (HPA on connections/CPU; Service type=LoadBalancer, TLS passthrough for mTLS)
├── Deployment: superpower-api       (HPA; behind Ingress/LB, TLS terminates here)
├── Deployment: superpower-orchestrator (Claude loop + workflow engine)
├── Deployment: superpower-worker    (HPA on NATS queue depth)
├── Deployment: superpower-gui       (Next.js)
├── StatefulSet: nats            (3-node JetStream cluster)
├── Managed: PostgreSQL          (primary + replica, e.g. RDS/CloudSQL)
├── Managed/StatefulSet: Vault   (HA, KMS auto-unseal)
└── Managed: Redis               (session/presence/cache)
```

- The **gateway** needs the LB to pass TLS through (mTLS client cert must reach the gateway),
  or terminate mTLS at the gateway pods directly. The **api/gui** can sit behind a normal
  TLS-terminating ingress.
- Secrets to the master come from Vault via Kubernetes auth (no secrets in manifests).
- Observability: OpenTelemetry → Prometheus/Grafana; app + audit logs exported to the SIEM.
- See [deploy/k8s/README.md](../deploy/k8s/README.md) for the Helm chart layout.

### Hardening checklist (prod)

```
[ ] TLS 1.3 only, modern cipher suites, HSTS on GUI/API
[ ] Gateway LB passes/terminates mTLS; client-cert → agent_id mapping enforced
[ ] Vault sealed, KMS auto-unseal, least-privilege AppRole per service
[ ] Postgres: TLS, no public exposure, audit_event INSERT/SELECT-only app grant
[ ] NATS: TLS + auth, per-service subjects
[ ] Network policies: gateway reachable from internet:443; everything else private
[ ] Audit export to SIEM configured and verified
[ ] Backups: Postgres PITR, Vault snapshots
[ ] Binary signing keys in HSM/KMS; SBOM published
```
