# Kubernetes / Helm deployment (Master Node)

Production topology — see [docs/20-scaling.md](../../docs/20-scaling.md) and
[docs/27-deployment.md](../../docs/27-deployment.md).

## Chart layout (to build)

```
charts/superpower/
├── Chart.yaml
├── values.yaml                 # replicas, image tags, resource requests, HPA targets
└── templates/
    ├── gateway-deploy.yaml     # HPA on connections/CPU; Service LoadBalancer (TLS passthrough for mTLS)
    ├── gateway-svc.yaml
    ├── api-deploy.yaml         # behind TLS-terminating Ingress
    ├── orchestrator-deploy.yaml
    ├── worker-deploy.yaml      # HPA on NATS queue depth (KEDA)
    ├── gui-deploy.yaml
    ├── nats-statefulset.yaml   # or use the official NATS Helm chart (3-node JetStream)
    ├── networkpolicy.yaml      # gateway public:443; everything else private
    ├── serviceaccount.yaml     # Vault Kubernetes auth
    └── servicemonitor.yaml     # Prometheus scrape
```

## External/managed dependencies

| Dependency | Recommendation |
|---|---|
| PostgreSQL | Managed (RDS/CloudSQL/AlloyDB), primary + replica, TLS, PITR backups |
| Vault | HA (Raft) with cloud KMS auto-unseal; Kubernetes auth for pods |
| Redis | Managed (ElastiCache/Memorystore) for session/presence/cache |
| NATS | 3-node JetStream cluster (official Helm chart) |
| Object store | S3/GCS for job output + cold audit |

## Critical ingress notes

- The **gateway** must receive the agent's **client certificate** (mTLS). Either:
  - L4 LoadBalancer with TLS passthrough → gateway pods terminate mTLS, or
  - an ingress/proxy that forwards the client cert and the gateway validates it.
- The **api/gui** sit behind a normal TLS-terminating ingress (HSTS, TLS 1.3).

## Secrets

No secrets in manifests. Pods authenticate to Vault via Kubernetes auth and pull
config/secrets at runtime. See [docs/15-secrets.md](../../docs/15-secrets.md).
