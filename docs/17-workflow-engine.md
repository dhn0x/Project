# 17 — Troubleshooting Workflow Engine & Plugin Architecture (Deliverables 17, 18)

## Concept

A **workflow** is a reusable, modular troubleshooting procedure composed of **steps**.
Each step is a tool call (or a small group) with a classification, an optional expected
result, and branch logic. Workflows are **plugins**: self-contained manifests + optional
logic, loaded without recompiling the core.

Workflows give Claude and operators a structured, auditable path through common problems
and produce a consistent incident record.

## Example: FortiSOAR Health Check

```
FortiSOAR Health Check
 ├── Service Check   (systemctl status fortisoar-* , rabbitmq, postgresql)
 ├── Disk Check      (df -h ; alert if any mount > 85%)
 ├── Memory Check    (free -m ; swap pressure)
 ├── Process Check   (celery workers present & count)
 ├── Port Check      (5432 db, 5672 amqp, 443 ui reachable)
 ├── Log Check       (journalctl -u fortisoar --since -1h for ERROR/CRITICAL)
 ├── Database Check  (connectivity + simple query latency)
 └── API Check       (GET /api/3/ health endpoint)
```

## Shipped workflow library (plugins)

```
FortiSOAR Health Check          FortiSIEM Log Ingestion
FortiSOAR Playbook Failure      Windows Event Collection
Linux Service Failure           WinRM Troubleshooting
SSH Connectivity                Database Connectivity
Certificate Validation          Network Connectivity
Disk Space Investigation        CPU/Memory Investigation
```

## Plugin manifest (YAML)

```yaml
# workflows/fortisoar_health_check.yaml
id: fortisoar.health_check
name: FortiSOAR Health Check
version: 1.0.0
applies_to: [FortiSOAR]
description: End-to-end health assessment of a FortiSOAR node.
inputs:
  - name: infra_id
    type: infra_ref
    required: true
steps:
  - id: services
    name: Service Check
    tool: agent.ssh_command
    args: { command: "systemctl --no-pager status fortisoar-postgresql rabbitmq-server fortisoar-uwsgi" }
    classification: DIAGNOSTIC
    expect: { stdout_contains: "active (running)" }
    on_fail: { severity: high, continue: true }
  - id: disk
    name: Disk Check
    tool: agent.get_disk
    classification: DIAGNOSTIC
    assert: { metric: "max_usage_pct", lt: 85 }
    on_fail: { severity: high, continue: true }
  - id: celery
    name: Process Check
    tool: agent.ssh_command
    args: { command: "ps -ef | grep -c '[c]elery'" }
    classification: DIAGNOSTIC
    assert: { stdout_int_gte: 1 }
    on_fail: { severity: critical, continue: true }
  - id: db
    name: Database Check
    tool: agent.check_port
    args: { host_from_infra: true, port: 5432 }
    classification: READ_ONLY
    on_fail: { severity: critical, continue: false }
  - id: logs
    name: Log Check
    tool: agent.collect_logs
    args: { unit: "fortisoar", since: "1h", grep: "ERROR|CRITICAL" }
    classification: DIAGNOSTIC
remediations:                     # proposed, never auto-run if HIGH_RISK/DESTRUCTIVE
  - when: "celery.stdout_int == 0"
    propose:
      tool: agent.ssh_command
      args: { command: "systemctl restart fortisoar-uwsgi" }
      classification: HIGH_RISK
      reason: "No celery workers detected; restart app tier to respawn workers."
output:
  summary_template: "FortiSOAR {{infra.name}}: {{failed_count}} issue(s). {{top_finding}}"
```

## Execution model

```
workflow_run (correlation_id)
   └── step_run (one per step)   → each step becomes a job (policy-gated)
```

- Steps run sequentially or in declared parallel groups.
- DIAGNOSTIC/READ_ONLY steps auto-run; any step with a HIGH_RISK/DESTRUCTIVE action (e.g. a
  `remediation`) becomes an **approval** ([12](12-approval-model.md)) — the workflow pauses.
- `assert`/`expect` evaluate results and set per-step severity.
- The engine emits a structured **findings report** and feeds results back to Claude so it
  can decide the next diagnostic step (see [30-e2e-examples.md](30-e2e-examples.md)).
- Every step is a job → fully audited.

## Plugin architecture

- **Declarative plugins** (YAML, as above) cover most workflows — no code, versioned,
  hot-loadable, safe.
- **Programmatic plugins** (Go, implementing the `Workflow` interface in
  [`master/orchestrator`](../master/orchestrator)) for complex branching or vendor-specific
  parsing. Loaded via a registry; compiled-in or as Go plugins.
- Plugins declare: `applies_to` (infra types), `inputs`, `steps`, `remediations`, `output`.
- A plugin can only use the **exposed tool catalog** ([16](16-connectivity.md)); it cannot
  invent new access paths or bypass the policy engine.

```
Workflow interface (Go):
  ID() string
  AppliesTo() []InfraType
  Plan(ctx, inputs) ([]Step, error)
  Evaluate(ctx, stepResults) (Findings, []Remediation, error)
```
