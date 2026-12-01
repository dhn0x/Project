# 30 — End-to-End Troubleshooting Examples (Deliverables 30, 31)

These trace a real operator problem through Claude → Policy → Job → Agent → Target → back,
showing exactly where control and audit happen.

---

## 31. FortiSOAR — "playbooks are failing at Site A"

**Operator (GUI → AI Assistant):**
> "FortiSOAR playbooks are failing at ACME Delhi. Investigate."

**Claude builds an investigation plan (reasoning, centrally):**
```
1. Check FortiSOAR services (uwsgi, postgresql, rabbitmq, celery)
2. Check disk usage
3. Check celery workers
4. Check recent application errors
5. Check database connectivity
6. Check network connectivity
```

**Step-by-step execution** (each step = a tool request Claude emits; the Master classifies,
gates, dispatches, audits):

```
Claude → agent.ssh_command "systemctl --no-pager status fortisoar-uwsgi rabbitmq-server fortisoar-postgresql"
   Policy: DIAGNOSTIC → auto-approve
   Master → JOB → AGT-ACME-001 → SSH 10.10.10.20 → FortiSOAR-01
   Result: uwsgi active; rabbitmq active; postgresql active
```
```
Claude → agent.get_disk (INF-SOAR-01)
   DIAGNOSTIC → auto
   Result: / at 71%, /var at 68%  → OK
```
```
Claude → agent.ssh_command "ps -ef | grep -c '[c]elery'"
   DIAGNOSTIC → auto
   Result: 0   ← no celery workers running  ⚠️
```
```
Claude → agent.collect_logs (unit=fortisoar, since=1h, grep="ERROR|CRITICAL")
   DIAGNOSTIC → auto
   Result: "celery: consumer: Cannot connect to amqp://... [Errno 111] Connection refused"
```
```
Claude → agent.check_port (host=10.10.10.20, port=5672)   # amqp
   READ_ONLY → auto
   Result: closed/refused  ⚠️   (yet rabbitmq "active"? → broker up but not listening)
```

**Claude's diagnosis (central reasoning over results):**
> RabbitMQ service is up but not accepting connections on 5672, so Celery workers died and
> playbooks can't dispatch. Proposed remediation: restart RabbitMQ, then confirm celery
> respawns.

**Remediation (gated):**
```
Claude → PROPOSE agent.ssh_command "systemctl restart rabbitmq-server"
   Policy: HIGH_RISK (restart critical service) → APPROVAL REQUIRED
   GUI → Approvals: requester=claude(on behalf of operator), reason shown, target shown
   Approver (RBAC approval.approve) clicks Approve
   Master → JOB → AGT-ACME-001 → SSH → FortiSOAR-01 → restart ok
```
```
Claude → agent.check_port 5672 → open ✓
Claude → agent.ssh_command "ps -ef | grep -c '[c]elery'" → 8 ✓
```
**Outcome:** playbooks resume. Every step is an audit event (who/what/where/when/why/
approval/result); the whole run shares one `correlation_id`. Claude never had SSH keys or
the FortiSOAR password — it only named tools and targets.

> This maps directly to the **FortiSOAR Playbook Failure** / **FortiSOAR Health Check**
> workflow plugins ([17-workflow-engine.md](17-workflow-engine.md)); the operator could also
> have run that workflow with one click and let Claude interpret the findings.

---

## 30. FortiSIEM — "log ingestion stopped from a collector"

**Operator:** "FortiSIEM at ACME Delhi shows no events from the Noida collector since 2am."

**Claude plan:**
```
1. Confirm collector→supervisor connectivity
2. Check collector services (phMonitor, phAgentManager)
3. Check collector disk (buffering fills disk when upload stalls)
4. Check supervisor ingestion/backlog
5. Check time sync (NTP skew breaks event pipelines)
6. Check network path / TLS to the supervisor
```

**Execution (abridged):**
```
Claude → agent.check_port (collector_host, 5671)   # collector→supervisor
   READ_ONLY → auto → Result: refused ⚠️
Claude → agent.ssh_command "phstatus"  (on collector)
   DIAGNOSTIC → auto → Result: phAgentManager DOWN ⚠️
Claude → agent.get_disk (collector)
   DIAGNOSTIC → auto → Result: /data at 97% ⚠️  (upload stalled → buffer filled disk)
Claude → agent.collect_logs (phoenix, since=6h, grep="ERROR|disk|upload")
   DIAGNOSTIC → auto → Result: "upload queue full; disk full; worker exiting"
```

**Claude diagnosis:**
> The collector's upload to the supervisor stalled (port 5671 refused), its local buffer
> filled `/data` to 97%, and phAgentManager exited. Two actions needed: (1) restore the
> supervisor-side listener / network path, (2) free buffer space and restart the collector
> agent so it drains the backlog.

**Remediation (gated):**
```
Claude → PROPOSE agent.ssh_command "phtools --stop all && phtools --start all"  (collector)
   HIGH_RISK → APPROVAL REQUIRED → approved
Claude → (if disk still critical) PROPOSE rotate/compress buffered spool
   HIGH_RISK/DESTRUCTIVE depending on action → APPROVAL (dual-control if DESTRUCTIVE)
Claude → agent.check_port 5671 → open ✓
Claude → agent.ssh_command "phstatus" → all UP ✓
Claude → query supervisor ingestion rate (agent.api_call GET) → events flowing ✓
```
**Outcome:** ingestion resumes; backlog drains. Full audit trail; the destructive spool
cleanup (if used) required explicit, possibly dual-control, approval and could not be run by
Claude autonomously.

> Maps to the **FortiSIEM Log Ingestion** workflow plugin.

---

### What both examples demonstrate

- Claude reasons centrally and **proposes**; it never executes directly.
- READ_ONLY/DIAGNOSTIC steps flow automatically for fast triage.
- Every state-changing step (restart, cleanup) hits the **approval** gate with a visible
  reason and target.
- The **agent** is the only thing that touched the Fortinet boxes, over SSH/API from inside
  the site, using **Vault-resolved short-lived credentials** it never persisted.
- Everything is **audited** under one `correlation_id`.
