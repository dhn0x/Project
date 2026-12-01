# 14 — Audit Model (Deliverable 14)

Every operation answers seven questions: **Who, What, Where, When, Why, Approval, Result.**

## audit_event (append-only)

```json
{
  "event_id": "EVT-01J...",
  "ts": "2026-10-03T08:15:10.123Z",     // WHEN
  "actor": {                             // WHO
    "type": "user",                      // user | claude | agent | system
    "id": "u-alice",
    "on_behalf_of": null,                // set when claude acts for a user
    "ip": "10.0.0.5",
    "session_id": "sess-..."
  },
  "action": "job.execute",               // WHAT (verb.object)
  "object": {                            // WHERE (the thing acted on)
    "type": "job",
    "id": "JOB-01J...",
    "customer_id": "CUSTOMER-ACME",
    "site_id": "SITE-ACME-DELHI",
    "agent_id": "AGT-ACME-001",
    "infra_id": "INF-SOAR-01",
    "target_host": "10.10.10.20"
  },
  "reason": "FortiSOAR playbooks failing; restart celery per approved plan",  // WHY
  "classification": "HIGH_RISK",
  "approval": {                          // APPROVAL
    "required": true,
    "approval_id": "APR-01J...",
    "approved_by": ["u-meera"],
    "dual_control": false
  },
  "result": {                            // RESULT
    "status": "completed",
    "exit_code": 0,
    "duration_ms": 842,
    "output_digest": "sha256:...",       // hash of stdout/stderr, not the content
    "output_ref": "s3://superpower-audit/JOB-01J.../out"
  },
  "prev_hash": "sha256:...",             // tamper-evidence chain
  "hash": "sha256:..."
}
```

## Guarantees

- **Append-only** — no updates/deletes; corrections are new compensating events.
- **Tamper-evident** — each event carries `prev_hash`; the chain is periodically anchored
  (signed checkpoint) so any edit/removal is detectable.
- **Complete coverage** — auth events, enrollment issue/redeem/revoke, every job proposal,
  classification, approval decision, dispatch, result, config/RBAC/settings change,
  secret *reference* (never the value), connection up/down.
- **Separation** — audit storage is writable by the app but not deletable by operators;
  export to SIEM (the customer's own FortiSIEM, fittingly) via syslog/CEF or webhook.
- **Privacy** — command output is hashed in the event; the raw output is stored once
  (object store) and referenced, with its own retention + access controls. Secret values
  never enter audit records.

## What is captured where

| Layer | Captures |
|---|---|
| API | authn/authz decisions, CRUD on customers/sites/infra/users/roles/settings |
| Policy Engine | proposal, classification, deny, gate decision |
| Approval | request, each decision, expiry |
| Orchestrator/Worker | dispatch, cancel, result, timeout |
| Gateway | agent connect/disconnect, cert issue/rotate/revoke, replay rejects |
| Agent | local job accept/reject/execute (mirrored up; agents keep a local ring buffer for offline periods) |

## Retention & access

- Hot: 90 days in Postgres (queryable in the GUI → Audit).
- Warm/cold: object store, configurable retention per customer (e.g. 1–7 years).
- Access: `audit.view` permission; auditors get read-only, scoped by customer.
