# 34 — Install & Uninstall Codes (authorized join / authorized removal)

Both joining and leaving the fleet require a **one-time code generated in the Master GUI**.
This prevents rogue agents from enrolling and prevents unauthorized/ silent removal of a
deployed agent, and it produces an audit trail for both.

## Install code (enrollment)

```
Operator → Master GUI → Agents → Enroll (pick customer + site)
        → Master mints a one-time INSTALL CODE  (e.g. 8F3K-Q2TP-77AZ)
             • single-use   • expires in 1h   • scoped to that customer+site
             • stored only as a hash (zeroized on redemption)
        → shown ONCE

Installer on the host  (install-agent.ps1 / superpower-agent enroll)
        → prompts for the INSTALL CODE if not passed
        → agent generates a keypair locally (private key never leaves the host)
        → POST /api/v1/enroll { code, csr, hostname, os, version, capabilities }
        → Master verifies the code, assigns agent_id, signs the CSR → mTLS cert
        → agent stores cert+key (ACL: SYSTEM/Administrators) and connects
```

A wrong/expired/used code → enrollment is refused; nothing is installed.

GUI: [gui/app/agents/enroll/page.tsx](../gui/app/agents/enroll/page.tsx) ·
API: `POST /api/v1/agents/enroll` (mint) + `POST /api/v1/enroll` (redeem) ·
Agent: [agent/internal/enroll/enroll.go](../agent/internal/enroll/enroll.go).

## Uninstall code (authorized decommission)

```
Operator → Master GUI → Agents → <agent> → Decommission
        → Master mints a one-time UNINSTALL CODE scoped to THAT agent_id
             • single-use   • expires in 1h   • bound to the specific agent
        → shown ONCE

Uninstaller on the host  (uninstall-agent.ps1 / superpower-agent uninstall)
        → prompts for the UNINSTALL CODE if not passed
        → agent calls POST /api/v1/agents/{id}/uninstall-authorize { code }
             over mTLS (its own cert proves it IS this agent)
        → Master verifies: code valid + unused + unexpired + matches this agent
        → Master marks the agent decommissioned and audits it → returns authorized=true
        → ONLY THEN does the uninstaller stop/remove the service and delete cert/state
```

**Fail-closed:** a wrong/expired/used code, an identity mismatch, or an unreachable Master
→ removal is refused and the agent stays installed and running.

GUI: [gui/app/agents/page.tsx](../gui/app/agents/page.tsx) ·
API: `POST /api/v1/agents/{id}/uninstall-code` (mint) +
`POST /api/v1/agents/{id}/uninstall-authorize` (redeem) ·
Agent: [agent/internal/uninstall/uninstall.go](../agent/internal/uninstall/uninstall.go).

## Honest limits (what this does and doesn't do)

- It makes **unauthorized removal require Master authorization** and **logs every attempt**
  — a real tamper/removal control with an audit trail, and the fleet sees the agent go
  `decommissioned` vs. silently vanish.
- It is **not** an unbreakable lock: a local administrator/root can always forcibly delete
  any software (stop the service, delete files). Defense in depth for that: run the service
  as LocalSystem with a restricted-ACL state dir, alert on unexpected service stop/removal
  via the Master (missed heartbeats → `offline` without a `decommissioned` record = tamper
  signal), and treat host admin as part of the trust model ([docs/21](21-threat-model.md)).
- Break-glass: if the Master is permanently gone, removal needs a documented, audited
  manual procedure (local admin) — intentionally not a convenient bypass flag.

## Code properties (both kinds)

| Property | How |
|---|---|
| Single-use | redeemed atomically; marked used |
| Expiring | default 1h TTL |
| Scoped | install → customer+site; uninstall → one agent_id |
| Secret-at-rest | stored as a hash (argon2id in prod; zeroized on use) |
| Human-friendly | grouped, ambiguous chars removed (e.g. `8F3K-Q2TP-77AZ`) |
| Audited | mint, redeem, fail = audit events ([docs/14](14-audit.md)) |
