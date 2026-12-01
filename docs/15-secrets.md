# 15 — Secret Management Design (Deliverable 15)

## Principles

1. **Credentials are referenced, never embedded** — jobs, commands, prompts, inventory
   rows, and audit records carry a *reference*, never the secret.
2. **Just-in-time, least-privilege, short-lived** — the secret is fetched at dispatch
   time, scoped to the one target, and (where possible) dynamically generated and leased.
3. **Claude never sees secrets** — not SSH keys, root/admin passwords, API secrets, or
   tokens. Claude emits a tool request naming a target; the Master resolves the credential.
4. **Minimize secret handling on the agent** — the agent receives a short-lived credential
   (or a brokered connection) only for the duration of a job, held in memory, zeroized after.

## Chosen tool: HashiCorp Vault

| Need | Vault feature |
|---|---|
| Static secrets (API keys, service passwords) | KV v2 (versioned) |
| Dynamic SSH | SSH secrets engine — signed short-lived certs or one-time passwords |
| Dynamic DB creds | Database secrets engine — leased per-connection users |
| Agent/worker auth to Vault | AppRole / Kubernetes auth, short TTL tokens |
| PKI for mTLS | PKI secrets engine (can back the enrollment CA, [08](08-enrollment.md)) |
| Audit | Vault audit device → customer SIEM |
| Rotation | lease TTL + rotation endpoints |

Alternatives evaluated: cloud secret managers (AWS/GCP/Azure) — fine if single-cloud,
but Vault's dynamic SSH/DB engines and PKI are the differentiators here. Enterprise
HSM/KMS integrates *under* Vault (auto-unseal, key wrapping) rather than replacing it.

## Reference format

```
vault:<mount>/<path>#<field>
e.g. vault:kv/superpower/CUSTOMER-ACME/SITE-DELHI/fortisoar#ssh_private_key
     vault:ssh/sign/superpower-agent               (dynamic signing role)
     vault:database/creds/forti-reporting-ro    (dynamic DB cred)
```

Path convention scopes every secret to `customer → site → target`, so a Vault policy can
grant a worker access to exactly the secrets it needs for one job and nothing else.

## Dispatch-time resolution

```
Orchestrator builds job with credential_ref = vault:...        (no secret)
        │
Worker about to dispatch:
   1. Authenticate to Vault (AppRole, short TTL)
   2. Check the resolving identity is authorized for this customer/site/target
   3. Fetch/generate the credential (static read, or dynamic lease)
   4. Deliver to the agent as part of the job over the mTLS channel (TLS 1.3, in memory)
   5. Record a secret.reference audit event (ref + lease id, NEVER the value)
        │
Agent:
   - holds the credential in memory only, uses it for this job
   - zeroizes on completion; dynamic leases auto-expire
```

### Dynamic SSH (preferred over static keys)

Instead of storing a private key per target, use Vault's SSH engine so the agent presents
a **short-lived signed certificate** or OTP to the target. Benefits: no standing private
key to steal, per-use audit, automatic expiry.

## Hard rules (enforced + tested)

- The strings for passwords/keys/tokens must never appear in: `job.command`, `job.args`,
  Claude prompts/responses, GUI terminal transcripts, logs, or audit `result`.
- Inventory stores only `credential_ref`.
- Static fallbacks (where dynamic isn't possible, e.g. a legacy FortiSOAR admin password)
  live in Vault KV, are rotated on a schedule, and are read JIT — never cached to disk.
- Break-glass secrets are separately vaulted, dual-control to read, and alert on access.
