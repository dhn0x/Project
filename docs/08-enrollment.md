# 08 — mTLS Enrollment Process (Deliverable 8)

## Goal

Get a brand-new agent from "freshly installed binary" to "holding a valid, short-lived
mTLS client certificate on a persistent connection" — securely, auditable, revocable,
and without ever shipping a long-lived secret in the installer.

## PKI

- **Root CA** (offline, air-gapped) → **Intermediate CA** (on the Master, HSM/KMS-backed
  or Vault PKI engine) signs agent certs.
- Agent client certs are **short-lived** (default 24h) and auto-rotated over the live
  connection (`cert.rotate`) before expiry.
- The gateway's server cert is from the same chain (or a public CA); agents pin the
  intermediate CA.
- Revocation via CRL + short TTL (a revoked/compromised agent falls off within the cert
  lifetime even if CRL distribution lags).

Tooling to stand up the CA lives in [`pki/`](../pki) and
[scripts/init-ca.sh](../scripts/init-ca.sh).

## Enrollment flow

```
1. Operator (RBAC: can_enroll) → GUI → "Enroll agent" for CUSTOMER-ACME / SITE-DELHI
2. Master generates a one-time enrollment token:
      token = base64url(32 random bytes)
      stored:  argon2id(token), customer_id, site_id, expires_at, used=false, created_by
      returned to operator ONCE (never shown again)
3. Operator installs the agent on the site host and provides:
      --server wss://master.example.com/agent   --token <TOKEN>
4. Agent generates a keypair locally (private key never leaves the host).
5. Agent → POST https://master.example.com/enroll   (TLS, server-auth only)
      { token, agent_id?, csr (PEM), hostname, os, agent_version, capabilities }
6. Master /enroll:
      - Argon2id-verify token against stored hashes
      - check not expired, not used, matches a pending enrollment
      - assign/confirm agent_id, bind to customer_id + site_id from the token
      - sign the CSR → short-lived client certificate
      - mark token used=true, zeroize the stored hash
      - persist agent record (status=enrolled)
      - return { certificate (PEM), ca_chain (PEM), agent_id, gateway_url }
7. Agent stores cert + key in the OS secret store (DPAPI on Windows / root-only file +
   kernel keyring on Linux), then opens the persistent mTLS WSS connection.
8. First connection → `register` → status=online.
```

## Token rules (enforced)

| Rule | Implementation |
|---|---|
| Single-use | `used` flag flipped atomically inside the `/enroll` transaction. |
| Expiring | `expires_at` (default 1h); expired tokens rejected and GC'd. |
| Scoped | Token row carries `customer_id` + `site_id`; the issued cert inherits that scope and cannot be reused for another site. |
| Never plaintext after enrollment | Only `argon2id(token)` is stored; redemption zeroizes it. |
| Rate-limited | `/enroll` is IP- and token-rate-limited; repeated failures lock the pending enrollment and alert. |
| Auditable | Issue, redeem, fail, and revoke are all audit events (who/what/when). |

## Certificate rotation

```
Agent tracks cert notAfter.
At 50% lifetime → agent sends a `cert.rotate` request with a fresh CSR over the
                  existing authenticated connection.
Master signs (same scope, same agent_id) → `cert.rotate` reply with new cert.
Agent swaps cert, keeps the connection, old cert naturally expires.
```

No re-enrollment, no operator action, no downtime. A compromised host is contained by
revocation + the short TTL.

## Decommissioning

Operator → "Revoke agent" → cert added to CRL, agent record `status=revoked`,
gateway drops the live connection, future handshakes refused. Audited.
