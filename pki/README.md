# PKI

Material for SuperPower's mTLS. **Never commit private keys.** `pki/out/` is git-ignored.

- Dev: run [`scripts/init-ca.sh`](../scripts/init-ca.sh) to create a root + intermediate CA
  and a gateway server cert under `pki/out/`.
- Production: keep the **root offline/air-gapped**; run the **intermediate** inside the
  Master via **Vault PKI** (or an HSM/KMS-backed signer). Agent client certs are issued
  dynamically at enrollment, bound to the `agent_id` (CN), scoped to customer (OU) and
  site (O), short-lived (24h), and auto-rotated over the live connection.

See [docs/08-enrollment.md](../docs/08-enrollment.md) and
[docs/21-threat-model.md](../docs/21-threat-model.md).
