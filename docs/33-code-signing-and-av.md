# 33 — Code Signing & Antivirus Reputation (so the agent isn't flagged)

A remote-ops agent that opens outbound connections and runs commands *looks like* the
behaviour antivirus/EDR is built to catch. The way to make Windows Defender, SmartScreen,
and third-party AV treat the **SuperPower Agent** as legitimate is to **earn trust**, not to
hide. This is also the only path that actually works for enterprise software.

> **We do not use detection-evasion** (packers, obfuscation, AMSI/Defender bypass, hiding
> the process/service, anti-analysis). Those techniques are what *define* malware, get you
> flagged harder, and are off-limits. Everything below is the legitimate playbook.

## What already ships in this build (free, done)

- **Embedded version metadata** — CompanyName `SuperPower Project`, ProductName `SuperPower Agent`,
  description, version, copyright, original filename. (Verify: `(Get-Item superpower-agent.exe).VersionInfo`.)
- **A proper application manifest** — explicit execution level (`asInvoker`), OS
  compatibility, UTF-8/DPI settings. A well-formed manifest reads as a real app.
- **Clean build** — static Go binary, `-trimpath`, no packing, no obfuscation, no CGO.
- **Published SHA-256 checksums** (`dist/SHA256SUMS.txt`) for integrity verification.

Metadata alone reduces *some* heuristic noise, but the decisive factors are the next two.

## 1. Authenticode code signing (the single most important step)

Sign every released binary with a **code-signing certificate** issued to **SuperPower Project**.

| Option | Effect | Notes |
|---|---|---|
| **OV code-signing cert** | Signature + publisher identity | Reputation builds over time/downloads |
| **EV code-signing cert** | Same + **immediate SmartScreen reputation** | **Recommended.** Key on an HSM/USB token or cloud KMS; best for a security product |

Where to get one: DigiCert, Sectigo, GlobalSign, SSL.com (EV certs require org vetting —
do this early; it takes days). Store the key in an **HSM/USB token or cloud KMS**, never on
a build server disk.

Signing (wired into [scripts/build-agent.sh](../scripts/build-agent.sh)):

```bash
# Windows SDK signtool (set these env vars and re-run the build script):
export SIGNTOOL="/c/Program Files (x86)/Windows Kits/10/bin/x64/signtool.exe"
export CERT_THUMBPRINT="<your code-signing cert thumbprint>"
export TIMESTAMP_URL="http://timestamp.digicert.com"
bash scripts/build-agent.sh 1.0.0
```

```powershell
# Manual equivalent:
signtool sign /fd SHA256 /sha1 <THUMBPRINT> `
  /tr http://timestamp.digicert.com /td SHA256 `
  dist\superpower-agent.exe
signtool verify /pa /v dist\superpower-agent.exe   # should report "Successfully verified"
```

Always **timestamp** the signature (`/tr`) so it stays valid after the cert expires.
Sign the installer/MSI too if you wrap one.

> Verify status anytime: `Get-AuthenticodeSignature dist\superpower-agent.exe` → `Valid`.

## 2. Submit to Microsoft (build reputation deliberately)

- **Microsoft Defender — submit the signed binary as a sample** so it's analyzed and
  whitelisted: <https://www.microsoft.com/wdsi/filesubmission> (choose "software developer",
  "incorrectly detected"). Do this for each new signed release before wide rollout.
- Register for the **Microsoft Partner Center / SmartScreen** developer channel so your
  publisher identity accumulates reputation across downloads.
- If you distribute via an MSI, consider the Microsoft Store / winget manifest later —
  both add trust signals.

## 3. Enterprise deployment (your customers' estates)

In managed environments you also *allowlist your own publisher* so the agent is trusted
on every host from day one — standard for any security vendor:

- **Microsoft Defender exclusions / ASR**: allow the SuperPower publisher (signed-publisher
  rule is best — survives updates), or the install path `C:\Program Files\SuperPower\Agent\`.
- **WDAC / AppLocker**: a publisher rule for `SuperPower Project` code-signing cert.
- **Third-party AV/EDR** (CrowdStrike, SentinelOne, etc.): add the signed publisher / hash
  to the customer's allow policy. Ship them the SHA-256 from `SHA256SUMS.txt`.

Provide customers a short "AV allowlisting" note with: publisher name, install path,
service name (`SuperPowerAgent`), and current binary hashes.

## 4. Don't re-trigger heuristics

- Keep the clean build (no UPX/packers, no obfuscators).
- **Re-sign on every rebuild** — an unsigned or hash-changed binary loses reputation.
- Reuse a **stable file name, publisher, and install path** release to release.
- Document the agent's behaviour (outbound-443, runs Master-dispatched commands) so a
  customer SOC triaging an alert can confirm it's expected — see
  [docs/21-threat-model.md](21-threat-model.md).

## Quick checklist

```
[ ] Obtain EV code-signing cert for "SuperPower Project" (key on HSM/token/KMS)
[ ] signtool sign + timestamp every released binary; verify = Valid
[ ] Submit signed binary to Microsoft Defender (dev / false-positive portal)
[ ] Publish SHA-256 checksums with each release
[ ] Give customers an AV-allowlisting note (publisher, path, service, hashes)
[ ] Never pack/obfuscate; never bypass Defender; re-sign on every build
```
