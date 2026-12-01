#!/usr/bin/env bash
# Build production SuperPower Agent binaries with embedded Windows metadata/manifest,
# checksums, and an optional Authenticode signing step.
# See docs/23 (Go), docs/27 (deploy), docs/33 (code signing & AV reputation).
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${1:-1.0.0}"
OUT="dist"
LDFLAGS="-s -w -X main.version=${VERSION} -X superpower/agent/internal/config.Version=${VERSION}"
mkdir -p "$OUT"

echo "== Embedding Windows version info + manifest =="
# Produces agent/cmd/agent/resource_windows_amd64.syso, linked automatically for win/amd64.
( cd agent/cmd/agent && go run github.com/josephspurrier/goversioninfo/cmd/goversioninfo@v1.7.0 \
    -64 -o resource_windows_amd64.syso versioninfo.json )

build() {
  local goos="$1" goarch="$2" ext="${3:-}"
  echo "== building ${goos}/${goarch} =="
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
    go build -trimpath -ldflags "${LDFLAGS}" \
    -o "${OUT}/superpower-agent-${goos}-${goarch}${ext}" ./agent/cmd/agent
}

build windows amd64 .exe
build linux   amd64
build linux   arm64
build darwin  amd64   # macOS Intel   (CLI edition; the Go linker ad-hoc signs arm64)
build darwin  arm64   # macOS Apple Silicon

# Keep a convenience copy named plainly for the host platform's installer.
cp "${OUT}/superpower-agent-windows-amd64.exe" "${OUT}/superpower-agent.exe"
# The master offers this version to agents (GUI → Agents → Update).
echo "${VERSION}" > "${OUT}/VERSION"

echo "== SHA-256 checksums =="
( cd "$OUT" && (sha256sum superpower-agent-* 2>/dev/null || shasum -a 256 superpower-agent-*) | tee SHA256SUMS.txt )

# ---- Optional: Authenticode signing (REQUIRED for a clean Windows/Defender run) ----
# Set these env vars to sign the Windows binary with your code-signing certificate.
# On Windows with the Windows SDK:
#   SIGNTOOL="/c/Program Files (x86)/Windows Kits/10/bin/x64/signtool.exe"
#   CERT_THUMBPRINT="<your cert thumbprint>"
#   "$SIGNTOOL" sign //fd SHA256 //sha1 "$CERT_THUMBPRINT" \
#       //tr http://timestamp.digicert.com //td SHA256 \
#       "${OUT}/superpower-agent-windows-amd64.exe"
# On Linux/macOS with osslsigncode + a .pfx:
#   osslsigncode sign -pkcs12 cert.pfx -pass "$PFX_PASS" \
#       -t http://timestamp.digicert.com -in in.exe -out signed.exe
if [[ -n "${SIGNTOOL:-}" && -n "${CERT_THUMBPRINT:-}" ]]; then
  echo "== signing Windows binary =="
  "$SIGNTOOL" sign //fd SHA256 //sha1 "$CERT_THUMBPRINT" \
    //tr "${TIMESTAMP_URL:-http://timestamp.digicert.com}" //td SHA256 \
    "${OUT}/superpower-agent-windows-amd64.exe" "${OUT}/superpower-agent.exe"
else
  echo "!! Windows binary is UNSIGNED. For a clean Defender/SmartScreen run, sign it"
  echo "!! with your code-signing certificate and submit it to Microsoft. See docs/33."
fi

echo "== artifacts =="
ls -la "$OUT"
