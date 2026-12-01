#!/usr/bin/env bash
# Bootstrap a DEV certificate authority for SuperPower Agent mTLS. See docs/08-enrollment.md.
# PRODUCTION: use an offline root + Vault PKI (or HSM-backed intermediate) instead.
set -euo pipefail
# On Windows Git Bash/MSYS, stop POSIX path conversion from mangling openssl -subj args.
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
cd "$(dirname "$0")/.."
mkdir -p pki/out
cd pki/out

echo "== Root CA =="
openssl genrsa -out root-ca.key 4096
openssl req -x509 -new -key root-ca.key -sha256 -days 3650 \
  -subj "/O=SuperPower Project/CN=SuperPower Root CA" -out root-ca.crt

echo "== Intermediate CA (signs agent + server certs) =="
cat > int-ext.cnf <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
EOF
openssl genrsa -out int-ca.key 4096
openssl req -new -key int-ca.key -subj "/O=SuperPower Project/CN=SuperPower Intermediate CA" -out int-ca.csr
openssl x509 -req -in int-ca.csr -CA root-ca.crt -CAkey root-ca.key -CAcreateserial \
  -sha256 -days 1825 -extfile int-ext.cnf -out int-ca.crt
cat int-ca.crt root-ca.crt > ca-chain.crt

echo "== Gateway server cert =="
cat > gw-ext.cnf <<'EOF'
subjectAltName=DNS:master.example.com,DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth
EOF
openssl genrsa -out gateway.key 2048
openssl req -new -key gateway.key -subj "/O=SuperPower Project/CN=master.example.com" -out gateway.csr
openssl x509 -req -in gateway.csr -CA int-ca.crt -CAkey int-ca.key -CAcreateserial \
  -sha256 -days 365 -extfile gw-ext.cnf -out gateway.crt

rm -f int-ext.cnf gw-ext.cnf
echo "Done. CA chain: pki/out/ca-chain.crt"
echo "Agent client certs are issued dynamically at enrollment (docs/08), bound to agent_id."
echo "NEVER commit real private keys. pki/out is git-ignored."
