#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CERT_DIR="${ROOT_DIR}/certs"
EXT_FILE="${CERT_DIR}/server.ext"

mkdir -p "${CERT_DIR}"
umask 077

rm -f \
    "${CERT_DIR}/ca.key" \
    "${CERT_DIR}/ca.crt" \
    "${CERT_DIR}/ca.srl" \
    "${CERT_DIR}/server.key" \
    "${CERT_DIR}/server.crt" \
    "${CERT_DIR}/server.csr" \
    "${EXT_FILE}"

openssl req \
    -x509 \
    -newkey rsa:2048 \
    -nodes \
    -sha256 \
    -days 365 \
    -keyout "${CERT_DIR}/ca.key" \
    -out "${CERT_DIR}/ca.crt" \
    -subj "/C=IQ/ST=Basra/O=IoT_Secure_Comm/CN=IoT_Root_CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"

openssl req \
    -new \
    -newkey rsa:2048 \
    -nodes \
    -sha256 \
    -keyout "${CERT_DIR}/server.key" \
    -out "${CERT_DIR}/server.csr" \
    -subj "/C=IQ/ST=Basra/O=IoT_Secure_Comm/CN=localhost"

cat > "${EXT_FILE}" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF

openssl x509 \
    -req \
    -in "${CERT_DIR}/server.csr" \
    -CA "${CERT_DIR}/ca.crt" \
    -CAkey "${CERT_DIR}/ca.key" \
    -CAcreateserial \
    -out "${CERT_DIR}/server.crt" \
    -days 365 \
    -sha256 \
    -extfile "${EXT_FILE}"

chmod 600 "${CERT_DIR}/ca.key" "${CERT_DIR}/server.key"
rm -f "${CERT_DIR}/server.csr" "${CERT_DIR}/ca.srl" "${EXT_FILE}"

openssl verify -CAfile "${CERT_DIR}/ca.crt" "${CERT_DIR}/server.crt"
