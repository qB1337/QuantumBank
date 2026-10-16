#!/usr/bin/env bash
# Genera un certificato TLS autofirmato per pq-gateway (RSA/ECDSA classico).
# Output: keys/pq-gateway.crt  keys/pq-gateway.key
set -euo pipefail

KEYS_DIR="$(dirname "$0")/../keys"
mkdir -p "$KEYS_DIR"

CERT="$KEYS_DIR/pq-gateway.crt"
KEY="$KEYS_DIR/pq-gateway.key"

echo "[gen-pq-certs] Generazione del certificato TLS autofirmato (ECDSA P-256)..."

openssl req -x509 -nodes \
  -newkey ec \
  -pkeyopt ec_paramgen_curve:P-256 \
  -keyout "$KEY" \
  -out "$CERT" \
  -days 365 \
  -subj "/CN=quantumbank-pq.local/O=QuantumBank/C=IT" \
  -addext "subjectAltName=DNS:quantumbank-pq.local,DNS:localhost,IP:127.0.0.1"

echo "[gen-pq-certs] Certificato: $CERT"
echo "[gen-pq-certs] Chiave privata: $KEY"
openssl x509 -in "$CERT" -noout -text | grep -E "(Subject:|Not After|SAN)"
