#!/usr/bin/env bash
set -euo pipefail

KEYS_DIR="$(dirname "$0")/../keys"
mkdir -p "$KEYS_DIR"

CERT="$KEYS_DIR/classic-gateway.crt"
KEY="$KEYS_DIR/classic-gateway.key"

echo "[gen-classic-certs] Generazione del certificato TLS autofirmato (ECDSA P-256)..."

openssl req -x509 -nodes \
  -newkey ec \
  -pkeyopt ec_paramgen_curve:P-256 \
  -keyout "$KEY" \
  -out "$CERT" \
  -days 365 \
  -subj "/CN=quantumbank-classic.local/O=QuantumBank/C=IT" \
  -addext "subjectAltName=DNS:quantumbank-classic.local,DNS:localhost,IP:127.0.0.1"

echo "[gen-classic-certs] Certificato: $CERT"
echo "[gen-classic-certs] Chiave privata: $KEY"
openssl x509 -in "$CERT" -noout -text | grep -E "(Subject:|Not After|SAN)"
