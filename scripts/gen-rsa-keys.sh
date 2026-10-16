#!/usr/bin/env bash
# Genera la coppia RSA-4096 usata da auth-service per firmare i JWT.
# Nella versione post-quantum e' sostituita da ML-DSA-65 via gen-pq-certs.sh.
set -euo pipefail

KEYS_DIR="$(cd "$(dirname "$0")/.." && pwd)/keys"
mkdir -p "$KEYS_DIR"

if [[ -f "$KEYS_DIR/private.pem" ]]; then
    echo "[!] $KEYS_DIR/private.pem esiste già. Elimina prima le chiavi per rigenerarle."
    exit 0
fi

echo "[+] Generazione coppia RSA-4096..."
openssl genrsa -out "$KEYS_DIR/private.pem" 4096 2>/dev/null
openssl rsa -in "$KEYS_DIR/private.pem" -pubout -out "$KEYS_DIR/public.pem" 2>/dev/null
chmod 600 "$KEYS_DIR/private.pem"

echo "[+] Chiavi scritte in $KEYS_DIR/"
echo "    private.pem — NON committare (escluso da .gitignore)"
echo "    public.pem  — può essere condivisa (verifica JWT)"
