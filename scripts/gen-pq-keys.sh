#!/usr/bin/env bash
# Genera la coppia di chiavi ML-DSA-65 usando Docker + liboqs-python.
# Output: keys/mldsa_private.bin  keys/mldsa_public.bin
set -euo pipefail

KEYS_DIR="$(dirname "$0")/../keys"
mkdir -p "$KEYS_DIR"

echo "[gen-pq-keys] Generazione della coppia di chiavi ML-DSA-65 via Docker..."

docker run --rm \
  -v "$(realpath "$KEYS_DIR"):/keys" \
  python:3.12-slim \
  bash -c "
    apt-get update -qq && apt-get install -y --no-install-recommends \
      build-essential git cmake ninja-build libssl-dev >/dev/null 2>&1 &&
    pip install --quiet liboqs-python==0.15.0 && python3 - <<'PYEOF'
import oqs, pathlib

with oqs.Signature('ML-DSA-65') as signer:
    pub = signer.generate_keypair()
    priv = signer.export_secret_key()

pathlib.Path('/keys/mldsa_public.bin').write_bytes(pub)
pathlib.Path('/keys/mldsa_private.bin').write_bytes(priv)
print(f'[gen-pq-keys] chiave pubblica : {len(pub)} byte')
print(f'[gen-pq-keys] chiave privata  : {len(priv)} byte')
PYEOF
"

echo "[gen-pq-keys] Chiavi salvate in $KEYS_DIR"
ls -lh "$KEYS_DIR"/mldsa_*.bin
