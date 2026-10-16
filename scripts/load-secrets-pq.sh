#!/usr/bin/env bash
# Crea/aggiorna i Secret Kubernetes per lo stack PQ (idempotente).
# Prerequisiti: gen-pq-keys.sh e gen-pq-certs.sh devono essere gia' stati eseguiti.
set -euo pipefail

KEYS_DIR="$(dirname "$0")/../keys"
POSTGRES_PQ_PASSWORD="${POSTGRES_PQ_PASSWORD:-123qbankpq}"

# ---------- verifica prerequisiti ----------
for f in mldsa_private.bin mldsa_public.bin pq-gateway.crt pq-gateway.key; do
  [[ -f "$KEYS_DIR/$f" ]] || { echo "ERRORE: $KEYS_DIR/$f non trovato. Esegui prima gen-pq-keys.sh / gen-pq-certs.sh."; exit 1; }
done

_apply_secret() {
  kubectl apply -f - "$@"
}

echo "[load-secrets-pq] Creazione di qbank-mldsa-keys nel namespace app-pq..."
kubectl create secret generic qbank-mldsa-keys \
  --namespace=app-pq \
  --from-file=mldsa_private.bin="$KEYS_DIR/mldsa_private.bin" \
  --from-file=mldsa_public.bin="$KEYS_DIR/mldsa_public.bin" \
  --dry-run=client -o yaml | kubectl apply -f -

echo "[load-secrets-pq] Creazione di qbank-db-creds nel namespace app-pq..."
kubectl create secret generic qbank-db-creds \
  --namespace=app-pq \
  --from-literal=POSTGRES_PASSWORD="$POSTGRES_PQ_PASSWORD" \
  --dry-run=client -o yaml | kubectl apply -f -

echo "[load-secrets-pq] Creazione di postgres-pq-creds nel namespace storage-pq..."
kubectl create secret generic postgres-pq-creds \
  --namespace=storage-pq \
  --from-literal=POSTGRES_PASSWORD="$POSTGRES_PQ_PASSWORD" \
  --dry-run=client -o yaml | kubectl apply -f -

echo "[load-secrets-pq] Creazione di qbank-pq-tls nel namespace ingress..."
kubectl create secret tls qbank-pq-tls \
  --namespace=ingress \
  --cert="$KEYS_DIR/pq-gateway.crt" \
  --key="$KEYS_DIR/pq-gateway.key" \
  --dry-run=client -o yaml | kubectl apply -f -

echo ""
echo "[load-secrets-pq] Secret nel namespace app-pq:"
kubectl get secrets -n app-pq
echo ""
echo "[load-secrets-pq] Secret nel namespace storage-pq:"
kubectl get secrets -n storage-pq
echo ""
echo "[load-secrets-pq] Secret nel namespace ingress:"
kubectl get secrets -n ingress
