#!/usr/bin/env bash
# load-secrets.sh — crea i Secret Kubernetes da file locali
# Eseguire UNA VOLTA prima di kubectl apply -f k8s/
# Uso: ./scripts/load-secrets.sh [percorso-cartella-keys]
set -euo pipefail

KEYS_DIR="${1:-./keys}"
POSTGRES_PASSWORD="${POSTGRES_PASSWORD:-123qbank}"

if [[ ! -f "$KEYS_DIR/private.pem" || ! -f "$KEYS_DIR/public.pem" ]]; then
  echo "ERRORE: chiavi RSA non trovate in $KEYS_DIR"
  echo "Esegui prima: bash scripts/gen-rsa-keys.sh"
  exit 1
fi

echo "Carico chiavi RSA e credenziali DB come Secret Kubernetes..."

# Secret con chiavi RSA — montato come volume in auth/account/transfer/notification
kubectl create secret generic qbank-rsa-keys \
  --namespace app \
  --from-file=private.pem="$KEYS_DIR/private.pem" \
  --from-file=public.pem="$KEYS_DIR/public.pem" \
  --dry-run=client -o yaml | kubectl apply -f -

# Secret con password DB — usata da tutti i servizi che accedono a PostgreSQL
kubectl create secret generic qbank-db-creds \
  --namespace app \
  --from-literal=POSTGRES_PASSWORD="$POSTGRES_PASSWORD" \
  --dry-run=client -o yaml | kubectl apply -f -

# Secret per PostgreSQL stesso (namespace storage)
kubectl create secret generic postgres-creds \
  --namespace storage \
  --from-literal=POSTGRES_PASSWORD="$POSTGRES_PASSWORD" \
  --dry-run=client -o yaml | kubectl apply -f -

echo "OK — Secret creati/aggiornati:"
echo "  app/qbank-rsa-keys"
echo "  app/qbank-db-creds"
echo "  storage/postgres-creds"

# Secret TLS per classic-gateway (confronto con pq-gateway).
# Opzionale: se il certificato non è ancora stato generato, si salta senza
# bloccare il resto (classic-gateway non è richiesto per il funzionamento
# base dello stack classico, solo per il benchmark del gateway).
if [[ -f "$KEYS_DIR/classic-gateway.crt" && -f "$KEYS_DIR/classic-gateway.key" ]]; then
  kubectl create secret tls qbank-classic-tls \
    --namespace ingress \
    --cert="$KEYS_DIR/classic-gateway.crt" \
    --key="$KEYS_DIR/classic-gateway.key" \
    --dry-run=client -o yaml | kubectl apply -f -
  echo "  ingress/qbank-classic-tls"
else
  echo "  (qbank-classic-tls SALTATO: esegui prima bash scripts/gen-classic-certs.sh)"
fi
