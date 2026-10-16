#!/usr/bin/env bash
set -euo pipefail

ROOT="$(dirname "$0")/.."

echo "[build-images-pq] Punto al daemon Docker di minikube..."
eval "$(minikube docker-env)"

SERVICES=(
  "auth-service-pq:quantumbank/auth-service:pq"
  "account-service-pq:quantumbank/account-service:pq"
  "transfer-service-pq:quantumbank/transfer-service:pq"
  "notification-service-pq:quantumbank/notification-service:pq"
  "audit-service-pq:quantumbank/audit-service:pq"
  "pq-gateway:quantumbank/pq-gateway:latest"
)

for entry in "${SERVICES[@]}"; do
  dir="${entry%%:*}"
  tag="${entry#*:}"
  echo ""
  echo "==> Compilazione di $tag da docker/$dir ..."
  docker build -t "$tag" "$ROOT/docker/$dir"
  echo "    OK: $tag"
done

echo ""
echo "[build-images-pq] Tutte le immagini PQ sono state compilate:"
docker images | grep quantumbank | grep -E "pq|pq-gateway"
