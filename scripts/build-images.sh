#!/usr/bin/env bash
# Deve essere eseguito PRIMA di kubectl apply per evitare ErrImagePull
set -euo pipefail

echo "Puntando Docker CLI al daemon interno di minikube..."
eval "$(minikube docker-env)"

SERVICES=(auth-service account-service transfer-service notification-service audit-service)

for svc in "${SERVICES[@]}"; do
  echo "Compilazione di quantumbank/$svc:latest ..."
  docker build -t "quantumbank/$svc:latest" "./docker/$svc/"
done

echo ""
echo "OK — immagini disponibili nel daemon minikube:"
docker images | grep quantumbank
