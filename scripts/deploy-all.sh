#!/usr/bin/env bash
# deploy-all.sh — Ricostruisce da zero l'intero ambiente qBank: cluster minikube,
# stack classico, stack post-quantum e monitoring (Prometheus/Grafana via Helm).
#
# ATTENZIONE: cancella e ricrea il cluster minikube (minikube delete). Qualunque
# stato presente sul cluster attuale (dati nei database, pod, dashboard aperte
# via port-forward) va perso. Non tocca invece i file del progetto né le chiavi
# già generate in ./keys.
#
# Uso: bash scripts/deploy-all.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

echo "=== 1/7: minikube pulito, con Calico (necessario per far RISPETTARE le NetworkPolicy) ==="
minikube delete >/dev/null 2>&1 || true
minikube start --cni=calico

echo ""
echo "=== metrics-server (necessario perche' l'HPA legga la CPU reale) ==="
minikube addons enable metrics-server
kubectl wait --for=condition=Ready pod -l k8s-app=metrics-server -n kube-system --timeout=90s

echo ""
echo "=== 2/7: chiavi e certificati (generati solo se mancanti) ==="
[[ -f keys/private.pem ]]         || bash scripts/gen-rsa-keys.sh
[[ -f keys/classic-gateway.crt ]] || bash scripts/gen-classic-certs.sh
[[ -f keys/mldsa_private.bin ]]   || bash scripts/gen-pq-keys.sh
[[ -f keys/pq-gateway.crt ]]      || bash scripts/gen-pq-certs.sh

echo ""
echo "=== 3/7: build immagini Docker (classico + pq) nel daemon di minikube ==="
eval "$(minikube docker-env)"
bash scripts/build-images.sh
docker build -t quantumbank/classic-gateway:latest ./docker/classic-gateway/
bash scripts/build-images-pq.sh

echo ""
echo "=== 4/7: deploy stack classico (namespace app/ingress/storage/messaging/monitoring) ==="
for f in k8s/*.yaml; do
  [[ "$(basename "$f")" == "monitoring-values.yaml" ]] && continue
  kubectl apply -f "$f"
done

echo ""
echo "=== 5/7: deploy stack post-quantum (namespace app-pq/storage-pq/messaging-pq) ==="
kubectl apply -f k8s-pq/

echo ""
echo "=== 6/7: secret (chiavi RSA/ML-DSA-65, credenziali DB, certificati TLS) ==="
bash scripts/load-secrets.sh
bash scripts/load-secrets-pq.sh

echo ""
echo "=== 7/7: monitoring (Prometheus + Grafana via Helm) ==="
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts >/dev/null 2>&1 || true
helm repo update >/dev/null
helm upgrade --install qbank-monitoring prometheus-community/kube-prometheus-stack \
  --namespace monitoring --values k8s/monitoring-values.yaml --wait --timeout 5m

echo ""
echo "=== Attendo che tutti i pod applicativi siano pronti ==="
for ns in app app-pq ingress storage storage-pq messaging messaging-pq; do
  kubectl wait --for=condition=Ready pods --all -n "$ns" --timeout=180s
done

echo ""
echo "================================================================"
echo " FATTO. Ambiente pronto."
echo "================================================================"
echo ""
echo "Esempio, gateway classico:"
echo "  kubectl port-forward -n ingress svc/classic-gateway 8443:443"
echo ""
echo "Grafana (accesso anonimo, Viewer):"
echo "  kubectl port-forward -n monitoring svc/qbank-monitoring-grafana 3000:80"
echo "  poi apri http://localhost:3000"
