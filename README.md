# QuantumBank

QuantumBank è una banca fittizia **cloud-native** con sicurezza **post-quantum**, progetto d'esame per il corso **Cloud Platforms and Infrastructure-as-Code** del Prof. Roberto Canonico. ( Laurea Magistrale in Ingegneria Informatica, Università degli Studi di Napoli Federico II, A.A. 2025/2026 )

Per dettagli implementativi si rimanda al [pdf](./Progetto_Palumbo_Sangiovanni.pdf), incluso in questo repository come documento di riferimento: spiega ogni scelta progettuale, i test eseguiti e i risultati dei benchmark.

## Cosa fa il progetto, a grandi linee

La logica applicativa (cinque microservizi: autenticazione, conti, bonifici, notifiche, audit) resta la stessa dall'inizio alla fine. Il progetto la porta attraverso quattro fasi, ciascuna delle quali cambia un aspetto infrastrutturale lasciando invariato il codice di business:

1. **Scomposizione a microservizi** — sette container (cinque servizi Python/FastAPI, PostgreSQL, Redis) orchestrati con Docker Compose. I servizi comunicano in modo asincrono tramite Redis Streams; login e bonifici sono protetti rispettivamente da JWT (RS256) e firma digitale della transazione.
2. **Orchestrazione con Kubernetes** — stessi container portati su Kubernetes, con namespace dedicati, NetworkPolicy, HorizontalPodAutoscaler e un gateway nginx come unico punto d'ingresso TLS. Un generatore di bonifici concorrenti dimostra l'autoscaling reattivo sotto carico, osservabile su una dashboard Grafana.
3. **Sicurezza post-quantum** — copia speculare e isolata dell'intero stack con ML-KEM-768 (scambio di chiavi) e ML-DSA-65 (firme digitali) in configurazione ibrida TLS 1.3, affiancata a quella classica per un confronto sperimentale (latenza dell'handshake, costo di CPU, velocità di firma/verifica, dimensione delle chiavi).
4. **Migrazione su AWS** — lo stack post-quantum portato su una singola istanza EC2 con Docker Compose. Durabilità dei dati su due livelli indipendenti (volume EBS separato + backup automatico su S3 innescato all'arresto dell'istanza, tramite EventBridge → Lambda → SSM); handshake TLS ibrido verificato a livello di pacchetto con Wireshark su rete reale.

## Struttura del repository

```
.
├── docker-compose.yml        Stack applicativo classico locale — i 7 container (Capitolo 1)
├── demo.html                 Pagina web di test end-to-end, servita dal gateway su AWS (Appendice A.2)
│
├── docker/                   Sorgenti dei microservizi (Dockerfile + app.py + requirements.txt)
│   ├── auth-service/          account-service/  transfer-service/
│   ├── notification-service/  audit-service/         → versione classica (Capitoli 1-2)
│   ├── *-service-pq/                                  → stessa logica, versione post-quantum (Capitolo 3)
│   ├── classic-gateway/       nginx, TLS classico X25519 (Capitolo 2)
│   └── pq-gateway/            nginx (OQS), TLS ibrido X25519MLKEM768 (Capitoli 3-4)
│
├── k8s/                       Manifest Kubernetes dello stack classico (Capitolo 2)
├── k8s-pq/                    Manifest Kubernetes dello stack post-quantum, namespace isolati (Capitolo 3)
│
├── docker-ec2/                Compose + config del gateway per l'istanza EC2 (Capitolo 4):
│                               docker-compose.yml, nginx-pq-gateway.conf, lambda_backup.py,
│                               qbank-shutdown-delay.service
│
├── demo/
│   └── benchmark.py           Generatore di carico: stress test per l'HPA (Cap. 2) e
│                               confronto crittografico classico-vs-PQ (Cap. 3)
│
├── scripts/                   Script di supporto:
│                               build-images*.sh       build delle immagini Docker
│                               gen-rsa-keys.sh / gen-pq-keys.sh      generazione coppie di chiavi di firma
│                               gen-classic-certs.sh / gen-pq-certs.sh   certificati TLS dei gateway
│                               load-secrets*.sh        creazione dei Secret Kubernetes
│                               deploy-all.sh           applica tutti i manifest k8s
│                               ec2-userdata.sh          script cloud-init dell'istanza EC2 (Capitolo 4)
│
├── keys/                      Chiavi e certificati generati dagli script sopra
│
└── Progetto_Palumbo_Sangiovanni.pdf   Relazione d'esame completa (documento di riferimento)
```

## Suite di test

I test che validano il sistema (funzionale su Kubernetes ed end-to-end su AWS) sono documentati passo per passo nell'Appendice A della relazione, con i comandi usati e gli output ottenuti.
