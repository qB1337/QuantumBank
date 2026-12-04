# QuantumBank

QuantumBank è una banca fittizia **cloud-native** con sicurezza **post-quantum**, progetto d'esame per il corso **Cloud Platforms and Infrastructure-as-Code** del Prof. Roberto Canonico. ( Laurea Magistrale in Ingegneria Informatica, Università degli Studi di Napoli Federico II, A.A. 2025/2026 )

Per dettagli implementativi si rimanda al [pdf](./Progetto_Palumbo_Sangiovanni.pdf), incluso in questo repository come documento di riferimento: spiega ogni scelta progettuale, i test eseguiti e i risultati dei benchmark.

## Cosa fa il progetto, a grandi linee

La logica applicativa (cinque microservizi: autenticazione, conti, bonifici, notifiche, audit) resta la stessa dall'inizio alla fine. Il progetto la porta attraverso quattro fasi, ciascuna delle quali cambia un aspetto infrastrutturale lasciando invariato il codice di business:

1. **Scomposizione a microservizi** — sette container (cinque servizi Python/FastAPI, PostgreSQL, Redis) orchestrati con Docker Compose. I servizi comunicano in modo asincrono tramite Redis Streams; login e bonifici sono protetti rispettivamente da JWT (RS256) e firma digitale della transazione.
2. **Orchestrazione con Kubernetes** — stessi container portati su Kubernetes, con namespace dedicati, NetworkPolicy, HorizontalPodAutoscaler e un gateway nginx come unico punto d'ingresso TLS. Un generatore di bonifici concorrenti dimostra l'autoscaling reattivo sotto carico, osservabile su una dashboard Grafana.
3. **Sicurezza post-quantum** — copia speculare e isolata dell'intero stack con ML-KEM-768 (scambio di chiavi) e ML-DSA-65 (firme digitali) in configurazione ibrida TLS 1.3, affiancata a quella classica per un confronto sperimentale (latenza dell'handshake, costo di CPU, velocità di firma/verifica, dimensione delle chiavi).
4. **Migrazione su AWS** — lo stack post-quantum portato su una singola istanza EC2 con Docker Compose. Durabilità dei dati su due livelli indipendenti (volume EBS separato + backup automatico su S3 innescato all'arresto dell'istanza, tramite EventBridge → Lambda → SSM); handshake TLS ibrido verificato a livello di pacchetto con Wireshark su rete reale.

## Suite di test

I test che validano il sistema (funzionale su Kubernetes ed end-to-end su AWS) sono documentati passo per passo nell'Appendice A della relazione, con i comandi usati e gli output ottenuti.
