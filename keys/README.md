# keys/

Le chiavi e i certificati reali non sono inclusi nel repository e si generano in locale con gli script in `scripts/`:

```bash
./scripts/gen-rsa-keys.sh      # private.pem, public.pem — JWT classico (RS256)
./scripts/gen-pq-keys.sh       # mldsa_private.bin, mldsa_public.bin — firme post-quantum (ML-DSA-65)
./scripts/gen-classic-certs.sh # classic-gateway.crt, classic-gateway.key — TLS classico
./scripts/gen-pq-certs.sh      # pq-gateway.crt, pq-gateway.key — TLS post-quantum
```
