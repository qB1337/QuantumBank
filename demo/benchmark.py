#!/usr/bin/env python3
"""
qBank Benchmark

Sei modalita':

  --mode app-latency
      Confronta la latenza end-to-end, l'algoritmo e la dimensione di
      JWT/firma tra l'implementazione classica (RSA) e quella
      post-quantum (ML-DSA-65).

  --mode tls-latency
      Misura il tempo del solo handshake TLS, confrontando
      classic-gateway (X25519) e pq-gateway (X25519MLKEM768).

  --mode sign-throughput
      Misura firme e verifiche al secondo, confrontando RSA-4096 e
      ML-DSA-65 sulla stessa transazione sintetica.

  --mode key-generation
      Misura il tempo di generazione delle chiavi e la loro dimensione
      su disco: RSA-4096/X25519 (classico) contro ML-DSA-65/ML-KEM-768
      (post-quantum).

  --mode hpa-stress
      Genera un carico sostenuto di bonifici concorrenti per far
      scalare l'HorizontalPodAutoscaler, sul solo stack classico
      (l'unico con HPA configurato).

  --mode tcp-segmentation
      Misura quanti pacchetti TCP servono per completare l'handshake,
      classico contro post-quantum (il ClientHello ibrido e' piu'
      grande e supera la MTU standard).
"""

import argparse, base64, json, statistics, subprocess, sys, time
import urllib.request, urllib.error, ssl

# --- helpers ---

def _minikube_ip() -> str:
    try:
        return subprocess.check_output(["minikube", "ip"], text=True).strip()
    except Exception:
        return "127.0.0.1"


def _ssl_ctx_no_verify() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _http_post(url: str, body: dict, headers: dict | None = None) -> tuple[dict, float]:
    data = json.dumps(body).encode()
    req  = urllib.request.Request(url, data=data,
                                  headers={"Content-Type": "application/json", **(headers or {})},
                                  method="POST")
    ctx  = _ssl_ctx_no_verify() if url.startswith("https") else None
    t0   = time.perf_counter()
    with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
        result = json.loads(resp.read())
    elapsed = (time.perf_counter() - t0) * 1000  # ms
    return result, elapsed


def _http_get(url: str, token: str) -> tuple[dict, float]:
    req = urllib.request.Request(url,
                                 headers={"Authorization": f"Bearer {token}"},
                                 method="GET")
    ctx = _ssl_ctx_no_verify() if url.startswith("https") else None
    t0  = time.perf_counter()
    with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
        result = json.loads(resp.read())
    elapsed = (time.perf_counter() - t0) * 1000
    return result, elapsed


def _jwt_size(token: str) -> int:
    return len(token.encode())


def _jwt_payload(token: str) -> dict:
    parts = token.split(".")
    payload_b64 = parts[1]
    padding = "=" * (-len(payload_b64) % 4)
    return json.loads(base64.urlsafe_b64decode(payload_b64 + padding))


def _jwt_alg(token: str) -> str:
    parts = token.split(".")
    header_b64 = parts[0]
    padding = "=" * (-len(header_b64) % 4)
    return json.loads(base64.urlsafe_b64decode(header_b64 + padding)).get("alg", "?")


# --- benchmark logic ---

def _ensure_user(base_url: str, username: str, password: str) -> None:
    try:
        _http_post(f"{base_url}/auth/register",
                   {"username": username, "password": password})
    except urllib.error.HTTPError as e:
        if e.code not in (409, 422):  # 409 = already exists
            raise


def _login_once(base_url: str, username: str, password: str) -> str:
    resp, _ = _http_post(f"{base_url}/auth/login",
                         {"username": username, "password": password})
    return resp.get("access_token") or resp.get("token", "")


def _get_iban(base_url: str, token: str) -> str:
    resp, _ = _http_get(f"{base_url}/account/balance", token)
    return resp.get("iban", "")


def _bench_login(base_url: str, username: str, password: str, runs: int) -> dict:
    latencies = []
    token = None
    for _ in range(runs):
        resp, ms = _http_post(f"{base_url}/auth/login",
                              {"username": username, "password": password})
        latencies.append(ms)
        token = resp.get("access_token") or resp.get("token", "")
    return {
        "token": token,
        "latency_ms": latencies,
        "alg": _jwt_alg(token) if token else "?",
        "token_bytes": _jwt_size(token) if token else 0,
    }


def _bench_transfer(base_url: str, token: str, to_iban: str, runs: int) -> dict:
    latencies = []
    sig_sizes  = []
    for i in range(runs):
        body = {"to_iban": to_iban, "amount": round(0.01 + i * 0.001, 3),
                "description": f"bench-{i}"}
        try:
            resp, ms = _http_post(f"{base_url}/transfer/",
                                  body, {"Authorization": f"Bearer {token}"})
            latencies.append(ms)
            if "signature_size_bytes" in resp:
                sig_sizes.append(resp["signature_size_bytes"])
        except Exception as exc:
            print(f"  [warn] transfer {i} failed: {exc}")
    return {
        "latency_ms": latencies,
        "sig_sizes": sig_sizes,
    }


# --- reporting ---

def _stats(values: list[float]) -> dict:
    if not values:
        return {"n": 0, "mean": 0, "median": 0, "p95": 0, "min": 0, "max": 0}
    s = sorted(values)
    p95_idx = int(len(s) * 0.95)
    return {
        "n":      len(s),
        "mean":   statistics.mean(s),
        "median": statistics.median(s),
        "p95":    s[p95_idx],
        "min":    s[0],
        "max":    s[-1],
    }


def _print_table(title: str, rows: list[tuple]) -> None:
    print(f"\n{'═'*62}")
    print(f"  {title}")
    print(f"{'─'*62}")
    for label, rsa_val, pq_val in rows:
        print(f"  {label:<28}  {rsa_val:>12}  {pq_val:>12}")
    print(f"{'═'*62}")


def _fmt(v, unit="", decimals=1) -> str:
    if isinstance(v, float):
        return f"{v:.{decimals}f}{unit}"
    return f"{v}{unit}"


# --- app-latency ---

def run_app_latency(args):
    ip = _minikube_ip()
    rsa_url = args.rsa_url or f"https://{ip}:30343"
    pq_url  = args.pq_url  or f"https://{ip}:30443"
    runs    = args.runs

    print(f"\nQuantumBank Benchmark")
    print(f"  Classico (RSA)          : {rsa_url}")
    print(f"  Post-quantum (ML-DSA-65): {pq_url}")
    print(f"  Runs per test       : {runs}")

    USER1 = "bench_sender"
    USER2 = "bench_receiver"
    PASS  = "Bench@12345"

    print("\n[1/4] Registering test users on both stacks...")
    for url, label in [(rsa_url, "RSA"), (pq_url, "PQ ")]:
        for u in (USER1, USER2):
            try:
                _ensure_user(url, u, PASS)
            except Exception as e:
                print(f"  {label} {u}: {e}")
        print(f"  {label} stack: users ready")

    print("\n[prep] Fetching IBANs for transfer benchmark...")
    rsa_sender_token = _login_once(rsa_url, USER1, PASS)
    rsa_recv_token   = _login_once(rsa_url, USER2, PASS)
    rsa_recv_iban    = _get_iban(rsa_url, rsa_recv_token)
    pq_sender_token  = _login_once(pq_url,  USER1, PASS)
    pq_recv_token    = _login_once(pq_url,  USER2, PASS)
    pq_recv_iban     = _get_iban(pq_url,  pq_recv_token)
    print(f"  RSA receiver IBAN: {rsa_recv_iban or '(not found)'}")
    print(f"  PQ  receiver IBAN: {pq_recv_iban  or '(not found)'}")

    print(f"\n[2/4] Login benchmark ({runs} runs each)...")
    rsa_login = _bench_login(rsa_url, USER1, PASS, runs)
    print(f"  RSA done  — alg={rsa_login['alg']}, token={rsa_login['token_bytes']} bytes")
    pq_login  = _bench_login(pq_url,  USER1, PASS, runs)
    print(f"  PQ  done  — alg={pq_login['alg']}, token={pq_login['token_bytes']} bytes")

    rsa_login_stats = _stats(rsa_login["latency_ms"])
    pq_login_stats  = _stats(pq_login["latency_ms"])

    print(f"\n[3/4] Transfer benchmark ({runs} runs each)...")
    rsa_xfer = _bench_transfer(rsa_url, rsa_login["token"], rsa_recv_iban, runs)
    pq_xfer  = _bench_transfer(pq_url,  pq_login["token"],  pq_recv_iban,  runs)
    rsa_xfer_stats = _stats(rsa_xfer["latency_ms"])
    pq_xfer_stats  = _stats(pq_xfer["latency_ms"])

    print("\n[4/4] Results")

    _print_table("JWT TOKEN", [
        ("Algorithm",          rsa_login["alg"],              pq_login["alg"]),
        ("Token size (bytes)", _fmt(rsa_login["token_bytes"]), _fmt(pq_login["token_bytes"])),
        ("Signature part size",
         _fmt(len(rsa_login["token"].split(".")[2]) if rsa_login["token"] else 0, " B"),
         _fmt(len(pq_login["token"].split(".")[2])  if pq_login["token"]  else 0, " B")),
    ])

    _print_table("LOGIN LATENCY (ms)", [
        ("Mean",   _fmt(rsa_login_stats["mean"],   " ms"), _fmt(pq_login_stats["mean"],   " ms")),
        ("Median", _fmt(rsa_login_stats["median"], " ms"), _fmt(pq_login_stats["median"], " ms")),
        ("p95",    _fmt(rsa_login_stats["p95"],    " ms"), _fmt(pq_login_stats["p95"],    " ms")),
        ("Min",    _fmt(rsa_login_stats["min"],    " ms"), _fmt(pq_login_stats["min"],    " ms")),
        ("Max",    _fmt(rsa_login_stats["max"],    " ms"), _fmt(pq_login_stats["max"],    " ms")),
    ])

    _print_table("TRANSFER LATENCY (ms)", [
        ("Mean",   _fmt(rsa_xfer_stats["mean"],   " ms"), _fmt(pq_xfer_stats["mean"],   " ms")),
        ("Median", _fmt(rsa_xfer_stats["median"], " ms"), _fmt(pq_xfer_stats["median"], " ms")),
        ("p95",    _fmt(rsa_xfer_stats["p95"],    " ms"), _fmt(pq_xfer_stats["p95"],    " ms")),
    ])

    if rsa_xfer["sig_sizes"] or pq_xfer["sig_sizes"]:
        rsa_avg_sig = statistics.mean(rsa_xfer["sig_sizes"]) if rsa_xfer["sig_sizes"] else 0
        pq_avg_sig  = statistics.mean(pq_xfer["sig_sizes"])  if pq_xfer["sig_sizes"]  else 0
        _print_table("TRANSACTION SIGNATURE SIZE", [
            ("Average sig bytes",
             _fmt(rsa_avg_sig, " B", 0),
             _fmt(pq_avg_sig,  " B", 0)),
        ])

    # Overhead ratio
    if rsa_login_stats["mean"] and pq_login_stats["mean"]:
        ratio = pq_login_stats["mean"] / rsa_login_stats["mean"]
        print(f"\n  PQ overhead on login: {ratio:.2f}x vs RSA")
    if rsa_xfer_stats["mean"] and pq_xfer_stats["mean"]:
        ratio = pq_xfer_stats["mean"] / rsa_xfer_stats["mean"]
        print(f"  PQ overhead on transfer: {ratio:.2f}x vs RSA")

    print()


# --- tls-latency ---
#
# Pod effimero dentro al cluster: il DNS interno dei Service non e'
# raggiungibile da WSL/Windows.

TLS_GATEWAYS = {
    "classico": {
        "url": "https://classic-gateway.ingress.svc.cluster.local/auth/healthz",
        "curve": "X25519",
    },
    "pq": {
        "url": "https://pq-gateway.ingress.svc.cluster.local/auth/healthz",
        "curve": "X25519MLKEM768",
    },
}

PUSHGATEWAY_URL = "http://pushgateway.monitoring.svc.cluster.local:9091"
TLS_BENCHMARK_JOB = "qbank_tls_benchmark"


def _run_handshake_batch(name, cfg, n, timeout_per_request=5):
    """Esegue N handshake TLS in un unico pod effimero. Ritorna la lista dei
    tempi (secondi) misurati da curl, uno per iterazione riuscita."""
    loop = (
        f'> /tmp/results; '
        f'for i in $(seq 1 {n}); do '
        f'curl -s -k -o /dev/null --max-time {timeout_per_request} '
        f'-w "%{{time_appconnect}}\\n" '
        f'--curves {cfg["curve"]} '
        f'{cfg["url"]} >> /tmp/results; '
        f'done; '
        f'cat /tmp/results'
    )
    pod_name = f"qbank-benchmark-{name}-{int(time.time())}"
    cmd = [
        "kubectl", "run", pod_name,
        "--rm", "-i", "--restart=Never",
        "--image=openquantumsafe/curl",
        "--labels=role=qbank-benchmark",
        "--env=OPENSSL_CONF=/opt/oqssa/ssl/openssl.cnf",
        "--", "sh", "-c", loop,
    ]
    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=n * timeout_per_request + 120,
        )
    except subprocess.TimeoutExpired:
        print(f"[{name}] TIMEOUT: il pod non ha risposto in tempo", file=sys.stderr)
        return []

    if result.returncode != 0:
        print(f"[{name}] ERRORE kubectl run (exit {result.returncode}):\n{result.stderr}",
              file=sys.stderr)

    times = []
    for line in result.stdout.splitlines():
        line = line.strip()
        try:
            times.append(float(line))
        except ValueError:
            continue  # riga non numerica (output di kubectl, non di curl)
    return times


def _summarize_times(times):
    if not times:
        return None
    s = sorted(times)
    return {
        "avg": statistics.mean(s),
        "p50": s[len(s) // 2],
        "p95": s[min(int(len(s) * 0.95), len(s) - 1)],
        "min": s[0],
        "max": s[-1],
    }


def _push_tls_results(job, results):
    lines = []
    for gateway, stats in results.items():
        if stats is None:
            continue
        for stat_name, value in stats.items():
            lines.append(
                f'qbank_tls_handshake_seconds{{gateway="{gateway}",stat="{stat_name}"}} {value}'
            )
    if not lines:
        print("Nessun dato da inviare al Pushgateway (tutte le misure sono fallite).",
              file=sys.stderr)
        return False
    body = "\n".join(lines) + "\n"

    # Stesso motivo di tls-latency (DNS interno non raggiungibile da fuori).
    pod_name = f"qbank-benchmark-push-{int(time.time())}"
    cmd = [
        "kubectl", "run", pod_name,
        "--rm", "-i", "--restart=Never",
        "--image=openquantumsafe/curl",
        "--labels=role=qbank-benchmark",
        "--", "sh", "-c",
        f'curl -s -o /dev/null -w "%{{http_code}}" --data-binary @- '
        f'{PUSHGATEWAY_URL}/metrics/job/{job}',
    ]
    try:
        result = subprocess.run(cmd, input=body, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        print("[push] TIMEOUT: il pod non ha risposto in tempo", file=sys.stderr)
        return False

    # Output misto a messaggi di kubectl: cerchiamo la sottostringa, non
    # un'uguaglianza esatta.
    ok = "200" in result.stdout
    if not ok:
        print(f"[push] kubectl exit={result.returncode}", file=sys.stderr)
        print(f"[push] stdout: {result.stdout!r}", file=sys.stderr)
        print(f"[push] stderr: {result.stderr!r}", file=sys.stderr)
    return ok


def run_tls_latency(args):
    results = {}
    names = list(TLS_GATEWAYS.items())
    for i, (name, cfg) in enumerate(names):
        print(f"Misuro {args.samples} handshake contro {name} ({cfg['curve']})...")
        times = _run_handshake_batch(name, cfg, args.samples)
        stats = _summarize_times(times)
        results[name] = stats
        n_ok = len(times)
        if stats:
            print(f"  {name}: avg={stats['avg']*1000:.1f}ms  "
                  f"p50={stats['p50']*1000:.1f}ms  p95={stats['p95']*1000:.1f}ms  "
                  f"min={stats['min']*1000:.1f}ms  max={stats['max']*1000:.1f}ms  "
                  f"(campioni validi: {n_ok}/{args.samples})")
        else:
            print(f"  {name}: NESSUN campione valido ({n_ok}/{args.samples})")
        if i < len(names) - 1:
            print("  pausa di 180s prima del prossimo gateway (da' tempo alla curva CPU su Grafana di scendere)...")
            time.sleep(180)

    if not args.no_push:
        ok = _push_tls_results(TLS_BENCHMARK_JOB, results)
        print(f"Pushgateway: {'OK' if ok else 'ERRORE nell invio'}")
    return results


# --- sign-throughput ---
#
# Gira dentro al pod reale di transfer-service (kubectl exec): serve la
# stessa chiave privata montata dal Secret.

SIGN_TARGETS = {
    "classico": {"namespace": "app", "deployment": "transfer-service"},
    "pq": {"namespace": "app-pq", "deployment": "pq-transfer-service"},
}

_RSA_SCRIPT = '''
import time, json, os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key

priv_path = os.environ.get("JWT_PRIVATE_KEY_PATH", "/etc/quantumbank/keys/private.pem")
pub_path = os.environ.get("JWT_PUBLIC_KEY_PATH", "/etc/quantumbank/keys/public.pem")
with open(priv_path, "rb") as f:
    priv = load_pem_private_key(f.read(), password=None)
with open(pub_path, "rb") as f:
    pub = load_pem_public_key(f.read())

message = json.dumps({"to_iban": "IT60X0542811101000000123456", "amount": 100.0, "description": "bench"}, sort_keys=True).encode()
N = __N__

t0 = time.perf_counter()
sigs = [priv.sign(message, padding.PKCS1v15(), hashes.SHA256()) for _ in range(N)]
t_sign = time.perf_counter() - t0

t0 = time.perf_counter()
for s in sigs:
    pub.verify(s, message, padding.PKCS1v15(), hashes.SHA256())
t_verify = time.perf_counter() - t0

print(f"SIGN_PER_SEC={N/t_sign:.2f}")
print(f"VERIFY_PER_SEC={N/t_verify:.2f}")
'''

_MLDSA_SCRIPT = '''
import time, json, os, oqs

priv_path = os.environ.get("MLDSA_PRIVATE_KEY_PATH", "/etc/quantumbank/keys/mldsa_private.bin")
pub_path = os.environ.get("MLDSA_PUBLIC_KEY_PATH", "/etc/quantumbank/keys/mldsa_public.bin")
with open(priv_path, "rb") as f:
    priv = f.read()
with open(pub_path, "rb") as f:
    pub = f.read()

message = json.dumps({"to_iban": "IT60X0542811101000000123456", "amount": 100.0, "description": "bench"}, sort_keys=True).encode()
N = __N__

t0 = time.perf_counter()
with oqs.Signature("ML-DSA-65", priv) as signer:
    sigs = [signer.sign(message) for _ in range(N)]
t_sign = time.perf_counter() - t0

t0 = time.perf_counter()
with oqs.Signature("ML-DSA-65") as verifier:
    for s in sigs:
        verifier.verify(message, s, pub)
t_verify = time.perf_counter() - t0

print(f"SIGN_PER_SEC={N/t_sign:.2f}")
print(f"VERIFY_PER_SEC={N/t_verify:.2f}")
'''

SIGN_SCRIPTS = {"classico": _RSA_SCRIPT, "pq": _MLDSA_SCRIPT}
SIGN_BENCHMARK_JOB = "qbank_sign_benchmark"


def _run_sign_batch(name, target, n, timeout=60):
    script = SIGN_SCRIPTS[name].replace("__N__", str(n))
    cmd = [
        "kubectl", "exec", "-n", target["namespace"],
        f"deploy/{target['deployment']}", "--",
        "python3", "-c", script,
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        print(f"[{name}] TIMEOUT durante il benchmark di firma", file=sys.stderr)
        return None
    if result.returncode != 0:
        print(f"[{name}] ERRORE kubectl exec (exit {result.returncode}):\n{result.stderr}",
              file=sys.stderr)
        return None
    stats = {}
    for line in result.stdout.splitlines():
        if "=" in line:
            key, _, value = line.strip().partition("=")
            try:
                stats[key] = float(value)
            except ValueError:
                continue
    return stats or None


def _push_sign_results(job, results):
    lines = []
    for gateway, stats in results.items():
        if not stats:
            continue
        if "SIGN_PER_SEC" in stats:
            lines.append(f'qbank_sign_ops_per_second{{gateway="{gateway}",op="sign"}} {stats["SIGN_PER_SEC"]}')
        if "VERIFY_PER_SEC" in stats:
            lines.append(f'qbank_sign_ops_per_second{{gateway="{gateway}",op="verify"}} {stats["VERIFY_PER_SEC"]}')
    if not lines:
        print("Nessun dato da inviare al Pushgateway (tutte le misure sono fallite).", file=sys.stderr)
        return False
    body = "\n".join(lines) + "\n"
    pod_name = f"qbank-benchmark-push-{int(time.time())}"
    cmd = [
        "kubectl", "run", pod_name,
        "--rm", "-i", "--restart=Never",
        "--image=openquantumsafe/curl",
        "--labels=role=qbank-benchmark",
        "--", "sh", "-c",
        f'curl -s -o /dev/null -w "%{{http_code}}" --data-binary @- '
        f'{PUSHGATEWAY_URL}/metrics/job/{job}',
    ]
    try:
        result = subprocess.run(cmd, input=body, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        return False
    return "200" in result.stdout


def run_sign_throughput(args):
    results = {}
    for name, target in SIGN_TARGETS.items():
        print(f"Misuro {args.samples} firme+verifiche su {name} "
              f"({target['namespace']}/{target['deployment']})...")
        stats = _run_sign_batch(name, target, args.samples)
        results[name] = stats
        if stats:
            print(f"  {name}: {stats.get('SIGN_PER_SEC', 0):.1f} firme/sec, "
                  f"{stats.get('VERIFY_PER_SEC', 0):.1f} verifiche/sec")
        else:
            print(f"  {name}: FALLITO")

    if not args.no_push:
        ok = _push_sign_results(SIGN_BENCHMARK_JOB, results)
        print(f"Pushgateway: {'OK' if ok else 'ERRORE nell invio'}")
    return results


# --- key-generation ---
#
# Stessa architettura di sign-throughput. Misura anche la dimensione reale
# dei file di chiave gia' deployati, non chiavi generate al volo.

KEYGEN_TARGETS = {
    "classico": {"namespace": "app", "deployment": "transfer-service"},
    "pq": {"namespace": "app-pq", "deployment": "pq-transfer-service"},
}

_RSA_X25519_KEYGEN_SCRIPT = '''
import time, os
from cryptography.hazmat.primitives.asymmetric import rsa, x25519

N_RSA = 10
t0 = time.perf_counter()
for _ in range(N_RSA):
    rsa.generate_private_key(public_exponent=65537, key_size=4096)
t_rsa = time.perf_counter() - t0

N_X25519 = 1000
t0 = time.perf_counter()
for _ in range(N_X25519):
    x25519.X25519PrivateKey.generate()
t_x25519 = time.perf_counter() - t0

priv_path = os.environ.get("JWT_PRIVATE_KEY_PATH", "/etc/quantumbank/keys/private.pem")
pub_path = os.environ.get("JWT_PUBLIC_KEY_PATH", "/etc/quantumbank/keys/public.pem")

print(f"RSA4096_KEYGEN_MS={(t_rsa/N_RSA)*1000:.2f}")
print(f"X25519_KEYGEN_MS={(t_x25519/N_X25519)*1000:.4f}")
print(f"PRIVATE_KEY_BYTES={os.path.getsize(priv_path)}")
print(f"PUBLIC_KEY_BYTES={os.path.getsize(pub_path)}")
'''

_MLDSA_MLKEM_KEYGEN_SCRIPT = '''
import time, os, oqs

N_MLDSA = 200
t0 = time.perf_counter()
for _ in range(N_MLDSA):
    with oqs.Signature("ML-DSA-65") as signer:
        signer.generate_keypair()
t_mldsa = time.perf_counter() - t0

N_MLKEM = 200
t0 = time.perf_counter()
for _ in range(N_MLKEM):
    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        kem.generate_keypair()
t_mlkem = time.perf_counter() - t0

priv_path = os.environ.get("MLDSA_PRIVATE_KEY_PATH", "/etc/quantumbank/keys/mldsa_private.bin")
pub_path = os.environ.get("MLDSA_PUBLIC_KEY_PATH", "/etc/quantumbank/keys/mldsa_public.bin")

print(f"MLDSA65_KEYGEN_MS={(t_mldsa/N_MLDSA)*1000:.4f}")
print(f"MLKEM768_KEYGEN_MS={(t_mlkem/N_MLKEM)*1000:.4f}")
print(f"PRIVATE_KEY_BYTES={os.path.getsize(priv_path)}")
print(f"PUBLIC_KEY_BYTES={os.path.getsize(pub_path)}")
'''

KEYGEN_SCRIPTS = {"classico": _RSA_X25519_KEYGEN_SCRIPT, "pq": _MLDSA_MLKEM_KEYGEN_SCRIPT}
KEYGEN_BENCHMARK_JOB = "qbank_keygen_benchmark"


def _run_keygen_batch(name, target, timeout=60):
    script = KEYGEN_SCRIPTS[name]
    cmd = [
        "kubectl", "exec", "-n", target["namespace"],
        f"deploy/{target['deployment']}", "--",
        "python3", "-c", script,
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        print(f"[{name}] TIMEOUT durante il benchmark di generazione chiavi", file=sys.stderr)
        return None
    if result.returncode != 0:
        print(f"[{name}] ERRORE kubectl exec (exit {result.returncode}):\n{result.stderr}",
              file=sys.stderr)
        return None
    stats = {}
    for line in result.stdout.splitlines():
        if "=" in line:
            key, _, value = line.strip().partition("=")
            try:
                stats[key] = float(value)
            except ValueError:
                continue
    return stats or None


def _push_keygen_results(job, results):
    lines = []
    algo_by_gateway = {
        "classico": [("RSA-4096", "RSA4096_KEYGEN_MS"), ("X25519", "X25519_KEYGEN_MS")],
        "pq": [("ML-DSA-65", "MLDSA65_KEYGEN_MS"), ("ML-KEM-768", "MLKEM768_KEYGEN_MS")],
    }
    for gateway, stats in results.items():
        if not stats:
            continue
        for algo, key in algo_by_gateway[gateway]:
            if key in stats:
                lines.append(f'qbank_keygen_milliseconds{{gateway="{gateway}",algo="{algo}"}} {stats[key]}')
        if "PRIVATE_KEY_BYTES" in stats:
            lines.append(f'qbank_key_file_bytes{{gateway="{gateway}",key="private"}} {stats["PRIVATE_KEY_BYTES"]}')
        if "PUBLIC_KEY_BYTES" in stats:
            lines.append(f'qbank_key_file_bytes{{gateway="{gateway}",key="public"}} {stats["PUBLIC_KEY_BYTES"]}')
    if not lines:
        print("Nessun dato da inviare al Pushgateway (tutte le misure sono fallite).", file=sys.stderr)
        return False
    body = "\n".join(lines) + "\n"
    pod_name = f"qbank-benchmark-push-{int(time.time())}"
    cmd = [
        "kubectl", "run", pod_name,
        "--rm", "-i", "--restart=Never",
        "--image=openquantumsafe/curl",
        "--labels=role=qbank-benchmark",
        "--", "sh", "-c",
        f'curl -s -o /dev/null -w "%{{http_code}}" --data-binary @- '
        f'{PUSHGATEWAY_URL}/metrics/job/{job}',
    ]
    try:
        result = subprocess.run(cmd, input=body, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        return False
    return "200" in result.stdout


def run_key_generation(args):
    results = {}
    for name, target in KEYGEN_TARGETS.items():
        print(f"Misuro generazione chiavi su {name} ({target['namespace']}/{target['deployment']})...")
        stats = _run_keygen_batch(name, target)
        results[name] = stats
        if stats:
            if name == "classico":
                print(f"  RSA-4096: {stats.get('RSA4096_KEYGEN_MS', 0):.2f} ms/chiave, "
                      f"X25519: {stats.get('X25519_KEYGEN_MS', 0):.4f} ms/chiave")
            else:
                print(f"  ML-DSA-65: {stats.get('MLDSA65_KEYGEN_MS', 0):.4f} ms/chiave, "
                      f"ML-KEM-768: {stats.get('MLKEM768_KEYGEN_MS', 0):.4f} ms/chiave")
            print(f"  Chiave privata su disco: {stats.get('PRIVATE_KEY_BYTES', 0):.0f} B, "
                  f"pubblica: {stats.get('PUBLIC_KEY_BYTES', 0):.0f} B")
        else:
            print(f"  {name}: FALLITO")

    if not args.no_push:
        ok = _push_keygen_results(KEYGEN_BENCHMARK_JOB, results)
        print(f"Pushgateway: {'OK' if ok else 'ERRORE nell invio'}")
    return results


# --- hpa-stress ---
#
# Gira solo sullo stack classico (l'unico con HPA configurato): l'obiettivo
# e' l'elasticita' di Kubernetes, non il confronto classico vs pq.

_HPA_STRESS_SCRIPT = '''
import json, threading, time, urllib.request, urllib.error

AUTH_URL = "http://auth-service.app.svc.cluster.local:8080"
ACCOUNT_URL = "http://account-service.app.svc.cluster.local:8081"
TRANSFER_URL = "http://transfer-service.app.svc.cluster.local:8082"

PASSWORD = "LoadTest@2026"
DURATION_S = __DURATION__
CONCURRENCY = __CONCURRENCY__

def http_post(url, body, token=None):
    data = json.dumps(body).encode()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())

def http_get(url, token):
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + token})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())

def ensure_user(username, email):
    try:
        http_post(AUTH_URL + "/register", {"username": username, "password": PASSWORD, "email": email})
    except urllib.error.HTTPError as e:
        if e.code != 409:
            raise

# Ogni thread ha la propria coppia: con una sola coppia condivisa
# misureremmo la contesa sul DB, non la capacita' dei pod.
def setup_pair(i):
    sender = "loadtest_sender_" + str(i)
    receiver = "loadtest_receiver_" + str(i)
    ensure_user(sender, "loadtest-sender-" + str(i) + "@test.local")
    ensure_user(receiver, "loadtest-receiver-" + str(i) + "@test.local")
    sender_token = http_post(AUTH_URL + "/login", {"username": sender, "password": PASSWORD})["token"]
    receiver_token = http_post(AUTH_URL + "/login", {"username": receiver, "password": PASSWORD})["token"]
    receiver_iban = http_get(ACCOUNT_URL + "/balance", receiver_token)["iban"]
    http_get(ACCOUNT_URL + "/balance", sender_token)  # forza la creazione lazy del conto mittente
    return (sender_token, receiver_iban)

# Un fallimento isolato nel setup (es. blip transitorio) riprova una volta,
# poi salta la coppia.
pairs = []
skipped = 0
for i in range(CONCURRENCY):
    try:
        pairs.append(setup_pair(i))
    except Exception:
        time.sleep(0.5)
        try:
            pairs.append(setup_pair(i))
        except Exception as e2:
            skipped += 1
            print("Setup coppia " + str(i) + " fallito, salto: " + str(e2))

if not pairs:
    raise SystemExit("Nessuna coppia disponibile dopo il setup, impossibile avviare il carico.")

print("Setup completato: " + str(len(pairs)) + "/" + str(CONCURRENCY) + " coppie mittente/destinatario pronte" +
      (" (" + str(skipped) + " saltate)" if skipped else ""))

stop_at = time.time() + DURATION_S
counters = {"ok": 0, "fail": 0}
fail_reasons = {}
fail_examples = {}
lock = threading.Lock()

def worker(sender_token, receiver_iban):
    i = 0
    while time.time() < stop_at:
        i += 1
        try:
            http_post(TRANSFER_URL + "/", {"to_iban": receiver_iban, "amount": 0.01, "description": "load-" + str(i)}, sender_token)
            with lock:
                counters["ok"] += 1
        except urllib.error.HTTPError as e:
            try:
                detail = e.read().decode()[:200]
            except Exception:
                detail = ""
            key = "http_" + str(e.code)
            with lock:
                counters["fail"] += 1
                fail_reasons[key] = fail_reasons.get(key, 0) + 1
                fail_examples.setdefault(key, detail)
        except Exception as e:
            key = type(e).__name__
            with lock:
                counters["fail"] += 1
                fail_reasons[key] = fail_reasons.get(key, 0) + 1
                fail_examples.setdefault(key, str(e)[:200])

print("Avvio " + str(len(pairs)) + " thread per " + str(DURATION_S) + " secondi...")
threads = [threading.Thread(target=worker, args=pair) for pair in pairs]
t_start = time.time()
for t in threads:
    t.start()
for t in threads:
    t.join()
elapsed = time.time() - t_start

print("OK=" + str(counters["ok"]))
print("FAIL=" + str(counters["fail"]))
print("TPS=" + str(round(counters["ok"] / elapsed, 1)))
print("FAIL_DETTAGLIO=" + json.dumps(fail_reasons))
for k, v in fail_examples.items():
    print("  " + k + ": " + v)
'''


def run_hpa_stress(args):
    script = (_HPA_STRESS_SCRIPT
              .replace("__DURATION__", str(args.duration))
              .replace("__CONCURRENCY__", str(args.concurrent)))
    stress_pod_name = f"qbank-benchmark-stress-{int(time.time())}"
    cmd = [
        "kubectl", "run", stress_pod_name,
        "--rm", "-i", "--restart=Never",
        "--image=python:3.12-slim",
        "--labels=role=qbank-benchmark",
        "--", "python3", "-c", script,
    ]
    print(f"Genero carico su transfer-service per {args.duration}s con {args.concurrent} thread concorrenti...")
    print("Nel frattempo osserva in un'altra finestra:")
    print("  kubectl get hpa -n app --watch")
    print("  kubectl get pods -n app -l app=transfer-service --watch")
    try:
        # +300s di margine: setup di fino a CONCURRENCY*2 utenti con bcrypt.
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=args.duration + 300)
    except subprocess.TimeoutExpired:
        print("TIMEOUT durante il test di carico", file=sys.stderr)
        return None
    print(result.stdout)
    if result.returncode != 0:
        print(f"ERRORE (exit {result.returncode}):\n{result.stderr}", file=sys.stderr)
        return None

    return result.stdout


# --- tcp-segmentation ---
#
# Il ClientHello ibrido supera la MTU, quello classico no -- su TCP questo
# diventa segmentazione, non vera frammentazione IP. Cattura dentro al
# cluster (stesso motivo di tls-latency).

IP_FRAG_TARGETS = {
    "classico": "https://classic-gateway.ingress.svc.cluster.local/auth/healthz",
    "pq": "https://pq-gateway.ingress.svc.cluster.local/auth/healthz",
}

TCP_SEG_BENCHMARK_JOB = "qbank_tcp_segmentation_benchmark"

_TCP_SEG_SCRIPT = '''
URL="__URL__"
SAMPLES=__SAMPLES__

echo "MTU pod (eth0): $(ip link show eth0 | grep -o 'mtu [0-9]*')"

counts=""
for i in $(seq 1 $SAMPLES); do
    rm -f /tmp/cap.pcap
    tcpdump -i eth0 -U -w /tmp/cap.pcap "tcp port 443" >/tmp/tcpdump.log 2>&1 &
    TPID=$!
    sleep 2
    curl -k -s -o /dev/null -w "  curl: HTTP=%{http_code} connect=%{time_connect}s tls=%{time_appconnect}s\\n" --max-time 5 "$URL"
    sleep 1
    kill $TPID 2>/dev/null
    wait $TPID 2>/dev/null
    n=$(tcpdump -r /tmp/cap.pcap 2>&1 | wc -l)
    maxlen=$(tcpdump -r /tmp/cap.pcap 2>/dev/null | grep -oE 'length [0-9]+' | awk '{print $2}' | sort -n | tail -1)
    counts="$counts $n"
    echo "  campione $i: $n pacchetti, il piu grande $maxlen byte"
done
echo "COUNTS=$counts"
'''


def _run_tcp_seg_batch(name, url, samples, timeout=120):
    script = _TCP_SEG_SCRIPT.replace("__URL__", url).replace("__SAMPLES__", str(samples))
    pod_name = f"qbank-benchmark-tcpseg-{name}-{int(time.time())}"
    cmd = [
        "kubectl", "run", pod_name,
        "--rm", "-i", "--restart=Never",
        "--image=nicolaka/netshoot",
        "--labels=role=qbank-benchmark",
        "--", "sh", "-c", script,
    ]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        print(f"[{name}] TIMEOUT durante la cattura", file=sys.stderr)
        return None
    print(result.stdout)
    if result.returncode != 0:
        print(f"[{name}] ERRORE (exit {result.returncode}):\n{result.stderr}", file=sys.stderr)
        return None
    counts = []
    for line in result.stdout.splitlines():
        if line.startswith("COUNTS="):
            counts = [int(x) for x in line[len("COUNTS="):].split() if x.isdigit()]
    return counts or None


def _push_tcp_seg_results(job, results):
    lines = []
    for gateway, counts in results.items():
        if not counts:
            continue
        avg = sum(counts) / len(counts)
        lines.append(f'qbank_tcp_segments_avg{{gateway="{gateway}"}} {avg}')
    if not lines:
        print("Nessun dato da inviare al Pushgateway (tutte le misure sono fallite).", file=sys.stderr)
        return False
    body = "\n".join(lines) + "\n"
    pod_name = f"qbank-benchmark-push-{int(time.time())}"
    cmd = [
        "kubectl", "run", pod_name,
        "--rm", "-i", "--restart=Never",
        "--image=openquantumsafe/curl",
        "--labels=role=qbank-benchmark",
        "--", "sh", "-c",
        f'curl -s -o /dev/null -w "%{{http_code}}" --data-binary @- '
        f'{PUSHGATEWAY_URL}/metrics/job/{job}',
    ]
    try:
        result = subprocess.run(cmd, input=body, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        return False
    return "200" in result.stdout


def run_tcp_segmentation(args):
    results = {}
    for name, url in IP_FRAG_TARGETS.items():
        print(f"Catturo {args.samples} handshake su {name} ({url})...")
        counts = _run_tcp_seg_batch(name, url, args.samples)
        results[name] = counts
        if counts:
            avg = sum(counts) / len(counts)
            print(f"{name}: campioni={counts} -> media {avg:.1f} pacchetti/handshake")
        else:
            print(f"{name}: FALLITO")

    if not args.no_push:
        ok = _push_tcp_seg_results(TCP_SEG_BENCHMARK_JOB, results)
        print(f"Pushgateway: {'OK' if ok else 'ERRORE nell invio'}")
    return results


# --- main ---

def main():
    ap = argparse.ArgumentParser(description="qBank -- benchmark")
    ap.add_argument("--mode",
                    choices=["app-latency", "tls-latency", "sign-throughput",
                             "key-generation", "hpa-stress", "tcp-segmentation"],
                    default="app-latency",
                    help="app-latency: login/transfer via NodePort (storico); "
                         "tls-latency: solo handshake TLS via pod effimero; "
                         "sign-throughput: firme/verifiche al secondo via kubectl exec; "
                         "key-generation: tempo di generazione chiavi + dimensione su disco; "
                         "hpa-stress: carico sostenuto per far scalare l'HPA (solo classico); "
                         "tcp-segmentation: pacchetti TCP per handshake, classico vs pq "
                         "(usa --samples 5, i conteggi sono stabili, non serve un campione grande)")
    # opzioni per --mode app-latency
    ap.add_argument("--rsa-url", default=None,
                    help="[app-latency] Base URL of the classic (RSA) stack")
    ap.add_argument("--pq-url",  default=None,
                    help="[app-latency] Base URL of the post-quantum (PQ) stack")
    ap.add_argument("--runs", type=int, default=50,
                    help="[app-latency] Number of requests per test (default: 50)")
    # opzioni per --mode tls-latency e sign-throughput
    ap.add_argument("--samples", type=int, default=30,
                    help="[tls-latency: 30 default] handshake per gateway; "
                         "[sign-throughput: usa --samples 200] firme+verifiche per gateway")
    # opzioni per --mode hpa-stress
    ap.add_argument("--duration", type=int, default=120,
                    help="[hpa-stress] durata del carico in secondi (default: 120)")
    ap.add_argument("--concurrent", type=int, default=20,
                    help="[hpa-stress] thread concorrenti che generano bonifici (default: 20)")
    ap.add_argument("--no-push", action="store_true",
                    help="[tls-latency/sign-throughput/key-generation] stampa solo i "
                         "risultati, non spingerli al Pushgateway")
    args = ap.parse_args()

    if args.mode == "tls-latency":
        run_tls_latency(args)
    elif args.mode == "sign-throughput":
        run_sign_throughput(args)
    elif args.mode == "key-generation":
        run_key_generation(args)
    elif args.mode == "hpa-stress":
        run_hpa_stress(args)
    elif args.mode == "tcp-segmentation":
        run_tcp_segmentation(args)
    else:
        run_app_latency(args)


if __name__ == "__main__":
    main()
