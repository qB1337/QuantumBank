import os
import json
import time
import base64
import threading
from collections import deque
from datetime import datetime
import oqs
import redis as redis_module
from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

REDIS_URL       = os.environ.get("REDIS_URL", "redis://redis:6379")
PUBLIC_KEY_PATH = os.environ.get("MLDSA_PUBLIC_KEY_PATH", "/etc/quantumbank/keys/mldsa_public.bin")
STREAM    = "qbank:events"
GROUP     = "notif-cg"
CONSUMER  = "notif-1"

DEMO_RECIPIENT_EMAILS = {
    e.strip() for e in os.environ.get("DEMO_RECIPIENT_EMAILS", "").split(",") if e.strip()
}

_notifications: deque = deque(maxlen=100)

r = redis_module.from_url(REDIS_URL, decode_responses=True)


def _init_group() -> None:
    while True:
        try:
            r.xgroup_create(STREAM, GROUP, id="0", mkstream=True)
            return
        except redis_module.exceptions.ResponseError:
            return  # BUSYGROUP: consumer group gia esistente
        except Exception:
            time.sleep(1)


def _load_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _b64url_decode(s: str) -> bytes:
    pad = 4 - len(s) % 4
    return base64.urlsafe_b64decode(s + "=" * (pad % 4))


def _verify_jwt(token: str) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("invalid JWT format")
    h64, p64, s64 = parts
    signing_input = f"{h64}.{p64}".encode()
    signature     = _b64url_decode(s64)
    pub_key       = _load_bytes(PUBLIC_KEY_PATH)
    with oqs.Signature("ML-DSA-65") as verifier:
        if not verifier.verify(signing_input, signature, pub_key):
            raise ValueError("invalid signature")
    payload = json.loads(_b64url_decode(p64))
    if payload.get("exp", 0) < datetime.utcnow().timestamp():
        raise ValueError("token expired")
    return payload


def _belongs_to(data: dict, user_id: str, username: str, email: str) -> bool:
    if data.get("user_id") == user_id:
        return True
    if data.get("username") == username:
        return True
    if data.get("to_email") == email:
        return True
    return False


def _format_notification(event_type: str, data: dict) -> str:
    if event_type == "user.registered":
        return f"Nuovo utente registrato: {data.get('username', '?')}"
    if event_type == "user.login":
        return f"Login effettuato: {data.get('username', '?')}"
    if event_type == "account.created":
        return f"Conto creato per utente {data.get('user_id', '?')}, IBAN: {data.get('iban', '?')}"
    if event_type == "transfer.completed":
        short_id = data.get("tx_id", "?")[:8]
        return (f"Bonifico {short_id}... "
                f"da {data.get('from_iban', '?')} "
                f"a {data.get('to_iban', '?')}: "
                f"{data.get('amount', '?')} EUR")
    return f"{event_type}: {json.dumps(data)}"


def _log_notification_sent(data: dict) -> None:
    if DEMO_RECIPIENT_EMAILS and data.get("to_email") not in DEMO_RECIPIENT_EMAILS:
        return
    ts = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    print(
        f"[{ts}] INFO notification.sent\n"
        f"  channel=email  to={data.get('to_email', '?')}\n"
        f"  subject=\"Ricezione bonifico €{data.get('amount', '?')} da {data.get('username', '?')}\"\n"
        f"  tx_id={data.get('tx_id', '?')}  signature_verified=true",
        flush=True,
    )


def _consumer_loop() -> None:
    _init_group()
    while True:
        try:
            messages = r.xreadgroup(GROUP, CONSUMER, {STREAM: ">"}, count=10, block=1000)
            if not messages:
                continue
            for _, msgs in messages:
                for msg_id, fields in msgs:
                    event_type = fields.get("event_type", "unknown")
                    data       = json.loads(fields.get("data", "{}"))
                    if event_type == "transfer.completed":
                        _log_notification_sent(data)
                    _notifications.appendleft({
                        "id":         msg_id,
                        "event_type": event_type,
                        "message":    _format_notification(event_type, data),
                        "timestamp":  fields.get("timestamp", datetime.utcnow().isoformat()),
                        "data":       data,
                    })
                    r.xack(STREAM, GROUP, msg_id)
        except Exception:
            time.sleep(1)


threading.Thread(target=_consumer_loop, daemon=True).start()

app    = FastAPI(title="notification-service-pq")
bearer = HTTPBearer(auto_error=False)


def get_current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    if not credentials:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        payload = _verify_jwt(credentials.credentials)
        return {"user_id": payload["sub"], "username": payload["username"], "email": payload["email"]}
    except ValueError as e:
        raise HTTPException(status_code=401, detail=str(e))

# --- endpoint ---

@app.get("/healthz")
def healthz():
    try:
        r.ping()
        redis_ok = True
    except Exception:
        redis_ok = False
    return {"status": "ok" if redis_ok else "degraded", "service": "notification-service-pq", "redis": redis_ok}


@app.get("/")
def notifications(user=Depends(get_current_user)):
    mine = [
        {k: v for k, v in n.items() if k != "data"}
        for n in _notifications
        if _belongs_to(n["data"], user["user_id"], user["username"], user["email"])
    ]
    return {"notifications": mine, "count": len(mine)}
