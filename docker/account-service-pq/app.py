import os
import json
import base64
import random
import string
import oqs
import redis as _redis_lib
from datetime import datetime
from decimal import Decimal
from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy import create_engine, Column, Integer, String, DateTime, Numeric, ForeignKey, text, func
from sqlalchemy.orm import declarative_base, sessionmaker, Session

DATABASE_URL    = os.environ.get("DATABASE_URL",          "postgresql://qbank:123qbank@db:5432/qbank")
PUBLIC_KEY_PATH = os.environ.get("MLDSA_PUBLIC_KEY_PATH", "/etc/quantumbank/keys/mldsa_public.bin")
REDIS_URL       = os.environ.get("REDIS_URL", "redis://redis:6379")

_r = None


def _get_redis():
    global _r
    if _r is None:
        _r = _redis_lib.from_url(REDIS_URL, decode_responses=True)
    return _r


def _publish(event_type: str, data: dict) -> None:
    try:
        _get_redis().xadd("qbank:events", {
            "event_type": event_type,
            "timestamp":  datetime.utcnow().isoformat(),
            "data":       json.dumps(data),
        })
    except Exception:
        pass


engine       = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base         = declarative_base()


class Account(Base):
    __tablename__ = "accounts"
    id         = Column(Integer, primary_key=True)
    user_id    = Column(String(40), unique=True, nullable=False)
    iban       = Column(String(34), unique=True, nullable=False)
    email      = Column(String(120), nullable=False)
    balance    = Column(Numeric(precision=15, scale=2), nullable=False, default=Decimal("1000.00"))
    created_at = Column(DateTime, server_default=func.now())


class Movement(Base):
    __tablename__ = "movements"
    id          = Column(Integer, primary_key=True)
    account_id  = Column(Integer, ForeignKey("accounts.id"), nullable=False)
    amount      = Column(Numeric(precision=15, scale=2), nullable=False)
    description = Column(String(256))
    created_at  = Column(DateTime, server_default=func.now())


Base.metadata.create_all(bind=engine)

app    = FastAPI(title="account-service-pq")
bearer = HTTPBearer(auto_error=False)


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


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    if not credentials:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        payload = _verify_jwt(credentials.credentials)
        return {"user_id": payload["sub"], "username": payload["username"], "email": payload["email"]}
    except ValueError as e:
        raise HTTPException(status_code=401, detail=str(e))


def _get_or_create_account(user_id: str, email: str, db: Session) -> Account:
    account = db.query(Account).filter(Account.user_id == user_id).first()
    if not account:
        iban    = "IT" + "".join(random.choices(string.digits, k=25))
        account = Account(user_id=user_id, iban=iban, email=email)
        db.add(account)
        db.commit()
        db.refresh(account)
        _publish("account.created", {"user_id": user_id, "iban": account.iban})
    return account

# --- endpoint ---

@app.get("/healthz")
def healthz(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False
    return {"status": "ok" if db_ok else "degraded", "service": "account-service-pq", "db": db_ok}


@app.get("/balance")
def balance(user=Depends(get_current_user), db: Session = Depends(get_db)):
    account = _get_or_create_account(user["user_id"], user["email"], db)
    return {
        "username": user["username"],
        "iban":     account.iban,
        "balance":  str(account.balance),
        "currency": "EUR",
    }


@app.get("/movements")
def movements(user=Depends(get_current_user), db: Session = Depends(get_db)):
    account = _get_or_create_account(user["user_id"], user["email"], db)
    rows = (
        db.query(Movement)
        .filter(Movement.account_id == account.id)
        .order_by(Movement.created_at.desc())
        .limit(50)
        .all()
    )
    return {
        "iban": account.iban,
        "movements": [
            {
                "id":          m.id,
                "amount":      str(m.amount),
                "description": m.description,
                "timestamp":   m.created_at.isoformat(),
            }
            for m in rows
        ],
    }
