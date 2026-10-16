import os
import uuid
import json
import base64
import oqs
import redis as _redis_lib
from datetime import datetime
from decimal import Decimal, InvalidOperation
from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from sqlalchemy import create_engine, Column, Integer, String, DateTime, Numeric, ForeignKey, Text, text, func
from sqlalchemy.orm import declarative_base, sessionmaker, Session

DATABASE_URL     = os.environ.get("DATABASE_URL",          "postgresql://qbank:123qbank@db:5432/qbank")
PRIVATE_KEY_PATH = os.environ.get("MLDSA_PRIVATE_KEY_PATH", "/etc/quantumbank/keys/mldsa_private.bin")
PUBLIC_KEY_PATH  = os.environ.get("MLDSA_PUBLIC_KEY_PATH",  "/etc/quantumbank/keys/mldsa_public.bin")
REDIS_URL        = os.environ.get("REDIS_URL", "redis://redis:6379")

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
    balance    = Column(Numeric(precision=15, scale=2), nullable=False)
    created_at = Column(DateTime, server_default=func.now())


class Movement(Base):
    __tablename__ = "movements"
    id          = Column(Integer, primary_key=True)
    account_id  = Column(Integer, ForeignKey("accounts.id"), nullable=False)
    amount      = Column(Numeric(precision=15, scale=2), nullable=False)
    description = Column(String(256))
    created_at  = Column(DateTime, server_default=func.now())


class Transaction(Base):
    __tablename__   = "transactions"
    id              = Column(String(36), primary_key=True)
    from_account_id = Column(Integer, ForeignKey("accounts.id"), nullable=False)
    to_account_id   = Column(Integer, ForeignKey("accounts.id"), nullable=False)
    amount          = Column(Numeric(precision=15, scale=2), nullable=False)
    description     = Column(String(256))
    payload_json    = Column(Text, nullable=False)
    signature       = Column(Text, nullable=False)
    created_at      = Column(DateTime, server_default=func.now())


Base.metadata.create_all(bind=engine)

app    = FastAPI(title="transfer-service-pq")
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


def _sign_transaction(payload: dict) -> str:
    message = json.dumps(payload, sort_keys=True).encode()
    with oqs.Signature("ML-DSA-65", _load_bytes(PRIVATE_KEY_PATH)) as signer:
        sig = signer.sign(message)
    return base64.b64encode(sig).decode()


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
        return {"user_id": payload["sub"], "username": payload["username"]}
    except ValueError as e:
        raise HTTPException(status_code=401, detail=str(e))


class TransferRequest(BaseModel):
    to_iban:     str
    amount:      float
    description: str = ""

# --- endpoint ---

@app.get("/healthz")
def healthz(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False
    return {"status": "ok" if db_ok else "degraded", "service": "transfer-service-pq", "db": db_ok}


@app.post("/", status_code=201)
def transfer(body: TransferRequest, user=Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        amount = Decimal(str(body.amount))
        if amount <= 0:
            raise ValueError
    except (InvalidOperation, ValueError):
        raise HTTPException(status_code=400, detail="amount must be a positive number")

    to_iban = body.to_iban.strip()
    if not to_iban:
        raise HTTPException(status_code=400, detail="to_iban required")

    from_account = db.query(Account).filter(Account.user_id == user["user_id"]).with_for_update().first()
    if not from_account:
        raise HTTPException(status_code=404, detail="sender account not found — call /account/balance first")

    to_account = db.query(Account).filter(Account.iban == to_iban).with_for_update().first()
    if not to_account:
        raise HTTPException(status_code=404, detail="destination IBAN not found")

    if from_account.id == to_account.id:
        raise HTTPException(status_code=400, detail="cannot transfer to yourself")

    if from_account.balance < amount:
        raise HTTPException(status_code=422, detail="insufficient funds")

    tx_id   = str(uuid.uuid4())
    payload = {
        "tx_id":       tx_id,
        "from_iban":   from_account.iban,
        "to_iban":     to_iban,
        "amount":      str(amount),
        "description": body.description,
        "timestamp":   datetime.utcnow().isoformat(),
    }
    signature = _sign_transaction(payload)

    from_account.balance -= amount
    to_account.balance   += amount
    db.add(Movement(account_id=from_account.id, amount=-amount,
                    description=f"Bonifico a {to_iban}: {body.description}"))
    db.add(Movement(account_id=to_account.id,   amount=amount,
                    description=f"Accredito da {from_account.iban}: {body.description}"))
    db.add(Transaction(
        id=tx_id, from_account_id=from_account.id, to_account_id=to_account.id,
        amount=amount, description=body.description,
        payload_json=json.dumps(payload, sort_keys=True), signature=signature,
    ))
    db.commit()
    _publish("transfer.completed", {
        "tx_id":     tx_id,
        "from_iban": from_account.iban,
        "to_iban":   to_iban,
        "to_email":  to_account.email,
        "amount":    str(amount),
        "username":  user["username"],
    })

    return {
        "tx_id":               tx_id,
        "status":              "completed",
        "amount":              str(amount),
        "alg":                 "ML-DSA-65",
        "signature_size_bytes": len(base64.b64decode(signature)),
        "signature_preview":   signature[:32] + "...",
    }


@app.get("/{tx_id}/verify")
def verify(tx_id: str, user=Depends(get_current_user), db: Session = Depends(get_db)):
    tx = db.query(Transaction).filter(Transaction.id == tx_id).first()
    if not tx:
        raise HTTPException(status_code=404, detail="transaction not found")
    return {
        "tx_id":     tx_id,
        "payload":   json.loads(tx.payload_json),
        "signature": tx.signature,
        "alg":       "ML-DSA-65",
    }
