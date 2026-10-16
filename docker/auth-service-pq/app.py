import os
import time
import json
import base64
import bcrypt
import oqs
import redis as _redis_lib
from datetime import datetime
from fastapi import FastAPI, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import create_engine, Column, Integer, String, DateTime, text, func
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from sqlalchemy.exc import IntegrityError

DATABASE_URL       = os.environ.get("DATABASE_URL", "postgresql://qbank:123qbank@db:5432/qbank")
PRIVATE_KEY_PATH   = os.environ.get("MLDSA_PRIVATE_KEY_PATH", "/etc/quantumbank/keys/mldsa_private.bin")
PUBLIC_KEY_PATH    = os.environ.get("MLDSA_PUBLIC_KEY_PATH",  "/etc/quantumbank/keys/mldsa_public.bin")
JWT_EXPIRE_SECONDS = int(os.environ.get("JWT_EXPIRE_SECONDS", "3600"))
REDIS_URL          = os.environ.get("REDIS_URL", "redis://redis:6379")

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


class User(Base):
    __tablename__ = "users"
    id            = Column(Integer, primary_key=True)
    username      = Column(String(80),  unique=True, nullable=False)
    password_hash = Column(String(256), nullable=False)
    email         = Column(String(120), unique=True, nullable=False)
    created_at    = Column(DateTime, server_default=func.now())


Base.metadata.create_all(bind=engine)

app = FastAPI(title="auth-service-pq")


def _load_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
    pad = 4 - len(s) % 4
    return base64.urlsafe_b64decode(s + "=" * (pad % 4))


def _issue_jwt(user_id: int, username: str, email: str) -> str:
    header  = {"alg": "ML-DSA-65", "typ": "JWT"}
    payload = {
        "sub":      str(user_id),
        "username": username,
        "email":    email,
        "iat":      int(time.time()),
        "exp":      int(time.time()) + JWT_EXPIRE_SECONDS,
        "alg_hint": "ML-DSA-65",
    }
    h64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{h64}.{p64}".encode()
    with oqs.Signature("ML-DSA-65", _load_bytes(PRIVATE_KEY_PATH)) as signer:
        signature = signer.sign(signing_input)
    return f"{h64}.{p64}.{_b64url_encode(signature)}"


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class RegisterRequest(BaseModel):
    username: str
    password: str
    email: str


class LoginRequest(BaseModel):
    username: str
    password: str

# --- endpoint ---

@app.get("/healthz")
def healthz(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False
    return {"status": "ok" if db_ok else "degraded", "service": "auth-service-pq",
            "alg": "ML-DSA-65", "db": db_ok}


@app.post("/register", status_code=201)
def register(body: RegisterRequest, db: Session = Depends(get_db)):
    username = body.username.strip()
    email    = body.email.strip()
    if not username or not body.password or not email:
        raise HTTPException(status_code=400, detail="username, password and email required")
    pw_hash = bcrypt.hashpw(body.password.encode(), bcrypt.gensalt()).decode()
    user = User(username=username, password_hash=pw_hash, email=email)
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="username or email already exists")
    db.refresh(user)
    _publish("user.registered", {"user_id": str(user.id), "username": username, "email": email})
    return {"message": "registered", "username": username, "email": email}


@app.post("/login")
def login(body: LoginRequest, db: Session = Depends(get_db)):
    username = body.username.strip()
    if not username or not body.password:
        raise HTTPException(status_code=400, detail="username and password required")
    user = db.query(User).filter(User.username == username).first()
    if not user or not bcrypt.checkpw(body.password.encode(), user.password_hash.encode()):
        raise HTTPException(status_code=401, detail="invalid credentials")
    _publish("user.login", {"user_id": str(user.id), "username": user.username})
    token = _issue_jwt(user.id, user.username, user.email)
    return {
        "token":          token,
        "alg":            "ML-DSA-65",
        "token_size_bytes": len(token.encode()),
    }


@app.get("/.well-known/jwks.json")
def jwks():
    pub_key_bytes = _load_bytes(PUBLIC_KEY_PATH)
    return {
        "keys": [{
            "kty": "OKP",
            "alg": "ML-DSA-65",
            "use": "sig",
            "kid": "auth-mldsa-1",
            "x":   _b64url_encode(pub_key_bytes),
        }]
    }
