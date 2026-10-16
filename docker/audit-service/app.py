import os
import json
import time
import threading
from datetime import datetime
import redis as redis_module
from fastapi import FastAPI, Depends
from sqlalchemy import create_engine, Column, Integer, String, DateTime, Text, text, func
from sqlalchemy.orm import declarative_base, sessionmaker, Session

DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://qbank:123qbank@db:5432/qbank")
REDIS_URL    = os.environ.get("REDIS_URL",    "redis://redis:6379")
STREAM       = "qbank:events"
GROUP        = "audit-cg"
CONSUMER     = "audit-1"

engine       = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base         = declarative_base()

r = redis_module.from_url(REDIS_URL, decode_responses=True)


class AuditLog(Base):
    __tablename__ = "audit_log"
    id          = Column(Integer, primary_key=True)
    stream_id   = Column(String(64), unique=True, nullable=False)
    event_type  = Column(String(64), nullable=False)
    data        = Column(Text, nullable=False)
    received_at = Column(DateTime, server_default=func.now())


Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def _init_group() -> None:
    while True:
        try:
            r.xgroup_create(STREAM, GROUP, id="0", mkstream=True)
            return
        except redis_module.exceptions.ResponseError:
            return  # BUSYGROUP: consumer group gia esistente
        except Exception:
            time.sleep(1)


def _consumer_loop() -> None:
    _init_group()
    while True:
        try:
            messages = r.xreadgroup(GROUP, CONSUMER, {STREAM: ">"}, count=10, block=1000)
            if not messages:
                continue
            db = SessionLocal()
            try:
                for _, msgs in messages:
                    for msg_id, fields in msgs:
                        exists = db.query(AuditLog).filter(AuditLog.stream_id == msg_id).first()
                        if not exists:
                            db.add(AuditLog(
                                stream_id  = msg_id,
                                event_type = fields.get("event_type", "unknown"),
                                data       = fields.get("data", "{}"),
                            ))
                        r.xack(STREAM, GROUP, msg_id)
                db.commit()
            except Exception:
                db.rollback()
            finally:
                db.close()
        except Exception:
            time.sleep(1)


threading.Thread(target=_consumer_loop, daemon=True).start()

app = FastAPI(title="audit-service")

# --- endpoint ---

@app.get("/healthz")
def healthz(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False
    try:
        r.ping()
        redis_ok = True
    except Exception:
        redis_ok = False
    return {
        "status":  "ok" if (db_ok and redis_ok) else "degraded",
        "service": "audit-service",
        "db":      db_ok,
        "redis":   redis_ok,
    }


@app.get("/events")
def audit_events(db: Session = Depends(get_db)):
    events = (
        db.query(AuditLog)
        .order_by(AuditLog.received_at.desc())
        .limit(200)
        .all()
    )
    return {
        "events": [
            {
                "id":          e.id,
                "stream_id":   e.stream_id,
                "event_type":  e.event_type,
                "data":        json.loads(e.data),
                "received_at": e.received_at.isoformat(),
            }
            for e in events
        ],
        "count": len(events),
    }
