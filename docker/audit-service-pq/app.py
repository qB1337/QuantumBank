import os, time, json, threading
import redis
from sqlalchemy import create_engine, text
from fastapi import FastAPI

REDIS_URL    = os.getenv("REDIS_URL", "redis://localhost:6379")
DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://qbank:123qbank@db:5432/qbank")
STREAM   = "qbank:events"
GROUP    = "audit-cg"
CONSUMER = "audit-1"

app     = FastAPI(title="audit-service-pq")
_redis  = redis.from_url(REDIS_URL, decode_responses=True)
_engine = create_engine(DATABASE_URL, pool_pre_ping=True)


def _ensure_table():
    while True:
        try:
            with _engine.begin() as conn:
                conn.execute(text("""
                    CREATE TABLE IF NOT EXISTS audit_log_pq (
                        id          SERIAL PRIMARY KEY,
                        stream_id   TEXT NOT NULL UNIQUE,
                        event_data  JSONB NOT NULL,
                        recorded_at TIMESTAMPTZ DEFAULT now()
                    )
                """))
            return
        except Exception:
            time.sleep(1)


def _init_group() -> None:
    while True:
        try:
            _redis.xgroup_create(STREAM, GROUP, id="0", mkstream=True)
            return
        except redis.exceptions.ResponseError:
            return  # BUSYGROUP: consumer group gia esistente
        except Exception:
            time.sleep(1)


def _consume_stream():
    _ensure_table()
    _init_group()
    while True:
        try:
            messages = _redis.xreadgroup(GROUP, CONSUMER, {STREAM: ">"}, count=10, block=2000)
            if not messages:
                continue
            for _stream, msgs in messages:
                for msg_id, data in msgs:
                    with _engine.begin() as conn:
                        conn.execute(text(
                            "INSERT INTO audit_log_pq (stream_id, event_data) "
                            "VALUES (:sid, :data ::jsonb) "
                            "ON CONFLICT (stream_id) DO NOTHING"
                        ), {"sid": msg_id, "data": json.dumps(data)})
                    _redis.xack(STREAM, GROUP, msg_id)
                    print(f"[PQ-audit] recorded {msg_id}", flush=True)
        except Exception as exc:
            print(f"[PQ-audit] error: {exc}", flush=True)
            time.sleep(2)


threading.Thread(target=_consume_stream, daemon=True).start()

# --- endpoint ---

@app.get("/healthz")
def healthz():
    try:
        with _engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False
    try:
        _redis.ping()
        redis_ok = True
    except Exception:
        redis_ok = False
    return {
        "status":  "ok" if (db_ok and redis_ok) else "degraded",
        "service": "audit-service-pq",
        "db":      db_ok,
        "redis":   redis_ok,
    }


def _parse_event_data(raw) -> dict:
    outer = json.loads(raw) if isinstance(raw, str) else raw
    inner = outer.get("data", "{}")
    outer["data"] = json.loads(inner) if isinstance(inner, str) else inner
    return outer


@app.get("/events")
def audit_events():
    with _engine.connect() as conn:
        rows = conn.execute(text(
            "SELECT id, stream_id, event_data, recorded_at "
            "FROM audit_log_pq ORDER BY recorded_at DESC LIMIT 200"
        )).fetchall()
    events = []
    for r in rows:
        parsed = _parse_event_data(r.event_data)
        events.append({
            "id":          r.id,
            "stream_id":   r.stream_id,
            "event_type":  parsed.get("event_type", "unknown"),
            "data":        parsed.get("data", {}),
            "received_at": r.recorded_at.isoformat(),
        })
    return {"events": events, "count": len(events)}
