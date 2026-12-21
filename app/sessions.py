import hashlib
import secrets
import time

from app.redis_client import r

SESSION_TTL = 86400  # 24 часа


def _sid_hash(session_id: str) -> str:
    return hashlib.sha256(session_id.encode()).hexdigest()


def create_session(user_id: int) -> str:
    session_id = secrets.token_urlsafe(32)  # криптостойкий случайный токен
    h = _sid_hash(session_id)
    pipe = r.pipeline()  # MULTI/EXEC: все команды выполнятся вместе
    pipe.hset(f"session:{h}", mapping={"user_id": user_id, "created_at": int(time.time())})
    pipe.expire(f"session:{h}", SESSION_TTL)
    pipe.sadd(f"user:sessions:{user_id}", h)
    pipe.expire(f"user:sessions:{user_id}", SESSION_TTL)
    pipe.execute()
    return session_id  # открытый токен отдаём клиенту, в Redis — только хеш


def get_session_user(session_id: str) -> int | None:
    user_id = r.hget(f"session:{_sid_hash(session_id)}", "user_id")
    return int(user_id) if user_id else None


def delete_session(session_id: str) -> None:
    h = _sid_hash(session_id)
    user_id = r.hget(f"session:{h}", "user_id")
    pipe = r.pipeline()
    pipe.delete(f"session:{h}")
    if user_id:
        pipe.srem(f"user:sessions:{user_id}", h)
    pipe.execute()


def delete_all_sessions(user_id: int) -> int:
    hashes = r.smembers(f"user:sessions:{user_id}")
    pipe = r.pipeline()
    for h in hashes:
        pipe.delete(f"session:{h}")
    pipe.delete(f"user:sessions:{user_id}")
    pipe.execute()
    return len(hashes)
