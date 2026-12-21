import logging

from app.db import pool
from app.logging_setup import log, request_id_var


def security_event(event: str, result: str, *, user_id: int | None = None,
                   user_h: str | None = None, ip_h: str | None = None,
                   level: int = logging.INFO) -> None:
    """Событие безопасности: JSON-лог + запись в PostgreSQL. Без email, IP и паролей."""
    fields = {
        "event": event,
        "result": result,
        "user_id": user_id,
        "user_hash": user_h[:12] if user_h else None,
        "ip_hash": ip_h[:12] if ip_h else None,
    }
    log.log(level, event, extra={"fields": fields})
    try:
        with pool.connection(timeout=2) as conn:
            conn.execute(
                "INSERT INTO security_events (event_type, user_id, ip_hash, result, request_id)"
                " VALUES (%s, %s, %s, %s, %s)",
                (event, user_id, ip_h, result, request_id_var.get()),
            )
    except Exception:
        log.warning("security_event_db_write_failed", extra={"fields": {"event": event}})
