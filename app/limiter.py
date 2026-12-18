from app.redis_client import r

# Атомарно: проверка блокировки + INCR + TTL + установка блокировки.
# Возвращает номер попытки (1..limit) или -1, если вход заблокирован.
_LUA_ATTEMPT = """
if redis.call('EXISTS', KEYS[2]) == 1 then
    return -1
end
local count = redis.call('INCR', KEYS[1])
if count == 1 then
    redis.call('EXPIRE', KEYS[1], ARGV[2])
end
if count > tonumber(ARGV[1]) then
    redis.call('SET', KEYS[2], '1', 'EX', ARGV[3])
    return -1
end
return count
"""

_attempt_script = r.register_script(_LUA_ATTEMPT)


def register_attempt(counter_key: str, lock_key: str,
                     limit: int = 5, window: int = 300, lock_ttl: int = 600) -> int:
    return _attempt_script(keys=[counter_key, lock_key], args=[limit, window, lock_ttl])


# Общий лимит запросов: INCR + TTL атомарно.
# Защита от вечного ключа: если TTL почему-то потерян, ставим его заново.
_LUA_RATE = """
local count = redis.call('INCR', KEYS[1])
if count == 1 or redis.call('TTL', KEYS[1]) == -1 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
end
return {count, redis.call('TTL', KEYS[1])}
"""

_rate_script = r.register_script(_LUA_RATE)


def check_rate_limit(key: str, limit: int = 60, window: int = 60) -> tuple[bool, int]:
    count, ttl = _rate_script(keys=[key], args=[window])
    return count <= limit, ttl


# Возврат одной попытки при успешном входе.
# Только если ключ существует: иначе DECR создал бы ключ без TTL.
_LUA_REFUND = """
if redis.call('EXISTS', KEYS[1]) == 1 then
    return redis.call('DECR', KEYS[1])
end
return 0
"""

_refund_script = r.register_script(_LUA_REFUND)


def refund_attempt(counter_key: str) -> None:
    _refund_script(keys=[counter_key])
