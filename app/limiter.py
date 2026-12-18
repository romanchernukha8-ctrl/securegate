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
