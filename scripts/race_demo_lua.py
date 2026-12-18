"""Тот же тест, но с атомарным Lua-лимитером."""
import threading

from app.limiter import register_attempt
from app.redis_client import r

COUNTER = "demo:lua:fail"
LOCK = "demo:lua:lock"
LIMIT = 5
THREADS = 20

r.delete(COUNTER, LOCK)
allowed = 0
counter_lock = threading.Lock()
start = threading.Barrier(THREADS)


def attempt():
    global allowed
    start.wait()
    if register_attempt(COUNTER, LOCK, limit=LIMIT) != -1:
        with counter_lock:
            allowed += 1


threads = [threading.Thread(target=attempt) for _ in range(THREADS)]
for t in threads:
    t.start()
for t in threads:
    t.join()

print(f"Лимит: {LIMIT}, параллельных попыток: {THREADS}")
print(f"Пропущено: {allowed}, счётчик: {r.get(COUNTER)}, "
      f"блокировка: {r.exists(LOCK) == 1}, TTL блокировки: {r.ttl(LOCK)} сек")
