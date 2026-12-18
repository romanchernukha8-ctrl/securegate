"""Демонстрация гонки: наивный лимитер GET -> проверка -> INCR."""
import threading
import time

from app.redis_client import r

KEY = "demo:naive"
LIMIT = 5
THREADS = 20

r.delete(KEY)
allowed = 0
counter_lock = threading.Lock()
start = threading.Barrier(THREADS)  # все потоки стартуют одновременно


def attempt():
    global allowed
    start.wait()
    count = int(r.get(KEY) or 0)       # 1. прочитали
    if count < LIMIT:                  # 2. проверили
        time.sleep(0.01)               #    (тут была бы проверка пароля)
        r.incr(KEY)                    # 3. увеличили
        r.expire(KEY, 300)
        with counter_lock:
            allowed += 1


threads = [threading.Thread(target=attempt) for _ in range(THREADS)]
for t in threads:
    t.start()
for t in threads:
    t.join()

print(f"Лимит: {LIMIT}, параллельных попыток: {THREADS}")
print(f"Пропущено: {allowed}, счётчик в Redis: {r.get(KEY)}")
