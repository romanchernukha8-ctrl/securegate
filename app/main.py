import logging
import os
import time
import uuid
from contextlib import asynccontextmanager

import psycopg
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, EmailStr, Field
from starlette.concurrency import run_in_threadpool

from app.db import pool
from app.events import security_event
from app.logging_setup import log, request_id_var, setup_logging
from app.limiter import check_rate_limit, refund_attempt, register_attempt
from app.metrics import (AUTH_ATTEMPTS, AUTH_BLOCKED, AUTH_FAILURES,
                         DEPENDENCY_UP, HTTP_DURATION, HTTP_REQUESTS,
                         REDIS_ERRORS)
from app.redis_client import ip_hash, r, user_hash
from app.security import hash_password, verify_password
from app.sessions import (create_session, delete_all_sessions,
                          delete_session, get_session_user)


@asynccontextmanager
async def lifespan(app: FastAPI):
    pool.open()
    yield
    pool.close()


setup_logging()
app = FastAPI(title="SecureGate", lifespan=lifespan)

DUMMY_HASH = hash_password("dummy-password-for-timing")
LOGIN_ERROR = "Invalid email or password"
RATE_LIMIT_EXEMPT = {"/health", "/metrics"}
# Доверять X-Real-IP можно ТОЛЬКО если API доступен исключительно через nginx
TRUST_PROXY = os.getenv("TRUST_PROXY") == "1"


def client_ip(request: Request) -> str:
    if TRUST_PROXY and "x-real-ip" in request.headers:
        return request.headers["x-real-ip"]
    return request.client.host


# ---------- Middleware ----------

@app.middleware("http")
async def ip_rate_limit(request: Request, call_next):
    if request.url.path in RATE_LIMIT_EXEMPT:
        return await call_next(request)
    key = f"ratelimit:ip:{ip_hash(client_ip(request))}"
    allowed, ttl = await run_in_threadpool(check_rate_limit, key)
    if not allowed:
        return JSONResponse(
            status_code=429,
            content={"detail": "Too many requests"},
            headers={"Retry-After": str(max(ttl, 1))},
        )
    return await call_next(request)


@app.middleware("http")
async def prometheus_metrics(request: Request, call_next):
    # Добавлен последним -> выполняется первым, поэтому видит и ответы 429
    start = time.perf_counter()
    response = await call_next(request)
    route = request.scope.get("route")
    path = route.path if route else "unmatched"  # шаблон пути, а не сырой URL
    HTTP_REQUESTS.labels(request.method, path, str(response.status_code)).inc()
    HTTP_DURATION.labels(request.method, path).observe(time.perf_counter() - start)
    return response


@app.middleware("http")
async def request_context(request: Request, call_next):
    # Добавлен последним -> выполняется самым первым
    rid = request.headers.get("x-request-id") or uuid.uuid4().hex
    request_id_var.set(rid)
    start = time.perf_counter()
    response = await call_next(request)
    response.headers["X-Request-ID"] = rid
    if request.url.path not in {"/health", "/metrics"}:  # не засоряем лог проверками
        log.info("http_request", extra={"fields": {
            "event": "http_request",
            "method": request.method,
            "path": request.url.path,
            "status": response.status_code,
            "duration_ms": round((time.perf_counter() - start) * 1000, 1),
        }})
    return response


# ---------- Модели ----------

class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


# ---------- Служебные endpoints ----------

@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/metrics")
def metrics():
    # Перед отдачей метрик проверяем зависимости
    try:
        with pool.connection(timeout=2) as conn:
            conn.execute("SELECT 1")
        DEPENDENCY_UP.labels(name="postgres").set(1)
    except Exception:
        DEPENDENCY_UP.labels(name="postgres").set(0)
    try:
        r.ping()
        DEPENDENCY_UP.labels(name="redis").set(1)
    except Exception:
        DEPENDENCY_UP.labels(name="redis").set(0)
        REDIS_ERRORS.inc()
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


# ---------- Регистрация и вход ----------

@app.post("/register", status_code=201)
def register(data: RegisterIn):
    email = data.email.strip().lower()
    password_hash = hash_password(data.password)
    try:
        with pool.connection() as conn:
            conn.execute(
                "INSERT INTO users (email, password_hash) VALUES (%s, %s)",
                (email, password_hash),
            )
    except psycopg.errors.UniqueViolation:
        raise HTTPException(status_code=409, detail="Email already registered")
    security_event("register", "success", user_h=user_hash(email))
    return {"status": "registered"}


def too_many(lock_key: str, scope: str, uh: str, iph: str) -> HTTPException:
    security_event("login_blocked", scope, user_h=uh, ip_h=iph, level=logging.WARNING)
    AUTH_ATTEMPTS.labels(result="blocked").inc()
    AUTH_BLOCKED.labels(scope=scope).inc()
    return HTTPException(
        status_code=429,
        detail="Too many login attempts. Try again later.",
        headers={"Retry-After": str(max(r.ttl(lock_key), 1))},
    )


def login_failed(uh: str, iph: str) -> HTTPException:
    security_event("login_failure", "failure", user_h=uh, ip_h=iph, level=logging.WARNING)
    AUTH_ATTEMPTS.labels(result="failure").inc()
    AUTH_FAILURES.inc()
    return HTTPException(status_code=401, detail=LOGIN_ERROR)


@app.post("/login")
def login(data: LoginIn, request: Request):
    email = data.email.strip().lower()
    uh = user_hash(email)
    iph = ip_hash(client_ip(request))
    fail_key = f"auth:fail:{uh}:{iph}"
    lock_key = f"security:lock:{uh}:{iph}"
    ip_fail_key = f"auth:fail:ip:{iph}"
    ip_lock_key = f"security:lock:ip:{iph}"

    # 1a. Лимит по IP для всех аккаунтов (password spraying)
    if register_attempt(ip_fail_key, ip_lock_key, limit=20) == -1:
        raise too_many(ip_lock_key, "ip", uh, iph)

    # 1b. Лимит для пары аккаунт + IP (brute-force)
    if register_attempt(fail_key, lock_key) == -1:
        raise too_many(lock_key, "account", uh, iph)

    # 2. Проверка пароля
    with pool.connection() as conn:
        row = conn.execute(
            "SELECT id, password_hash FROM users WHERE email = %s",
            (email,),
        ).fetchone()

    if row is None:
        verify_password(DUMMY_HASH, data.password)  # выравниваем время ответа
        raise login_failed(uh, iph)

    user_id, password_hash = row
    if not verify_password(password_hash, data.password):
        raise login_failed(uh, iph)

    # 3. Успех: счётчик аккаунта обнуляем, IP-счётчику возвращаем одну попытку
    r.delete(fail_key)
    refund_attempt(ip_fail_key)
    AUTH_ATTEMPTS.labels(result="success").inc()
    security_event("login_success", "success", user_id=user_id, user_h=uh, ip_h=iph)
    token = create_session(user_id)
    return {"access_token": token, "token_type": "bearer"}


# ---------- Сессии ----------

bearer = HTTPBearer(auto_error=False)
UNAUTHORIZED = HTTPException(
    status_code=401,
    detail="Not authenticated",
    headers={"WWW-Authenticate": "Bearer"},
)


def current_session(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
) -> tuple[str, int]:
    """Охранник: пропускает только с действующим токеном."""
    if creds is None:
        raise UNAUTHORIZED
    user_id = get_session_user(creds.credentials)
    if user_id is None:
        raise UNAUTHORIZED
    return creds.credentials, user_id


@app.get("/me")
def me(session: tuple[str, int] = Depends(current_session)):
    _, user_id = session
    with pool.connection() as conn:
        row = conn.execute(
            "SELECT id, email, created_at FROM users WHERE id = %s",
            (user_id,),
        ).fetchone()
    if row is None:
        raise UNAUTHORIZED
    return {"id": row[0], "email": row[1], "created_at": row[2].isoformat()}


@app.post("/logout", status_code=204)
def logout(session: tuple[str, int] = Depends(current_session)):
    token, user_id = session
    delete_session(token)
    security_event("logout", "success", user_id=user_id)
    return Response(status_code=204)


@app.post("/logout/all")
def logout_all(session: tuple[str, int] = Depends(current_session)):
    _, user_id = session
    revoked = delete_all_sessions(user_id)
    security_event("logout_all", f"revoked={revoked}", user_id=user_id)
    return {"revoked_sessions": revoked}
