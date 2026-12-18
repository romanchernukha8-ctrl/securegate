from contextlib import asynccontextmanager

import psycopg
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, EmailStr, Field

from app.db import pool
from app.limiter import check_rate_limit, register_attempt
from app.redis_client import ip_hash, r, user_hash
from app.security import hash_password, verify_password


@asynccontextmanager
async def lifespan(app: FastAPI):
    pool.open()
    yield
    pool.close()


app = FastAPI(title="SecureGate", lifespan=lifespan)

DUMMY_HASH = hash_password("dummy-password-for-timing")
LOGIN_ERROR = "Invalid email or password"
RATE_LIMIT_EXEMPT = {"/health"}


@app.middleware("http")
async def ip_rate_limit(request: Request, call_next):
    if request.url.path in RATE_LIMIT_EXEMPT:
        return await call_next(request)
    key = f"ratelimit:ip:{ip_hash(request.client.host)}"
    allowed, ttl = await run_in_threadpool(check_rate_limit, key)
    if not allowed:
        return JSONResponse(
            status_code=429,
            content={"detail": "Too many requests"},
            headers={"Retry-After": str(max(ttl, 1))},
        )
    return await call_next(request)


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


@app.get("/health")
def health():
    return {"status": "ok"}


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
    return {"status": "registered"}


@app.post("/login")
def login(data: LoginIn, request: Request):
    email = data.email.strip().lower()
    uh = user_hash(email)
    iph = ip_hash(request.client.host)
    fail_key = f"auth:fail:{uh}:{iph}"
    lock_key = f"security:lock:{uh}:{iph}"

    # 1. Атомарно: проверка блокировки + учёт попытки
    if register_attempt(fail_key, lock_key) == -1:
        retry_after = max(r.ttl(lock_key), 1)
        raise HTTPException(
            status_code=429,
            detail="Too many login attempts. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    # 2. Проверка пароля
    with pool.connection() as conn:
        row = conn.execute(
            "SELECT id, password_hash FROM users WHERE email = %s",
            (email,),
        ).fetchone()

    if row is None:
        verify_password(DUMMY_HASH, data.password)  # выравниваем время ответа
        raise HTTPException(status_code=401, detail=LOGIN_ERROR)

    user_id, password_hash = row
    if not verify_password(password_hash, data.password):
        raise HTTPException(status_code=401, detail=LOGIN_ERROR)

    # 3. Успешный вход: обнуляем счётчик неудач
    r.delete(fail_key)
    return {"status": "ok"}
