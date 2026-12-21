# SecureGate

Authentication API protected against brute-force attacks, request flooding and suspicious activity.
Built with FastAPI, Redis, PostgreSQL, nginx, Docker Compose, Prometheus and Grafana.

> 🚧 Work in progress

## Features

- [x] User registration with Argon2id password hashing
- [x] Login with uniform error messages (no user enumeration) and timing protection
- [x] PostgreSQL schema for users and security events
- [x] Atomic login limiter in Redis (Lua): 5 failed attempts per account + IP → 10 min lockout, `429` + `Retry-After`
- [x] Password spraying protection: 20 failed attempts per IP across all accounts → IP lockout
- [x] Global rate limit: 60 requests/min per IP (middleware)
- [x] Sessions in Redis: random token, only its SHA-256 hash stored, 24 h TTL
- [x] `/me`, `/logout` (instant revocation) and `/logout/all` (sign out from all devices)
- [x] Docker Compose: internal `backend` network, PostgreSQL and Redis not exposed to the host
- [x] Healthchecks, resource limits, non-root containers, `depends_on: service_healthy`
- [x] nginx as the single entry point: 16 KB body limit (`413`), edge rate limit, spoofed `X-Forwarded-For` overwritten
- [x] Prometheus metrics (`/metrics` hidden behind nginx), alert `LoginFailureSpike`
- [x] Grafana dashboard as code: service status, logins, lockouts, 4xx/5xx, latency p95
- [x] JSON logs with request ID, security events stored in PostgreSQL (hashes only, no emails or IPs)
- [ ] Attack and failure scenario tests
- [ ] CI/CD pipeline

## Proof: race condition vs. atomic Lua limiter

20 parallel login attempts against a limit of 5:

| Limiter | Parallel attempts | Allowed through |
|---|---|---|
| Naive `GET → check → INCR` | 20 | **20** ❌ |
| Atomic Lua script | 20 | **5** ✅ |

Reproduce: `python3 -m scripts.race_demo` and `python3 -m scripts.race_demo_lua`

## Monitoring

![Grafana dashboard](docs/screenshots/grafana-dashboard.png)

Brute-force spike detected by Prometheus:

![Prometheus alert firing](docs/screenshots/prometheus-alert-firing.png)

## Documentation

- [Architecture](docs/architecture.md)
- [Redis keys and TTL](docs/redis-keys.md)

## Quick start

```bash
cp .env.example .env   # set your own passwords and secrets
docker compose up -d --build
curl http://127.0.0.1/health
```

## Local development (without Docker)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # set your own passwords and secrets
docker run -d --name securegate-pg --env-file .env \
  -p 127.0.0.1:5432:5432 postgres:17-alpine
docker run -d --name securegate-redis \
  -p 127.0.0.1:6379:6379 redis:7-alpine redis-server --appendonly yes
docker exec -i securegate-pg psql -U securegate -d securegate < db/init.sql
uvicorn app.main:app --reload --env-file .env
```
