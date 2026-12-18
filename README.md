# SecureGate

Authentication API protected against brute-force attacks, request flooding and suspicious activity.
Built with FastAPI, Redis, PostgreSQL, nginx, Docker Compose, Prometheus and Grafana.

> 🚧 Work in progress

## Features

- [x] User registration with Argon2id password hashing
- [x] Login with uniform error messages (no user enumeration) and timing protection
- [x] PostgreSQL schema for users and security events
- [ ] Atomic rate limiting and account lockout in Redis (Lua)
- [ ] Sessions stored in Redis with logout and revocation
- [ ] Docker Compose with isolated internal network
- [ ] Prometheus metrics, Grafana dashboard and alerting
- [ ] Attack and failure scenario tests
- [ ] CI/CD pipeline

## Documentation

- [Architecture](docs/architecture.md)
- [Redis keys and TTL](docs/redis-keys.md)

## Local development

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # set your own passwords
docker run -d --name securegate-pg --env-file .env \
  -p 127.0.0.1:5432:5432 postgres:17-alpine
docker exec -i securegate-pg psql -U securegate -d securegate < db/init.sql
uvicorn app.main:app --reload --env-file .env
```
