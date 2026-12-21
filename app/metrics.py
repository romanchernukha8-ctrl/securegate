from prometheus_client import Counter, Histogram

AUTH_ATTEMPTS = Counter("auth_attempts_total", "Login attempts", ["result"])  # success|failure|blocked
AUTH_FAILURES = Counter("auth_failures_total", "Failed logins: wrong email or password")
AUTH_BLOCKED = Counter("auth_blocked_total", "Logins rejected by lockout", ["scope"])  # account|ip
HTTP_REQUESTS = Counter("http_requests_total", "HTTP requests", ["method", "path", "status"])
HTTP_DURATION = Histogram("http_request_duration_seconds", "HTTP request latency", ["method", "path"])
REDIS_ERRORS = Counter("redis_errors_total", "Redis errors")
from prometheus_client import Gauge  # noqa: E402

DEPENDENCY_UP = Gauge("dependency_up", "Dependency health: 1 = up, 0 = down", ["name"])
