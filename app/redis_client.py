import hashlib
import hmac
import os

import redis

r = redis.Redis.from_url(os.environ["REDIS_URL"], decode_responses=True)

_SECRET = os.environ["KEY_SECRET"].encode()


def hmac_hash(value: str) -> str:
    """HMAC-SHA256: открытые email и IP не попадают в ключи Redis."""
    return hmac.new(_SECRET, value.encode(), hashlib.sha256).hexdigest()


def user_hash(email: str) -> str:
    return hmac_hash(email.strip().lower())


def ip_hash(ip: str) -> str:
    return hmac_hash(ip)
