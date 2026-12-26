import hashlib
import hmac
import re
import secrets
import time
from threading import Lock

import redis

from backend.config import settings

# OWASP Recommended PBKDF2 Parameters (2024/2026)
PBKDF2_ALGORITHM = "sha256"
PBKDF2_ITERATIONS = 600_000
PBKDF2_MAX_VERIFY_ITERATIONS = 1_000_000
SALT_BYTES = 16


def hash_password(password: str) -> str:
    """
    Cryptographically hashes a plain password using PBKDF2-HMAC-SHA256 with 600,000 iterations
    and a cryptographically random 16-byte salt.
    Format: pbkdf2_sha256$<iterations>$<salt_hex>$<hash_hex>
    """
    if not password:
        raise ValueError("Password cannot be empty")
    salt = secrets.token_bytes(SALT_BYTES)
    derived = hashlib.pbkdf2_hmac(
        PBKDF2_ALGORITHM,
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
    )
    return f"pbkdf2_{PBKDF2_ALGORITHM}${PBKDF2_ITERATIONS}${salt.hex()}${derived.hex()}"


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verifies a plain password against a stored PBKDF2-HMAC-SHA256 hash using constant-time comparison.
    """
    if not plain_password or not hashed_password:
        return False
    try:
        parts = hashed_password.split("$")
        if len(parts) != 4 or parts[0] != f"pbkdf2_{PBKDF2_ALGORITHM}":
            return False
        iterations = int(parts[1])
        if iterations < 1 or iterations > PBKDF2_MAX_VERIFY_ITERATIONS:
            return False
        salt = bytes.fromhex(parts[2])
        expected_hash = bytes.fromhex(parts[3])

        candidate_hash = hashlib.pbkdf2_hmac(
            PBKDF2_ALGORITHM,
            plain_password.encode("utf-8"),
            salt,
            iterations,
        )
        return hmac.compare_digest(candidate_hash, expected_hash)
    except (TypeError, ValueError, OverflowError):
        return False


def validate_password_strength(password: str) -> tuple[bool, str | None]:
    """
    Validates password complexity against international security baselines:
    - Minimum 8 characters (max 128)
    - At least one uppercase letter
    - At least one lowercase letter
    - At least one number or special character
    """
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if len(password) > 128:
        return False, "Password cannot exceed 128 characters."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter."
    if not re.search(r"[\d\W_]", password):
        return False, "Password must contain at least one digit or special character."
    return True, None


def generate_verification_token() -> str:
    """Generates a high-entropy cryptographically random URL-safe token (256-bit)."""
    return secrets.token_urlsafe(32)


def auth_limit_keys(operation: str, ip: str, identifier: str) -> tuple[str, str]:
    digest = hashlib.sha256(identifier.strip().casefold().encode()).hexdigest()
    return f'{operation}:ip:{ip}', f'{operation}:identifier:{digest}'


class AuthRateLimiter:
    """Reserve attempts across both buckets in an expiring fixed window."""

    _reserve = """
    for i, key in ipairs(KEYS) do
        if tonumber(redis.call('GET', key) or '0') >= tonumber(ARGV[i]) then return 0 end
    end
    for _, key in ipairs(KEYS) do
        if redis.call('INCR', key) == 1 then redis.call('EXPIRE', key, ARGV[#ARGV]) end
    end
    return 1
    """

    def __init__(self, max_attempts: int = 5, window_seconds: int = 300, max_keys: int = 10000):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.max_keys = max_keys
        self._attempts: dict[str, tuple[float, int]] = {}
        self._lock = Lock()

    def allow(self, keys: tuple[str, str]) -> bool:
        limits = (self.max_attempts * 4, self.max_attempts)
        if settings.REDIS_URL:
            try:
                timeout = settings.REDIS_STATE_TIMEOUT_MS / 1000
                with redis.from_url(settings.REDIS_URL, socket_timeout=timeout, socket_connect_timeout=timeout) as client:
                    return bool(client.eval(self._reserve, len(keys),
                                            *(f'cyber_engine:auth_limit:{key}' for key in keys),
                                            *limits, self.window_seconds))
            except (redis.RedisError, ValueError):
                if settings.requires_redis or settings.ENVIRONMENT.lower() in {'production', 'staging'}:
                    return False
        with self._lock:
            now = time.monotonic()
            while self._attempts and next(iter(self._attempts.values()))[0] <= now:
                del self._attempts[next(iter(self._attempts))]
            if len(self._attempts) + sum(key not in self._attempts for key in keys) > self.max_keys:
                return False
            if any(self._attempts.get(key, (0, 0))[1] >= limit for key, limit in zip(keys, limits, strict=True)):
                return False
            for key in keys:
                expires, count = self._attempts.get(key, (now + self.window_seconds, 0))
                self._attempts[key] = (expires, count + 1)
            return True


auth_rate_limiter = AuthRateLimiter(max_attempts=5, window_seconds=300)
auth_email_rate_limiter = AuthRateLimiter(max_attempts=3, window_seconds=3600)
