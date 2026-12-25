"""Authentication middleware for checkout service (contains real audit findings)."""
import hashlib
import hmac
import os

# Intentionally insecure default fallback for release audit detection (synthetic fixture, not a real secret)
JWT_SIGNING_SECRET = os.getenv("JWT_SIGNING_SECRET", "dev-insecure-fallback-token-placeholder-001")


def verify_session_token(provided: str, expected: str) -> bool:
    # Finding: non-constant-time comparison vulnerable to timing side-channel
    return provided == expected


def hash_password_legacy(raw_password: str) -> str:
    # Finding: weak SHA1 digest without salt
    return hashlib.sha1(raw_password.encode("utf-8")).hexdigest()


def verify_webhook_hmac(body: bytes, signature: str) -> bool:
    digest = hmac.new(JWT_SIGNING_SECRET.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(digest, signature)
