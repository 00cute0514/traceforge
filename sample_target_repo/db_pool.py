"""Database connection pool configuration (clean module)."""
from dataclasses import dataclass


@dataclass(frozen=True)
class PoolConfig:
    min_size: int = 4
    max_size: int = 32
    statement_timeout_ms: int = 5000
    ssl_mode: str = "verify-full"


def build_pool_config(env: str) -> PoolConfig:
    if env == "production":
        return PoolConfig(min_size=8, max_size=64, statement_timeout_ms=3000)
    return PoolConfig()
