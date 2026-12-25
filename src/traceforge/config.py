"""Configuration, model pricing table, and DSN utilities for TraceForge."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TARGET_REPO = REPO_ROOT / "sample_target_repo"
DEFAULT_DB_PATH = REPO_ROOT / ".traceforge_telemetry.sqlite3"

# Per-1M token pricing in USD (reference pricing for cost attribution)
MODEL_PRICING_PER_1M: dict[str, dict[str, float]] = {
    "gpt-4o-mini": {"input": 0.15, "output": 0.60, "cached_input": 0.075},
    "gpt-4o": {"input": 2.50, "output": 10.00, "cached_input": 1.25},
    "claude-3-5-sonnet": {"input": 3.00, "output": 15.00, "cached_input": 0.30},
    "qwen2.5-coder-14b": {"input": 0.00, "output": 0.00, "cached_input": 0.00},
}


def estimate_cost_usd(
    model: str,
    input_tokens: int,
    output_tokens: int,
    cached_input_tokens: int = 0,
) -> float:
    """Compute USD cost from token usage and model pricing table."""
    rates = MODEL_PRICING_PER_1M.get(model, MODEL_PRICING_PER_1M["gpt-4o-mini"])
    billable_input = max(0, input_tokens - cached_input_tokens)
    cost = (
        (billable_input / 1_000_000.0) * rates["input"]
        + (cached_input_tokens / 1_000_000.0) * rates["cached_input"]
        + (output_tokens / 1_000_000.0) * rates["output"]
    )
    return round(cost, 6)


def mask_dsn(dsn: str | None) -> str:
    """Mask the public key in a Sentry DSN before returning to UI or logs."""
    if not dsn:
        return ""
    try:
        parsed = urlparse(dsn.strip())
        if not parsed.scheme or not parsed.hostname:
            return "<invalid-dsn>"
        user = parsed.username or ""
        masked_user = (user[:4] + "****") if len(user) > 4 else "****"
        port_part = f":{parsed.port}" if parsed.port else ""
        return f"{parsed.scheme}://{masked_user}@{parsed.hostname}{port_part}{parsed.path}"
    except Exception:
        return "<masked-dsn>"


def validate_sentry_dsn(dsn: str) -> tuple[bool, str]:
    """Validate structural integrity of a Sentry DSN URL."""
    raw = dsn.strip()
    if not raw:
        return False, "DSN is empty."
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        return False, "DSN scheme must be http or https."
    if not parsed.username:
        return False, "DSN must include a public key before '@'."
    if not parsed.hostname:
        return False, "DSN must include a Sentry ingest hostname."
    path_parts = [p for p in parsed.path.split("/") if p]
    if not path_parts or not path_parts[-1].isdigit():
        return False, "DSN path must end with a numeric Sentry project ID."
    return True, "ok"


@dataclass
class TraceForgeConfig:
    host: str = field(default_factory=lambda: os.getenv("TRACEFORGE_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(os.getenv("TRACEFORGE_PORT", "8765")))
    environment: str = field(default_factory=lambda: os.getenv("TRACEFORGE_ENV", "production"))
    llm_provider: str = field(default_factory=lambda: os.getenv("TRACEFORGE_LLM_PROVIDER", "deterministic"))
    model: str = field(default_factory=lambda: os.getenv("TRACEFORGE_MODEL", "gpt-4o"))
    openai_api_key: str = field(default_factory=lambda: os.getenv("OPENAI_API_KEY", ""))
    openai_base_url: str = field(
        default_factory=lambda: os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
    )
    live_sentry_dsn: str = field(default_factory=lambda: os.getenv("SENTRY_DSN", ""))
    target_repo: Path = DEFAULT_TARGET_REPO
    db_path: Path = DEFAULT_DB_PATH

    @property
    def local_ingest_dsn(self) -> str:
        return f"http://traceforgelocal@{self.host}:{self.port}/1"
