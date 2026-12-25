"""In-memory LRU cache helper (clean module)."""
from functools import lru_cache


@lru_cache(maxsize=256)
def compute_tax_rate_bps(region_code: str) -> int:
    rates = {"US-CA": 725, "US-NY": 887, "KR-SEOUL": 1000, "EU-DE": 1900}
    return rates.get(region_code.upper(), 0)
