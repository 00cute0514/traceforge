"""Outbound webhook dispatcher (contains SSRF & missing timeout findings)."""
import urllib.request


def dispatch_merchant_webhook(callback_url: str, payload: bytes) -> int:
    # Finding: unvalidated outbound URL (SSRF risk) and missing explicit timeout
    req = urllib.request.Request(callback_url, data=payload, method="POST")
    with urllib.request.urlopen(req) as resp:
        return resp.status
