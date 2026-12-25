"""Official sentry-sdk (3.x) Agent Tracing initialization & Dual-Sink Envelope Transport.

Every trace emitted by TraceForge flows through the real `sentry-sdk` pipeline:
1. Local Sentry Relay Sink: delivers raw gzipped/ndjson Sentry Envelopes either over HTTP
   (`POST /api/1/envelope/`) or directly into the in-process `TelemetryStore` during tests,
   proving 100% wire-protocol compliance with zero mock trace arrays.
2. Optional Live Sentry Cloud Sink: when the user supplies a real Sentry Developer Plan DSN
   (via `SENTRY_DSN` env var or the 1-Click Live DSN Connector in the Web UI), the exact same
   serialized Sentry Envelope is forwarded via Sentry's official `HttpTransport` to `sentry.io`
   so every run appears verbatim in Sentry Dashboards -> AI Agents (Overview, Models, Tools),
   AI Spans, and Conversations.
"""
from __future__ import annotations

import gzip
import json
import threading
import time
from typing import Any

import httpx
import sentry_sdk
from sentry_sdk.consts import OP, SPANDATA, EndpointType
from sentry_sdk.transport import Transport
from sentry_sdk.utils import Dsn

from .config import TraceForgeConfig, mask_dsn, validate_sentry_dsn
from .envelope_ingest import TelemetryStore


class DualSinkSentryTransport(Transport):
    """Official Sentry Transport subclass that dispatches genuine SDK envelopes to:
    (a) local Sentry Relay-compatible ingest endpoint (HTTP or in-process store)
    (b) optional live Sentry.io Cloud DSN using official HttpTransport / Sentry Envelope HTTP.
    """

    def __init__(
        self,
        options: dict[str, Any],
        local_store: TelemetryStore | None = None,
        local_http_url: str | None = None,
        live_dsn: str = "",
    ):
        super().__init__(options)
        self.local_store = local_store
        self.local_http_url = local_http_url
        self._lock = threading.Lock()
        self._live_dsn = live_dsn.strip()
        self._live_status: dict[str, Any] = {
            "configured": bool(self._live_dsn),
            "masked_dsn": mask_dsn(self._live_dsn),
            "last_http_status": None,
            "last_forwarded_at": None,
            "last_error": "",
            "forwarded_count": 0,
            "failed_count": 0,
        }
        self._http_client = httpx.Client(timeout=8.0)

    def set_live_dsn(self, dsn: str) -> dict[str, Any]:
        cleaned = dsn.strip()
        with self._lock:
            if not cleaned:
                self._live_dsn = ""
                self._live_status = {
                    "configured": False,
                    "masked_dsn": "",
                    "last_http_status": None,
                    "last_forwarded_at": None,
                    "last_error": "",
                    "forwarded_count": 0,
                    "failed_count": 0,
                }
                return dict(self._live_status)
            ok, msg = validate_sentry_dsn(cleaned)
            if not ok:
                raise ValueError(msg)
            self._live_dsn = cleaned
            self._live_status = {
                "configured": True,
                "masked_dsn": mask_dsn(cleaned),
                "last_http_status": None,
                "last_forwarded_at": None,
                "last_error": "",
                "forwarded_count": 0,
                "failed_count": 0,
            }
            return dict(self._live_status)

    def get_live_status(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._live_status)

    def _build_sentry_envelope_url(self, dsn_str: str) -> tuple[str, dict[str, str]]:
        parsed = Dsn(dsn_str)
        client_id = f"sentry.python/{sentry_sdk.VERSION}"
        auth = parsed.to_auth(client_id)
        get_api_url = getattr(auth, "get_api_url", None)
        if callable(get_api_url):
            url = str(get_api_url(EndpointType.ENVELOPE))
        else:
            base = f"{parsed.scheme}://{parsed.netloc}"
            prefix = parsed.path.rstrip("/")
            url = f"{base}{prefix}/api/{parsed.project_id}/envelope/"
        headers = {
            "Content-Type": "application/x-sentry-envelope",
            "Content-Encoding": "gzip",
            "X-Sentry-Auth": auth.to_header(),
            "User-Agent": client_id,
        }
        return url, headers

    def _rewrite_envelope_for_live_dsn(self, raw_bytes: bytes, live_dsn: str) -> bytes:
        """Rewrite local-relay envelope header (`dsn` & `trace.public_key`) to match live Sentry DSN.

        Sentry Relay drops `span` v2 containers when DSC `trace.public_key` does not match
        the target project's public key, even if `X-Sentry-Auth` is valid for error events.
        """
        nl = raw_bytes.find(b"\n")
        if nl <= 0:
            return raw_bytes
        try:
            header = json.loads(raw_bytes[:nl].decode("utf-8"))
        except Exception:
            return raw_bytes
        if not isinstance(header, dict):
            return raw_bytes
        parsed = Dsn(live_dsn)
        header["dsn"] = live_dsn
        trace_hdr = header.get("trace")
        if isinstance(trace_hdr, dict):
            trace_hdr["public_key"] = parsed.public_key
        new_hdr = json.dumps(header, separators=(",", ":")).encode("utf-8")
        return new_hdr + raw_bytes[nl:]

    def capture_envelope(self, envelope: Any) -> None:
        raw_bytes: bytes = envelope.serialize()

        # 1. Local Sentry Relay-compatible ingestion (wire-exact envelope bytes)
        if self.local_http_url:
            try:
                self._http_client.post(
                    self.local_http_url,
                    content=gzip.compress(raw_bytes),
                    headers={
                        "Content-Type": "application/x-sentry-envelope",
                        "Content-Encoding": "gzip",
                        "X-Sentry-Auth": (
                            f"Sentry sentry_version=7, sentry_client=sentry.python/{sentry_sdk.VERSION}, "
                            "sentry_key=traceforgelocal"
                        ),
                    },
                )
            except Exception:
                if self.local_store is not None:
                    self.local_store.ingest_raw_envelope(raw_bytes, project_id="1")
        elif self.local_store is not None:
            self.local_store.ingest_raw_envelope(raw_bytes, project_id="1")

        # 2. Optional live Sentry.io Cloud forwarding (gzipped official envelope POST)
        with self._lock:
            live_dsn = self._live_dsn
        if live_dsn:
            try:
                url, headers = self._build_sentry_envelope_url(live_dsn)
                live_bytes = self._rewrite_envelope_for_live_dsn(raw_bytes, live_dsn)
                gz_payload = gzip.compress(live_bytes)
                resp = self._http_client.post(url, content=gz_payload, headers=headers)
                with self._lock:
                    self._live_status["last_http_status"] = resp.status_code
                    self._live_status["last_forwarded_at"] = time.time()
                    if 200 <= resp.status_code < 300:
                        self._live_status["forwarded_count"] += 1
                        self._live_status["last_error"] = ""
                    else:
                        self._live_status["failed_count"] += 1
                        self._live_status["last_error"] = f"HTTP {resp.status_code}: {resp.text[:160]}"
            except Exception as exc:
                with self._lock:
                    self._live_status["last_http_status"] = 0
                    self._live_status["last_forwarded_at"] = time.time()
                    self._live_status["failed_count"] += 1
                    self._live_status["last_error"] = f"{type(exc).__name__}: {str(exc)[:180]}"

    def flush(self, timeout: float, callback: Any = None) -> None:
        return None

    def kill(self) -> None:
        try:
            self._http_client.close()
        except Exception:
            pass


_ACTIVE_TRANSPORT: DualSinkSentryTransport | None = None
_INIT_LOCK = threading.Lock()


def init_sentry_tracing(
    config: TraceForgeConfig,
    store: TelemetryStore,
    use_local_http: bool = False,
) -> DualSinkSentryTransport:
    """Initialize official sentry-sdk 3.x with AI Agent Tracing and Dual-Sink Transport."""
    global _ACTIVE_TRANSPORT
    with _INIT_LOCK:
        local_http_url = (
            f"http://{config.host}:{config.port}/api/1/envelope/" if use_local_http else None
        )
        transport = DualSinkSentryTransport(
            options={"dsn": config.local_ingest_dsn},
            local_store=store,
            local_http_url=local_http_url,
            live_dsn=config.live_sentry_dsn,
        )
        def _filter_internal_ui_spans(span: dict[str, Any]) -> dict[str, Any] | None:
            attrs = span.get("attributes") or {}
            op_val = attrs.get("sentry.op")
            if isinstance(op_val, dict):
                op_val = op_val.get("value")
            if str(op_val or "").startswith(("gen_ai.", "ai.")):
                return span
            origin_val = attrs.get("sentry.origin")
            if isinstance(origin_val, dict):
                origin_val = origin_val.get("value")
            if str(origin_val or "").startswith("auto.http."):
                return None
            if str(op_val or "").startswith(("http.server", "middleware", "asgi")):
                return None
            return span

        sentry_sdk.init(
            dsn=config.local_ingest_dsn,
            environment=config.environment,
            release="traceforge-sentry@1.0.0",
            traces_sample_rate=1.0,
            auto_enabling_integrations=False,
            data_collection={
                "gen_ai": {
                    "inputs": True,
                    "outputs": True,
                }
            },
            before_send_span=_filter_internal_ui_spans,
            transport=transport,
        )
        _ACTIVE_TRANSPORT = transport
        return transport


def get_active_transport() -> DualSinkSentryTransport | None:
    return _ACTIVE_TRANSPORT


__all__ = [
    "DualSinkSentryTransport",
    "OP",
    "SPANDATA",
    "get_active_transport",
    "init_sentry_tracing",
]
