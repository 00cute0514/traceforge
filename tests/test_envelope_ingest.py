"""Tests proving real sentry-sdk 3.x HTTP Envelope wire format ingestion and parsing."""
from __future__ import annotations

import gzip
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import sentry_sdk
from fastapi.testclient import TestClient
from sentry_sdk.ai.utils import set_conversation_id
from sentry_sdk.consts import OP, SPANDATA

from traceforge.cli import main as cli_main
from traceforge.config import TraceForgeConfig
from traceforge.envelope_ingest import TelemetryStore, parse_sentry_envelope
from traceforge.server import create_app


def test_real_sentry_sdk_envelope_parsed_over_http(tmp_path: Path) -> None:
    """Capture a genuine sentry-sdk envelope and POST it (gzipped) to /api/1/envelope/."""
    db_file = tmp_path / "test_ingest.sqlite3"
    cfg = TraceForgeConfig(db_path=db_file)
    app = create_app(cfg, seed_on_start=False)

    captured_raw: list[bytes] = []

    class RawRecorder(sentry_sdk.Transport):
        def capture_envelope(self, envelope):
            captured_raw.append(envelope.serialize())

    sentry_sdk.init(
        dsn="http://testkey@127.0.0.1:8765/1",
        traces_sample_rate=1.0,
        transport=RawRecorder(),
    )

    with sentry_sdk.new_scope():
        sentry_sdk.new_trace()
        set_conversation_id("conv-wire-verify")
        with sentry_sdk.start_span(
            name="invoke_agent WireVerifier",
            attributes={
                "sentry.op": OP.GEN_AI_INVOKE_AGENT,
                SPANDATA.GEN_AI_OPERATION_NAME: "invoke_agent",
                SPANDATA.GEN_AI_AGENT_NAME: "WireVerifier",
            },
        ) as root:
            trace_id = root.trace_id
            with sentry_sdk.start_span(
                name="chat gpt-4o",
                attributes={
                    "sentry.op": OP.GEN_AI_CHAT,
                    SPANDATA.GEN_AI_OPERATION_NAME: "chat",
                    SPANDATA.GEN_AI_REQUEST_MODEL: "gpt-4o",
                    SPANDATA.GEN_AI_USAGE_INPUT_TOKENS: 512,
                    SPANDATA.GEN_AI_USAGE_OUTPUT_TOKENS: 96,
                },
            ):
                pass
            with sentry_sdk.start_span(
                name="execute_tool scan_repository_ast",
                attributes={
                    "sentry.op": OP.GEN_AI_EXECUTE_TOOL,
                    SPANDATA.GEN_AI_OPERATION_NAME: "execute_tool",
                    SPANDATA.GEN_AI_TOOL_NAME: "scan_repository_ast",
                },
            ):
                pass

    sentry_sdk.flush(timeout=2.0)
    assert len(captured_raw) >= 1

    # Verify raw parser and gzipped HTTP POST to FastAPI Sentry Relay endpoint
    parsed = parse_sentry_envelope(captured_raw[0])
    assert parsed["items"], "Envelope must contain at least one item"

    with TestClient(app) as client:
        gz_payload = gzip.compress(captured_raw[0])
        resp = client.post(
            "/api/1/envelope/",
            content=gz_payload,
            headers={
                "Content-Type": "application/x-sentry-envelope",
                "Content-Encoding": "gzip",
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["spans_ingested"] == 3
        assert body["trace_id"] == trace_id

        detail = client.get(f"/api/traces/{trace_id}?ai_only=true")
        assert detail.status_code == 200
        data = detail.json()
        assert data["span_count"] == 3
        ops = {s["op"] for s in data["spans"]}
        assert ops == {"gen_ai.invoke_agent", "gen_ai.chat", "gen_ai.execute_tool"}
        assert all(s["conversation_id"] == "conv-wire-verify" for s in data["spans"])

        dash = client.get("/api/dashboard/ai-agents").json()
        assert dash["overview"]["total_input_tokens"] == 512
        assert dash["overview"]["total_output_tokens"] == 96
        assert dash["tools"][0]["tool_name"] == "scan_repository_ast"


class _LoopbackSentryCollector:
    """Minimal local HTTP Sentry Envelope receiver for P0-1 regression testing."""

    def __init__(self, status_code: int = 200):
        self.status_code = status_code
        self.received: list[dict[str, Any]] = []
        collector = self

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                collector.received.append(
                    {
                        "path": self.path,
                        "content_encoding": self.headers.get("Content-Encoding", ""),
                        "content_type": self.headers.get("Content-Type", ""),
                        "x_sentry_auth": self.headers.get("X-Sentry-Auth", ""),
                        "raw_body": body,
                    }
                )
                self.send_response(collector.status_code)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                if 200 <= collector.status_code < 300:
                    self.wfile.write(b'{"id":"ok"}')
                else:
                    self.wfile.write(b'{"detail":"collector rejected envelope"}')

            def log_message(self, format: str, *args: Any) -> None:
                return None

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "_LoopbackSentryCollector":
        self._thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3.0)


def test_p0_1_cli_replay_and_web_api_live_dsn_loopback(tmp_path: Path) -> None:
    """Regression test for P0-1: real gzipped envelope forwarding over loopback DSN."""
    # 1. CLI `traceforge replay --dsn` against working loopback Sentry receiver
    with _LoopbackSentryCollector(status_code=200) as collector:
        dsn = f"http://loopbackkey123@127.0.0.1:{collector.port}/42"
        out_json = tmp_path / "replay_report.json"
        rc = cli_main(["replay", "--dsn", dsn, "--out", str(out_json)])
        assert rc == 0
        assert out_json.exists()
        assert len(collector.received) >= 6, f"Expected >=6 forwarded envelopes, got {len(collector.received)}"

        span_ops: set[str] = set()
        for req in collector.received:
            assert req["path"] == "/api/42/envelope/"
            assert req["content_encoding"].lower() == "gzip"
            assert req["raw_body"][:2] == b"\x1f\x8b", "Payload must be genuinely gzip-compressed"
            assert "sentry_key=loopbackkey123" in req["x_sentry_auth"]
            parsed = parse_sentry_envelope(req["raw_body"], content_encoding="gzip")
            # Verify DSC public_key and dsn were rewritten from local relay to live DSN
            env_hdr = parsed["header"]
            assert env_hdr.get("dsn") == dsn
            if isinstance(env_hdr.get("trace"), dict):
                assert env_hdr["trace"].get("public_key") == "loopbackkey123"
            for item in parsed["items"]:
                if item["header"].get("type") == "span":
                    for sp in item["payload"].get("items") or []:
                        attrs = sp.get("attributes") or {}
                        op_raw = attrs.get("sentry.op")
                        op_val = op_raw.get("value") if isinstance(op_raw, dict) else op_raw
                        if op_val:
                            span_ops.add(str(op_val))
        assert {"gen_ai.invoke_agent", "gen_ai.chat", "gen_ai.execute_tool"}.issubset(span_ops)

    # 2. Web API POST /api/sentry/dsn with working receiver -> HTTP 200 & forwarded_count > 0
    db_file = tmp_path / "web_dsn_test.sqlite3"
    cfg = TraceForgeConfig(db_path=db_file)
    app = create_app(cfg, seed_on_start=False)
    with _LoopbackSentryCollector(status_code=200) as ok_collector, TestClient(app) as client:
        dsn_ok = f"http://webkey999@127.0.0.1:{ok_collector.port}/7"
        resp = client.post("/api/sentry/dsn", json={"dsn": dsn_ok, "test_connection": True})
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["ok"] is True
        assert data["live_sentry"]["forwarded_count"] >= 1
        assert data["live_sentry"]["last_http_status"] == 200
        assert data["live_sentry"]["last_error"] == ""
        assert len(ok_collector.received) >= 1
        assert ok_collector.received[0]["path"] == "/api/7/envelope/"

    # 3. Web API POST /api/sentry/dsn with rejecting receiver (HTTP 500) -> HTTP 502 (never false 200)
    with _LoopbackSentryCollector(status_code=500) as bad_collector, TestClient(app) as client:
        dsn_bad = f"http://badkey999@127.0.0.1:{bad_collector.port}/7"
        resp = client.post("/api/sentry/dsn", json={"dsn": dsn_bad, "test_connection": True})
        assert resp.status_code == 502
        data = resp.json()
        assert data["live_sentry"]["forwarded_count"] == 0
        assert data["live_sentry"]["failed_count"] >= 1
        assert "HTTP 500" in data["live_sentry"]["last_error"]
