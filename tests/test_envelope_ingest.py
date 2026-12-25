"""Tests proving real sentry-sdk 3.x HTTP Envelope wire format ingestion and parsing."""
from __future__ import annotations

import gzip
from pathlib import Path

import sentry_sdk
from fastapi.testclient import TestClient
from sentry_sdk.ai.utils import set_conversation_id
from sentry_sdk.consts import OP, SPANDATA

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
