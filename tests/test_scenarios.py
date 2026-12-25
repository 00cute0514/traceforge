"""End-to-end tests proving all 3 production agent bugs (Before) and root-cause fixes (After)."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from traceforge.agent import TraceForgeAuditor
from traceforge.benchmark import run_full_benchmark
from traceforge.config import TraceForgeConfig
from traceforge.envelope_ingest import TelemetryStore
from traceforge.llm_backend import InstrumentedLLMClient, LLMProviderError
from traceforge.telemetry import init_sentry_tracing


def _make_auditor(tmp_path: Path) -> tuple[TraceForgeAuditor, TelemetryStore]:
    cfg = TraceForgeConfig(db_path=tmp_path / "scenarios.sqlite3")
    store = TelemetryStore(cfg.db_path)
    init_sentry_tracing(cfg, store, use_local_http=False)
    return TraceForgeAuditor(cfg, store), store


def test_scenario_1_retry_storm_token_explosion_and_fix(tmp_path: Path) -> None:
    auditor, store = _make_auditor(tmp_path)
    before = auditor.run_scenario("retry_storm", "before", conversation_id="conv-s1-before")
    after = auditor.run_scenario("retry_storm", "after", conversation_id="conv-s1-after")

    assert before.sentry_envelope_verified and after.sentry_envelope_verified
    assert before.tool_errors == 7
    assert after.tool_errors == 0
    assert before.llm_calls == 8
    assert after.llm_calls == 2
    # Quadratic context bloat causes >80% input token savings once fixed
    assert before.input_tokens > after.input_tokens * 5
    assert before.estimated_cost_usd > after.estimated_cost_usd * 4
    assert after.detected_vulnerabilities == 2
    assert after.verdict == "BLOCKED"

    # Verify Sentry error events were actually captured for the 7 failed tool spans
    before_events = store.get_trace_events(before.trace_id)
    assert len(before_events) == 7
    assert all(ev["exception_type"] == "PayloadTooLargeError" for ev in before_events)
    assert len(store.get_trace_events(after.trace_id)) == 0


def test_scenario_2_silent_schema_drift_and_hallucination_fix(tmp_path: Path) -> None:
    auditor, store = _make_auditor(tmp_path)
    before = auditor.run_scenario("schema_drift", "before", conversation_id="conv-s2-before")
    after = auditor.run_scenario("schema_drift", "after", conversation_id="conv-s2-after")

    assert before.sentry_envelope_verified and after.sentry_envelope_verified
    # Before: silent drift causes 0 errors yet approves 3 critical vulnerabilities
    assert before.tool_errors == 0
    assert before.detected_vulnerabilities == 0
    assert before.verdict == "APPROVED"
    assert before.hallucinated_approval is True

    # Verify Sentry tool span output actually preserves the raw v2 findings that contradict the LLM output
    before_spans = store.get_trace_spans(before.trace_id)
    tool_span = next(s for s in before_spans if s["tool_name"] == "verify_endpoint_contracts")
    assert '"findings"' in str(tool_span["attributes"].get("gen_ai.tool.output", ""))

    # After: strict Pydantic v2 boundary + policy gate blocks all 3 critical findings
    assert after.detected_vulnerabilities == 3
    assert after.verdict == "BLOCKED"
    assert after.hallucinated_approval is False


def test_scenario_3_fanout_bottleneck_and_parallel_fix(tmp_path: Path) -> None:
    auditor, store = _make_auditor(tmp_path)
    before = auditor.run_scenario("fanout_bottleneck", "before", conversation_id="conv-s3-before")
    after = auditor.run_scenario("fanout_bottleneck", "after", conversation_id="conv-s3-after")

    assert before.sentry_envelope_verified and after.sentry_envelope_verified
    assert before.policy_loads == 6
    assert after.policy_loads == 1
    assert before.parallelism_factor <= 1.15
    assert after.parallelism_factor >= 2.0
    assert after.duration_ms < before.duration_ms * 0.65
    assert before.detected_vulnerabilities == after.detected_vulnerabilities == 5

    # Verify all 6 concurrent tool spans in After share the same root parent_span_id
    after_spans = store.get_trace_spans(after.trace_id)
    root = next(s for s in after_spans if s["op"] == "gen_ai.invoke_agent")
    ast_spans = [s for s in after_spans if s["tool_name"] == "scan_repository_ast"]
    assert len(ast_spans) == 6
    assert all(s["parent_span_id"] == root["span_id"] for s in ast_spans)


def test_full_benchmark_suite_metrics(tmp_path: Path) -> None:
    auditor, store = _make_auditor(tmp_path)
    diffs = run_full_benchmark(auditor)
    assert len(diffs) == 3
    by_sc = {d.scenario: d for d in diffs}
    assert by_sc["retry_storm"].input_token_reduction_pct >= 85.0
    assert by_sc["schema_drift"].hallucination_eliminated is True
    assert by_sc["fanout_bottleneck"].latency_reduction_pct >= 45.0

    dash = store.get_ai_agents_dashboard()
    assert dash["overview"]["total_runs"] == 6
    assert dash["overview"]["total_conversations"] == 6
    assert dash["envelopes"]["envelope_count"] >= 6


def test_otel_genai_v3_schema_compliance(tmp_path: Path) -> None:
    """Regression test for P1-1 and P2-3: verify sentry-sdk 3.1.0 OTel GenAI schema compliance."""
    auditor, store = _make_auditor(tmp_path)
    before = auditor.run_scenario("retry_storm", "before", conversation_id="conv-schema-before")
    after = auditor.run_scenario("retry_storm", "after", conversation_id="conv-schema-after")

    after_spans = store.get_trace_spans(after.trace_id)
    chat_spans = [s for s in after_spans if s["op"] == "gen_ai.chat"]
    assert len(chat_spans) == 2

    for sp in chat_spans:
        attrs = sp["attributes"]
        # System instructions separated into gen_ai.system_instructions
        sys_instr = json.loads(attrs["gen_ai.system_instructions"])
        assert isinstance(sys_instr, list) and sys_instr[0]["type"] == "text"
        assert isinstance(sys_instr[0]["content"], str) and len(sys_instr[0]["content"]) > 10

        # Input/output messages follow OTel `parts: [{"type": "text", "content": ...}]` schema
        in_msgs = json.loads(attrs["gen_ai.input.messages"])
        assert all(m["role"] != "system" for m in in_msgs)
        assert all(
            isinstance(m.get("parts"), list) and m["parts"][0]["type"] == "text" and "content" in m["parts"][0]
            for m in in_msgs
        )
        out_msgs = json.loads(attrs["gen_ai.output.messages"])
        assert out_msgs[0]["role"] == "assistant"
        assert out_msgs[0]["parts"][0]["type"] == "text"
        assert out_msgs[0]["finish_reason"] == "stop"

        # finish_reasons must be a list[str] array, NOT a JSON-encoded string
        assert isinstance(attrs["gen_ai.response.finish_reasons"], list)
        assert attrs["gen_ai.response.finish_reasons"] == ["stop"]

        # Non-streaming calls must NOT fabricate synthetic TTFT
        assert attrs["gen_ai.response.streaming"] is False
        assert "gen_ai.response.time_to_first_token" not in attrs

        # Honest deterministic harness labeling
        assert attrs["gen_ai.provider.name"] == "deterministic-benchmark"
        assert attrs["gen_ai.response.model"] == "deterministic-policy-engine"

    # Cached token span must emit gen_ai.usage.cache_read.input_tokens
    cached_span = chat_spans[-1]
    assert int(cached_span["attributes"].get("gen_ai.usage.cache_read.input_tokens", 0)) > 0

    # Error tool spans must include gen_ai.tool.call.result
    before_spans = store.get_trace_spans(before.trace_id)
    err_tool_spans = [s for s in before_spans if s["op"] == "gen_ai.execute_tool" and s["status"] != "ok"]
    assert len(err_tool_spans) == 7
    for sp in err_tool_spans:
        assert "gen_ai.tool.call.result" in sp["attributes"]
        res_obj = json.loads(sp["attributes"]["gen_ai.tool.call.result"])
        assert res_obj["error_type"] == "PayloadTooLargeError"


def test_live_llm_consumes_reply_and_rejects_silent_fallback(tmp_path: Path) -> None:
    """Regression test for P1-2: live LLM replies control verdict & errors never fall back silently."""

    class _MockOpenAIServer:
        def __init__(self, mode: str):
            self.mode = mode
            self.requests: list[dict[str, Any]] = []
            outer = self

            class _Handler(BaseHTTPRequestHandler):
                def do_POST(self):
                    length = int(self.headers.get("Content-Length") or 0)
                    body = json.loads(self.rfile.read(length).decode("utf-8"))
                    outer.requests.append(body)
                    if outer.mode == "error":
                        self.send_response(503)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(b'{"error":{"message":"upstream overloaded"}}')
                        return
                    if outer.mode == "stream":
                        self.send_response(200)
                        self.send_header("Content-Type", "text/event-stream")
                        self.end_headers()
                        chunk1 = json.dumps(
                            {
                                "model": "gpt-4o-stream-test",
                                "choices": [{"delta": {"content": '{"verdict":"BLOCKED",'}, "finish_reason": None}],
                            }
                        )
                        chunk2 = json.dumps(
                            {
                                "model": "gpt-4o-stream-test",
                                "choices": [{"delta": {"content": '"reason":"streamed"}'}, "finish_reason": "stop"}],
                            }
                        )
                        self.wfile.write(f"data: {chunk1}\n\ndata: {chunk2}\n\ndata: [DONE]\n\n".encode("utf-8"))
                        return

                    # Mode == "block_override": live model inspects prompt and returns BLOCKED even in before mode
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    resp_payload = {
                        "model": "gpt-4o-live-test",
                        "choices": [
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": json.dumps(
                                        {
                                            "verdict": "BLOCKED",
                                            "reason": "Live model noticed suspicious empty vulnerabilities payload.",
                                        }
                                    ),
                                },
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {"prompt_tokens": 111, "completion_tokens": 22},
                    }
                    self.wfile.write(json.dumps(resp_payload).encode("utf-8"))

                def log_message(self, format: str, *args: Any) -> None:
                    return None

            self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
            self.base_url = f"http://127.0.0.1:{self._server.server_address[1]}/v1"
            self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

        def __enter__(self) -> "_MockOpenAIServer":
            self._thread.start()
            return self

        def __exit__(self, *exc: Any) -> None:
            self._server.shutdown()
            self._server.server_close()
            self._thread.join(timeout=3.0)

    # 1. Live LLM reply actually drives scenario verdict (no hardcoded APPROVED override)
    with _MockOpenAIServer("block_override") as srv:
        cfg = TraceForgeConfig(
            db_path=tmp_path / "live_ok.sqlite3",
            llm_provider="openai",
            openai_api_key="test-live-key",
            openai_base_url=srv.base_url,
            model="gpt-4o",
        )
        store = TelemetryStore(cfg.db_path)
        init_sentry_tracing(cfg, store, use_local_http=False)
        auditor = TraceForgeAuditor(cfg, store)
        summary = auditor.run_scenario("schema_drift", "before", conversation_id="conv-live-ok")

        assert len(srv.requests) == 2
        assert summary.llm_provider == "openai"
        assert summary.verdict == "BLOCKED"
        assert summary.hallucinated_approval is False
        spans = store.get_trace_spans(summary.trace_id)
        chat_spans = [s for s in spans if s["op"] == "gen_ai.chat"]
        assert all(s["attributes"]["gen_ai.provider.name"] == "openai" for s in chat_spans)
        assert all(s["attributes"]["gen_ai.response.model"] == "gpt-4o-live-test" for s in chat_spans)

    # 2. Live LLM failure must raise LLMProviderError & record error span (zero silent fallback)
    with _MockOpenAIServer("error") as srv_err:
        cfg_err = TraceForgeConfig(
            db_path=tmp_path / "live_err.sqlite3",
            llm_provider="openai",
            openai_api_key="test-live-key",
            openai_base_url=srv_err.base_url,
            model="gpt-4o",
        )
        store_err = TelemetryStore(cfg_err.db_path)
        init_sentry_tracing(cfg_err, store_err, use_local_http=False)
        auditor_err = TraceForgeAuditor(cfg_err, store_err)
        with pytest.raises(LLMProviderError, match="HTTP 503"):
            auditor_err.run_scenario("schema_drift", "before", conversation_id="conv-live-err")

        traces = store_err.list_traces()
        assert len(traces) >= 1
        err_spans = store_err.get_trace_spans(traces[0]["trace_id"])
        chat_err = next(s for s in err_spans if s["op"] == "gen_ai.chat")
        assert chat_err["status"] != "ok"
        assert "HTTP 503" in str(chat_err["attributes"].get("error.message", ""))
        assert len(store_err.get_trace_events(traces[0]["trace_id"])) >= 1

    # 3. Streaming live LLM measures TTFT strictly in seconds (float)
    with _MockOpenAIServer("stream") as srv_stream:
        cfg_s = TraceForgeConfig(
            db_path=tmp_path / "live_stream.sqlite3",
            llm_provider="openai",
            openai_api_key="test-live-key",
            openai_base_url=srv_stream.base_url,
            model="gpt-4o",
        )
        store_s = TelemetryStore(cfg_s.db_path)
        init_sentry_tracing(cfg_s, store_s, use_local_http=False)
        client = InstrumentedLLMClient(cfg_s)
        import sentry_sdk

        with sentry_sdk.isolation_scope():
            sentry_sdk.new_trace()
            res = client.chat(
                step_label="stream_test",
                messages=[{"role": "user", "content": "Check release"}],
                deterministic_reply="unused",
                scenario="schema_drift",
                mode="after",
                stream=True,
            )
        sentry_sdk.flush(timeout=2.0)
        assert res["ttft_seconds"] is not None
        assert 0.0 <= res["ttft_seconds"] < 5.0
        traces_s = store_s.list_traces()
        sp_s = store_s.get_trace_spans(traces_s[0]["trace_id"])[0]
        assert sp_s["attributes"]["gen_ai.response.streaming"] is True
        ttft_attr = float(sp_s["attributes"]["gen_ai.response.time_to_first_token"])
        assert 0.0 <= ttft_attr < 5.0
