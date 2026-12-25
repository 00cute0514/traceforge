"""End-to-end tests proving all 3 production agent bugs (Before) and root-cause fixes (After)."""
from __future__ import annotations

from pathlib import Path

from traceforge.agent import TraceForgeAuditor
from traceforge.benchmark import run_full_benchmark
from traceforge.config import TraceForgeConfig
from traceforge.envelope_ingest import TelemetryStore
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
