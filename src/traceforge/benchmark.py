"""Automated Before-vs-After E2E Benchmark Suite for all 3 TraceForge Scenarios."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .agent import SCENARIO_META, TraceForgeAuditor
from .config import TraceForgeConfig
from .envelope_ingest import TelemetryStore
from .models import ScenarioDiffMetric, ScenarioId
from .telemetry import init_sentry_tracing


def _pct_reduction(before_val: float, after_val: float) -> float:
    if before_val <= 0:
        return 0.0
    return round(((before_val - after_val) / before_val) * 100.0, 1)


def run_full_benchmark(
    auditor: TraceForgeAuditor,
    *,
    scenarios: list[ScenarioId] | None = None,
    model_override: str | None = None,
) -> list[ScenarioDiffMetric]:
    targets: list[ScenarioId] = scenarios or ["retry_storm", "schema_drift", "fanout_bottleneck"]
    diffs: list[ScenarioDiffMetric] = []
    for sc in targets:
        # Pair before & after under a linked session prefix so Conversations view can inspect both
        before = auditor.run_scenario(
            sc,
            "before",
            conversation_id=f"conv-{sc}-before",
            model_override=model_override,
        )
        after = auditor.run_scenario(
            sc,
            "after",
            conversation_id=f"conv-{sc}-after",
            model_override=model_override,
        )
        diffs.append(
            ScenarioDiffMetric(
                scenario=sc,
                title=SCENARIO_META[sc]["title"],
                before=before,
                after=after,
                latency_reduction_pct=_pct_reduction(before.duration_ms, after.duration_ms),
                input_token_reduction_pct=_pct_reduction(before.input_tokens, after.input_tokens),
                cost_reduction_pct=_pct_reduction(before.estimated_cost_usd, after.estimated_cost_usd),
                tool_error_delta=after.tool_errors - before.tool_errors,
                hallucination_eliminated=(before.hallucinated_approval and not after.hallucinated_approval),
            )
        )
    return diffs


def export_benchmark_report(diffs: list[ScenarioDiffMetric], out_json: Path) -> dict[str, Any]:
    payload = {
        "scenarios": [d.model_dump() for d in diffs],
    }
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def run_standalone_benchmark(db_path: Path | None = None, live_dsn: str = "") -> list[ScenarioDiffMetric]:
    cfg = TraceForgeConfig(live_sentry_dsn=live_dsn)
    if db_path is not None:
        cfg.db_path = db_path
    store = TelemetryStore(cfg.db_path)
    store.clear()
    init_sentry_tracing(cfg, store, use_local_http=False)
    auditor = TraceForgeAuditor(cfg, store)
    return run_full_benchmark(auditor)
