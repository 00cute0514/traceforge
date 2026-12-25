"""One-command reproducible E2E verification script for judges and CI."""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from traceforge.benchmark import export_benchmark_report, run_standalone_benchmark


def main() -> int:
    live_dsn = sys.argv[1] if len(sys.argv) > 1 else ""
    out_file = ROOT / "benchmark_results.json"
    diffs = run_standalone_benchmark(live_dsn=live_dsn)
    payload = export_benchmark_report(diffs, out_file)

    print("=== TraceForge E2E Sentry Agent Tracing Verification ===")
    for item in payload["scenarios"]:
        b = item["before"]
        a = item["after"]
        def _fmt_delta(v: float) -> str:
            return f"-{v:.1f}%" if v >= 0 else f"+{abs(v):.1f}%"

        print(
            f"\n[{item['scenario']}] {item['title']}\n"
            f"  Before: trace={b['trace_id']} | duration={b['duration_ms']}ms | "
            f"in_tokens={b['input_tokens']} | cost=${b['estimated_cost_usd']:.5f} | "
            f"tool_errors={b['tool_errors']} | verdict={b['verdict']} | hallucinated={b['hallucinated_approval']}\n"
            f"  After : trace={a['trace_id']} | duration={a['duration_ms']}ms | "
            f"in_tokens={a['input_tokens']} | cost=${a['estimated_cost_usd']:.5f} | "
            f"tool_errors={a['tool_errors']} | verdict={a['verdict']} | hallucinated={a['hallucinated_approval']}\n"
            f"  Delta : latency {_fmt_delta(item['latency_reduction_pct'])} | "
            f"input_tokens {_fmt_delta(item['input_token_reduction_pct'])} | cost {_fmt_delta(item['cost_reduction_pct'])}"
        )
    print(f"\nReport written to: {out_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
