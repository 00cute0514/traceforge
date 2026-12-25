"""TraceForge CLI: run benchmarks, serve the workbench UI, or replay traces to a live Sentry DSN."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import uvicorn

from .benchmark import export_benchmark_report, run_standalone_benchmark
from .config import TraceForgeConfig, mask_dsn
from .server import create_app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="traceforge",
        description="TraceForge — Production Release-Audit Multi-Agent Harness with Sentry Agent Tracing",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_bench = sub.add_parser("benchmark", help="Run all 3 Before/After scenarios and verify Sentry envelopes")
    p_bench.add_argument("--dsn", default="", help="Optional live Sentry DSN to stream real traces to sentry.io")
    p_bench.add_argument("--out", default="", help="Optional path to write JSON benchmark report")

    p_replay = sub.add_parser("replay", help="Replay all 3 Before/After scenarios directly to your live Sentry DSN")
    p_replay.add_argument("--dsn", required=True, help="Your Sentry Developer Plan DSN")
    p_replay.add_argument("--out", default="", help="Optional path to write JSON benchmark report")

    p_serve = sub.add_parser("serve", help="Start the TraceForge Web Console & Sentry Envelope Relay server")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8765)
    p_serve.add_argument("--dsn", default="", help="Optional live Sentry DSN")
    p_serve.add_argument("--seed", action="store_true", help="Pre-run all 3 Before/After scenarios on startup")

    args = parser.parse_args(argv)

    if args.command in ("benchmark", "replay"):
        diffs = run_standalone_benchmark(live_dsn=args.dsn)
        print(f"TraceForge Benchmark Complete | Live Sentry DSN: {mask_dsn(args.dsn) or 'Local Relay Only'}")
        print("-" * 92)
        for d in diffs:
            print(
                f"[{d.scenario}] "
                f"Latency: {d.before.duration_ms:.1f}ms -> {d.after.duration_ms:.1f}ms ({d.latency_reduction_pct:+.1f}%) | "
                f"InTokens: {d.before.input_tokens} -> {d.after.input_tokens} ({d.input_token_reduction_pct:+.1f}%) | "
                f"Cost: ${d.before.estimated_cost_usd:.5f} -> ${d.after.estimated_cost_usd:.5f} | "
                f"ToolErr: {d.before.tool_errors} -> {d.after.tool_errors} | "
                f"Hallucination: {d.before.hallucinated_approval} -> {d.after.hallucinated_approval} | "
                f"EnvelopeOK: {d.before.sentry_envelope_verified and d.after.sentry_envelope_verified}"
            )
            print(f"   Trace IDs: before={d.before.trace_id} | after={d.after.trace_id}")
        if args.out:
            export_benchmark_report(diffs, Path(args.out))
            print(f"Saved JSON report to {args.out}")
        return 0

    if args.command == "serve":
        cfg = TraceForgeConfig(host=args.host, port=args.port, live_sentry_dsn=args.dsn)
        app = create_app(cfg, seed_on_start=args.seed)
        uvicorn.run(app, host=args.host, port=args.port, log_level="info")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
