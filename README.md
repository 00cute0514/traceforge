# TraceForge — Production Release-Audit Multi-Agent Harness with Sentry Agent Tracing

TraceForge is an open-source release-gate code auditing agent harness built with **official `sentry-sdk` (3.1.0) Agent Tracing** (`gen_ai.invoke_agent`, `gen_ai.chat`, `gen_ai.execute_tool`, `gen_ai.handoff`, and `gen_ai.conversation.id`) and an embedded **Sentry Relay-compatible Envelope Workbench**.

Instead of a toy chatbot or mock trace JSON, TraceForge runs real Python `ast` static security analysis and Pydantic v2 contract validation against a sample payment/auth microservice (`sample_target_repo/`) and reproduces **three real production multi-agent failure modes** from Before (buggy) -> Sentry Trace diagnosis -> Root-Cause Fix -> After (verified).

## Measured Before vs After Results

All metrics below are directly measured by `python scripts/reproduce_all.py` through real `sentry-sdk 3.1.0` `application/vnd.sentry.items.span.v2+json` wire envelopes:

| Scenario | Metric | Before (Buggy) | After (Root-Cause Fix) | Delta |
| --- | --- | --- | --- | --- |
| 1. Retry Storm & Token Explosion | Input Tokens / Cost | 39,456 tok ($0.10135) | 449 tok ($0.00195) | -98.9% tokens / -98.1% cost |
| 1. Retry Storm & Token Explosion | Latency / Tool Errors | 578.43 ms / 7 errors (87.5%) | 86.24 ms / 0 errors (0.0%) | -85.1% latency / -7 errors |
| 2. Silent Tool Schema Drift | Security Verdict | APPROVED (0/3 caught, hallucinated) | BLOCKED (3/3 critical caught) | Hallucination 100% -> 0% |
| 2. Silent Tool Schema Drift | Latency / Verification Cost | 133.40 ms ($0.00111) | 148.50 ms ($0.00206) | +15.1 ms to block SQLi + secret + SSRF |
| 3. Parallel Fan-out Bottleneck | Wall-Clock Latency | 1,436.68 ms (1.0x staircase) | 564.00 ms (2.18x parallel) | -60.7% latency |
| 3. Parallel Fan-out Bottleneck | Policy Loads | 6 redundant loads (N+1 lock) | 1 pre-warmed shared load | -83.3% policy loads |

## Architecture

1. **Real `sentry-sdk 3.1.0` Agent Instrumentation (`src/traceforge/telemetry.py`, `agent.py`, `llm_backend.py`)**:
   - Uses `sentry_sdk.isolation_scope()` + `sentry_sdk.new_trace()` + `start_span(..., parent_span=None)` to isolate per-run agent traces even when invoked inside FastAPI ASGI middleware.
   - Emits OpenTelemetry Generative AI semantic attributes: `sentry.op`, `gen_ai.operation.name`, `gen_ai.agent.name`, `gen_ai.conversation.id`, `gen_ai.request.model`, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.usage.input_tokens.cached`, `gen_ai.input.messages`, `gen_ai.output.messages`, `gen_ai.tool.name`, `gen_ai.tool.input`, `gen_ai.tool.output`, and `gen_ai.response.time_to_first_token`.
   - Captures real Python exceptions (`PayloadTooLargeError`, `SchemaDriftError`) via `sentry_sdk.capture_exception()` with `SpanStatus.ERROR`.
2. **Dual-Sink Sentry Transport (`src/traceforge/telemetry.py`, `envelope_ingest.py`)**:
   - **Local Sentry Relay-Compatible Ingest Server** (`POST /api/{project_id}/envelope/`) parses gzipped/ndjson `sentry-sdk` envelopes (`span.v2`, `transaction`, `event`) into SQLite and powers the local Web Console mirroring Sentry Dashboards (`AI Agents -> Overview / Models / Tools`, `AI Spans`, `Conversations`).
   - **1-Click Live Sentry Cloud Forwarding**: Paste any free Sentry Developer Plan DSN into `SENTRY_DSN` or the Web Console top bar to stream the exact same envelopes directly to `sentry.io` with zero code changes.
3. **Dual LLM Execution Backend (`src/traceforge/llm_backend.py`)**:
   - Default `local-eval` mode executes real Python `ast` security audits and deterministic BPE-approximate token accounting at `$0` cost so any judge can reproduce every trace offline without API keys.
   - Set `TRACEFORGE_LLM_PROVIDER=openai` (with `OPENAI_API_KEY`) or `TRACEFORGE_LLM_PROVIDER=ollama` to route `gen_ai.chat` turns to live OpenAI-compatible or local Ollama models.

## Quickstart (Reproduce Everything in 60 Seconds)

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt  # or: pip install sentry-sdk fastapi uvicorn httpx pydantic pytest playwright
```

### 1. Run the 1-Command E2E Benchmark

```bash
python scripts/reproduce_all.py
```

### 2. Stream Directly to Your Free Sentry Developer Plan Project

```bash
# Option A: CLI replay
PYTHONPATH=src python -m traceforge.cli replay --dsn "https://<publicKey>@<org>.ingest.sentry.io/<project_id>"

# Option B: Interactive Web Console (1-Click DSN Connector in top bar)
PYTHONPATH=src python -m traceforge.cli serve --seed
# Open http://127.0.0.1:8765
```

After running with your Sentry DSN, open Sentry:
- **Dashboards -> AI Agents (Overview / Models / Tools)**: inspect token usage, cost, and `scan_repository_ast` error rates.
- **Traces -> AI Spans**: inspect the 7-turn sawtooth retry storm vs 2-turn fixed run and the staircase vs parallel fan-out waterfall.
- **Conversations**: filter `conv-schema_drift-before` to inspect the raw `gen_ai.tool.output` (`"findings"`) contradicting the hallucinated `"APPROVED"` reply.

### 3. Run Automated Verification Tests (Unit + Envelope Wire + Playwright E2E)

```bash
pytest -v
```

## Project Layout

```text
repo/
  LICENSE                       # MIT License
  README.md
  pyproject.toml
  requirements.txt
  .env.example
  sample_target_repo/           # Real audited Python microservice + v2 contracts.json + oversized OpenAPI dump
  scripts/reproduce_all.py      # 1-command E2E reproduction script
  src/traceforge/
    agent.py                    # 3-scenario Before/After multi-agent harness
    benchmark.py                # Automated Before/After metric comparison engine
    cli.py                      # `traceforge serve | benchmark | replay`
    config.py                   # Pricing tables, DSN validator & masking
    envelope_ingest.py          # Sentry Relay-compatible envelope parser + SQLite store
    llm_backend.py              # Instrumented OpenAI/Ollama + zero-key local AST backend
    models.py                   # Strict Pydantic v2 contracts
    server.py                   # FastAPI server + /api/{project_id}/envelope/
    telemetry.py                # Official sentry-sdk 3.1.0 DualSinkSentryTransport
    tools.py                    # Real Python AST scanner & Pydantic v2 contract gate
    static/                     # Responsive commercial-grade Web Workbench UI (0px overflow)
  tests/
    test_envelope_ingest.py     # Real gzipped HTTP Sentry Envelope wire verification
    test_scenarios.py           # 3-scenario Before vs After assertions
    test_e2e_ui.py              # Playwright desktop (1440x900) & mobile (390x844) E2E suite
```

## License

MIT License. See [LICENSE](LICENSE).
