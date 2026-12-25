# TraceForge -- Release-Audit Multi-Agent Harness with Sentry Agent Tracing

TraceForge is an open-source release-gate code auditing agent harness built with **official `sentry-sdk` (3.1.0) Agent Tracing** (`gen_ai.invoke_agent`, `gen_ai.chat`, `gen_ai.execute_tool`, `gen_ai.handoff`, and `gen_ai.conversation.id`) and an embedded **Sentry Relay-compatible Envelope Workbench**.

It operates as a **Deterministic Reproducible Benchmark Harness (compatible with live OpenAI/Ollama providers)**: default `deterministic` mode runs real Python `ast` static security analysis and Pydantic v2 contract validation offline at `$0` cost, while `TRACEFORGE_LLM_PROVIDER=openai` or `ollama` routes turns to live LLM APIs, parses their real responses, and reports upstream failures loudly without silent fallback.

## Measured Before vs After Results

All metrics below are directly measured by `python scripts/reproduce_all.py` through real `sentry-sdk 3.1.0` `application/vnd.sentry.items.span.v2+json` wire envelopes:

| Scenario and Metric | Before -> After (Delta) |
| --- | --- |
| 1. Retry Storm: Input Tokens / Cost | 35,638 tok ($0.09400) -> 470 tok ($0.00224) (-98.7% tokens / -97.6% cost) |
| 1. Retry Storm: Latency / Tool Errors | 565.41 ms / 7 errors (87.5%) -> 68.80 ms / 0 errors (0.0%) (-87.8% latency / -7 errors) |
| 2. Silent Schema Drift: Security Verdict | APPROVED (0/3 caught, hallucinated) -> BLOCKED (3/3 critical caught, 0% hallucination) |
| 2. Silent Schema Drift: Latency / Cost | 131.58 ms ($0.00169) -> 163.47 ms ($0.00251) (+31.89 ms strict contract guard) |
| 3. Parallel Fan-out: Wall-Clock Latency | 1,436.10 ms (1.0x staircase) -> 631.10 ms (2.04x parallel, -56.1% latency) |
| 3. Parallel Fan-out: Policy Loads / Cost | 6 redundant loads (N+1 lock) -> 1 pre-warmed shared load (-83.3% loads / -4.3% cost) |

## Architecture

1. **Official `sentry-sdk 3.1.0` OTel GenAI Instrumentation (`src/traceforge/telemetry.py`, `agent.py`, `llm_backend.py`)**:
   - Uses `sentry_sdk.isolation_scope()` + `sentry_sdk.new_trace()` + `start_span(..., parent_span=None)` to isolate per-run agent traces even inside FastAPI ASGI requests.
   - Emits `sentry-sdk 3.1.0` OTel GenAI attributes: `sentry.op`, `gen_ai.operation.name`, `gen_ai.agent.name`, `gen_ai.conversation.id`, `gen_ai.system_instructions`, `gen_ai.input.messages` and `gen_ai.output.messages` using the official `parts: [{"type": "text", "content": ...}]` schema, `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens`, `gen_ai.usage.cache_read.input_tokens`, `gen_ai.response.finish_reasons` (`list[str]`), `gen_ai.response.streaming`, `gen_ai.tool.call.arguments`, and `gen_ai.tool.call.result` (including error paths). `gen_ai.response.time_to_first_token` is recorded strictly in seconds only during live streaming calls.
   - Captures real Python exceptions (`PayloadTooLargeError`, `SchemaDriftError`, `LLMProviderError`) via `sentry_sdk.capture_exception()` with `SpanStatus.ERROR`.
2. **Dual-Sink Sentry Transport (`src/traceforge/telemetry.py`, `envelope_ingest.py`)**:
   - **Local Sentry Relay-Compatible Ingest Server** (`POST /api/{project_id}/envelope/`) parses gzipped/ndjson `sentry-sdk` envelopes (`span.v2`, `transaction`, `event`) into SQLite and powers the local Web Console mirroring Sentry Dashboards (`AI Agents -> Overview / Models / Tools`, `AI Spans`, `Conversations`).
   - **Live Sentry Cloud Forwarding**: Uses Sentry's official `Auth.get_api_url(EndpointType.ENVELOPE)`, `X-Sentry-Auth`, and `Content-Encoding: gzip` to forward the exact same envelopes to `sentry.io`, verifying HTTP 2xx and `forwarded_count > 0` before reporting success.
3. **Dual LLM Execution Backend (`src/traceforge/llm_backend.py`)**:
   - Default `deterministic` mode (`gen_ai.provider.name="deterministic-benchmark"`, `gen_ai.response.model="deterministic-policy-engine"`) executes real Python `ast` security audits and deterministic BPE-approximate token accounting (or `tiktoken` if installed) at `$0` cost for 100% offline reproducibility.
   - Set `TRACEFORGE_LLM_PROVIDER=openai` (with `OPENAI_API_KEY`) or `TRACEFORGE_LLM_PROVIDER=ollama` to route `gen_ai.chat` turns to live OpenAI-compatible or local Ollama models; live replies directly drive agent verdicts and upstream errors raise `LLMProviderError` (no silent fallback).

## Quickstart (Reproduce Everything in 60 Seconds)

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt
```

### 1. Run the 1-Command E2E Benchmark

```bash
python scripts/reproduce_all.py
```

### 2. Stream Directly to Your Free Sentry Developer Plan Project

```bash
# Option A: CLI replay (verifies HTTP 2xx and forwarded_count > 0)
PYTHONPATH=src python -m traceforge.cli replay --dsn "https://<publicKey>@<org>.ingest.sentry.io/<project_id>"

# Option B: Interactive Web Console (1-Click DSN Connector in top bar)
PYTHONPATH=src python -m traceforge.cli serve --seed
# Open http://127.0.0.1:8765
```

After running with your Sentry DSN, open Sentry:
- **Dashboards -> AI Agents (Overview / Models / Tools)**: inspect token usage, cache-read savings, cost, and `scan_repository_ast` error rates.
- **Traces -> AI Spans**: inspect the 7-turn sawtooth retry storm vs 2-turn fixed run and the staircase vs parallel fan-out waterfall.
- **Conversations**: filter `conv-schema_drift-before` to inspect raw `gen_ai.tool.call.result` (`"findings"`) contradicting the hallucinated `"APPROVED"` reply.

### 3. Run Automated Verification Tests (9/9 PASS)

```bash
pytest -v
```

## Project Layout

```text
repo/
  LICENSE                       # MIT License
  README.md
  pyproject.toml                # sentry-sdk>=3.1.0,<4.0.0
  requirements.txt              # sentry-sdk>=3.1.0,<4.0.0
  .env.example                  # TRACEFORGE_LLM_PROVIDER=deterministic, TRACEFORGE_MODEL=gpt-4o
  sample_target_repo/           # Real audited Python microservice + v2 contracts.json + oversized OpenAPI dump
  scripts/reproduce_all.py      # 1-command E2E reproduction script
  src/traceforge/
    agent.py                    # 3-scenario Before/After multi-agent harness with live LLM decision parsing
    benchmark.py                # Automated Before/After metric comparison engine
    cli.py                      # `traceforge serve | benchmark | replay`
    config.py                   # Pricing tables, DSN validator & masking
    envelope_ingest.py          # Sentry Relay-compatible envelope parser + SQLite store
    llm_backend.py              # OTel GenAI 3.1.0 client (deterministic benchmark + live OpenAI/Ollama)
    models.py                   # Strict Pydantic v2 contracts
    server.py                   # FastAPI server + /api/{project_id}/envelope/ + strict DSN verification
    telemetry.py                # Official sentry-sdk 3.1.0 DualSinkSentryTransport (gzip + EndpointType.ENVELOPE)
    tools.py                    # Real Python AST scanner & Pydantic v2 contract gate
    static/                     # Responsive commercial-grade Web Workbench UI (0px overflow)
  tests/
    test_envelope_ingest.py     # Gzipped HTTP envelope wire + loopback live DSN replay verification
    test_scenarios.py           # 3-scenario assertions + OTel GenAI 3.1.0 schema + live LLM tests
    test_e2e_ui.py              # Playwright desktop (1440x900) & mobile (390x844) E2E suite
```

## License

MIT License. See [LICENSE](LICENSE).
