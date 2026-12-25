"""FastAPI Web Console + Sentry Relay-Compatible Envelope Ingest Server."""
from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import sentry_sdk
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from .agent import SCENARIO_META, TraceForgeAuditor
from .benchmark import run_full_benchmark
from .config import TraceForgeConfig, mask_dsn
from .envelope_ingest import TelemetryStore
from .llm_backend import LLMProviderError
from .models import AgentRunRequest, LiveDsnConfigRequest
from .telemetry import get_active_transport, init_sentry_tracing

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(
    config: TraceForgeConfig | None = None,
    *,
    seed_on_start: bool = False,
    use_local_http: bool = False,
) -> FastAPI:
    cfg = config or TraceForgeConfig()
    store = TelemetryStore(cfg.db_path)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        init_sentry_tracing(cfg, store, use_local_http=use_local_http)
        if seed_on_start and not store.list_traces(limit=1):
            auditor = TraceForgeAuditor(cfg, store)
            run_full_benchmark(auditor)
        yield

    app = FastAPI(
        title="TraceForge — Sentry Agent Tracing Workbench",
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.config = cfg
    app.state.store = store

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    async def root_index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> Response:
        svg = (
            "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 28 28'>"
            "<rect x='2' y='2' width='24' height='24' rx='6' fill='#16122B' stroke='#8E75FF' stroke-width='2'/>"
            "<path d='M7 18L11.5 9.5L15.5 16L18.5 12L21 18' fill='none' stroke='#18D4A7' stroke-width='2.2'/>"
            "</svg>"
        )
        return Response(content=svg, media_type="image/svg+xml")

    # ------------------------------------------------------------------
    # Real Sentry Relay-Compatible Envelope Endpoint
    # ------------------------------------------------------------------
    @app.post("/api/{project_id}/envelope/")
    async def ingest_sentry_envelope(project_id: str, request: Request) -> JSONResponse:
        raw_body = await request.body()
        if not raw_body:
            raise HTTPException(status_code=400, detail="Empty Sentry envelope body")
        try:
            res = store.ingest_raw_envelope(
                raw_body,
                project_id=project_id,
                content_encoding=request.headers.get("content-encoding"),
            )
            return JSONResponse(status_code=200, content={"id": res["trace_id"], **res})
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid Sentry envelope: {exc}") from exc

    # ------------------------------------------------------------------
    # Workbench Status & Live Sentry DSN 1-Click Connector
    # ------------------------------------------------------------------
    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        transport = get_active_transport()
        live = transport.get_live_status() if transport else {"configured": False, "masked_dsn": ""}
        return {
            "status": "ok",
            "sentry_sdk_version": sentry_sdk.VERSION,
            "llm_provider": cfg.llm_provider,
            "default_model": cfg.model,
            "local_ingest_dsn": mask_dsn(cfg.local_ingest_dsn),
            "live_sentry": live,
            "scenarios": SCENARIO_META,
        }

    @app.post("/api/sentry/dsn")
    async def configure_live_dsn(req: LiveDsnConfigRequest) -> Response:
        transport = get_active_transport()
        if transport is None:
            raise HTTPException(status_code=503, detail="Sentry transport not initialized")
        try:
            status = transport.set_live_dsn(req.dsn)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if req.test_connection and status.get("configured"):
            before_fwd = int(status.get("forwarded_count", 0))
            auditor = TraceForgeAuditor(cfg, store)
            test_run = auditor.run_scenario("schema_drift", "after", conversation_id="conv-dsn-verify")
            status = transport.get_live_status()
            http_code = status.get("last_http_status")
            forwarded_ok = (
                int(status.get("forwarded_count", 0)) > before_fwd
                and test_run.live_sentry_forwarded
                and isinstance(http_code, int)
                and 200 <= http_code < 300
                and not status.get("last_error")
            )
            if not forwarded_ok:
                err_msg = status.get("last_error") or "Upstream Sentry endpoint did not acknowledge envelope."
                return JSONResponse(
                    status_code=502,
                    content={
                        "detail": f"Live Sentry forwarding failed (HTTP {http_code or 0}, forwarded={status.get('forwarded_count', 0)}): {err_msg}",
                        "live_sentry": status,
                        "verification_trace_id": test_run.trace_id,
                    },
                )
            return JSONResponse(
                status_code=200,
                content={
                    "ok": True,
                    "live_sentry": status,
                    "verification_trace_id": test_run.trace_id,
                },
            )
        return JSONResponse(status_code=200, content={"ok": True, "live_sentry": status})

    # ------------------------------------------------------------------
    # Agent Execution & 3-Scenario Benchmark API
    # ------------------------------------------------------------------
    @app.post("/api/agent/run")
    async def run_single_scenario(req: AgentRunRequest) -> dict[str, Any]:
        auditor = TraceForgeAuditor(cfg, store)
        try:
            summary = auditor.run_scenario(
                req.scenario,
                req.mode,
                conversation_id=req.conversation_id,
                model_override=req.model,
            )
        except LLMProviderError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return summary.model_dump()

    @app.post("/api/benchmark/run")
    async def run_benchmark_all(model: str | None = Query(default=None)) -> dict[str, Any]:
        auditor = TraceForgeAuditor(cfg, store)
        try:
            diffs = run_full_benchmark(auditor, model_override=model)
        except LLMProviderError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return {
            "scenarios": [d.model_dump() for d in diffs],
            "dashboard": store.get_ai_agents_dashboard(),
        }

    @app.post("/api/telemetry/clear")
    async def clear_telemetry() -> dict[str, str]:
        store.clear()
        return {"status": "cleared"}

    # ------------------------------------------------------------------
    # Sentry AI Agents Dashboard, Trace Waterfall & Conversations API
    # ------------------------------------------------------------------
    @app.get("/api/dashboard/ai-agents")
    async def ai_agents_dashboard() -> dict[str, Any]:
        return store.get_ai_agents_dashboard()

    @app.get("/api/traces")
    async def list_traces(limit: int = Query(default=40, ge=1, le=200)) -> dict[str, Any]:
        return {"traces": store.list_traces(limit=limit)}

    @app.get("/api/traces/{trace_id}")
    async def trace_detail(trace_id: str, ai_only: bool = Query(default=False)) -> dict[str, Any]:
        spans = store.get_trace_spans(trace_id, ai_only=ai_only)
        if not spans:
            raise HTTPException(status_code=404, detail=f"Trace not found: {trace_id}")
        events = store.get_trace_events(trace_id)
        min_start = min(s["start_timestamp"] for s in spans)
        max_end = max(s["end_timestamp"] for s in spans)
        total_ms = max(0.001, (max_end - min_start) * 1000.0)
        enriched = []
        for s in spans:
            offset_ms = round(max(0.0, (s["start_timestamp"] - min_start) * 1000.0), 3)
            enriched.append(
                {
                    **s,
                    "offset_ms": offset_ms,
                    "offset_pct": round((offset_ms / total_ms) * 100.0, 2),
                    "width_pct": round(max(1.2, (s["duration_ms"] / total_ms) * 100.0), 2),
                }
            )
        return {
            "trace_id": trace_id,
            "total_duration_ms": round(total_ms, 2),
            "span_count": len(enriched),
            "spans": enriched,
            "events": events,
        }

    return app
