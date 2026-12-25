"""Sentry Relay-compatible Envelope Ingest Server & SQLite Telemetry Store.

Parses genuine wire-format envelopes emitted by official `sentry-sdk` (>=2.x & 3.x),
including:
- Sentry 3.x Streamed Spans v2 (`type: "span"`, `application/vnd.sentry.items.span.v2+json`)
- Sentry 2.x Transactions (`type: "transaction"`)
- Sentry Error / Exception Events (`type: "event"`)

Exposes aggregations matching Sentry Dashboards -> AI Agents (Overview, Models, Tools),
Trace Waterfall (AI Spans filter), and Conversations replay.
"""
from __future__ import annotations

import gzip
import json
import sqlite3
import threading
import time
import zlib
from pathlib import Path
from typing import Any

from .config import estimate_cost_usd


def _unwrap_attr_value(raw: Any) -> Any:
    """Unwrap Sentry v3 typed attribute envelopes {'value': ..., 'type': ...}."""
    if isinstance(raw, dict) and "value" in raw and "type" in raw and len(raw) <= 3:
        return raw["value"]
    return raw


def _flatten_attributes(attrs: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(attrs, dict):
        return {}
    return {k: _unwrap_attr_value(v) for k, v in attrs.items()}


def decompress_envelope_body(body: bytes, content_encoding: str | None = None) -> bytes:
    """Handle gzip/deflate compressed envelopes exactly as Sentry Relay does."""
    enc = (content_encoding or "").lower().strip()
    if enc == "gzip" or (len(body) >= 2 and body[:2] == b"\x1f\x8b"):
        return gzip.decompress(body)
    if enc == "deflate":
        return zlib.decompress(body)
    return body


def parse_sentry_envelope(raw_bytes: bytes, content_encoding: str | None = None) -> dict[str, Any]:
    """Parse raw Sentry Envelope wire bytes into header + typed items."""
    data = decompress_envelope_body(raw_bytes, content_encoding)
    pos = 0
    total = len(data)

    def read_line() -> bytes:
        nonlocal pos
        nl = data.find(b"\n", pos)
        if nl == -1:
            line = data[pos:]
            pos = total
            return line
        line = data[pos:nl]
        pos = nl + 1
        return line

    header_line = read_line().strip()
    if not header_line:
        raise ValueError("Empty Sentry envelope")
    envelope_header = json.loads(header_line.decode("utf-8"))

    items: list[dict[str, Any]] = []
    while pos < total:
        # Skip blank separator lines
        while pos < total and data[pos : pos + 1] in (b"\n", b"\r"):
            pos += 1
        if pos >= total:
            break
        item_header_line = read_line().strip()
        if not item_header_line:
            break
        item_header = json.loads(item_header_line.decode("utf-8"))
        length = item_header.get("length")
        if isinstance(length, int) and length >= 0:
            payload_bytes = data[pos : pos + length]
            pos += length
            if pos < total and data[pos : pos + 1] == b"\n":
                pos += 1
        else:
            payload_bytes = read_line()

        payload: Any
        try:
            payload = json.loads(payload_bytes.decode("utf-8"))
        except Exception:
            payload = payload_bytes.decode("utf-8", errors="replace")

        items.append({"header": item_header, "payload": payload})

    return {
        "header": envelope_header,
        "items": items,
        "raw_byte_length": len(raw_bytes),
    }


class TelemetryStore:
    """Thread-safe SQLite store for parsed Sentry envelopes, spans, and exception events."""

    def __init__(self, db_path: Path | str):
        self.db_path = Path(db_path)
        self._lock = threading.RLock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS envelopes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    received_at REAL NOT NULL,
                    project_id TEXT NOT NULL,
                    trace_id TEXT,
                    item_types TEXT NOT NULL,
                    byte_length INTEGER NOT NULL,
                    sdk_name TEXT,
                    sdk_version TEXT,
                    header_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS spans (
                    span_id TEXT PRIMARY KEY,
                    trace_id TEXT NOT NULL,
                    parent_span_id TEXT,
                    name TEXT NOT NULL,
                    op TEXT NOT NULL,
                    status TEXT NOT NULL,
                    is_segment INTEGER NOT NULL DEFAULT 0,
                    start_timestamp REAL NOT NULL,
                    end_timestamp REAL NOT NULL,
                    duration_ms REAL NOT NULL,
                    conversation_id TEXT NOT NULL DEFAULT '',
                    agent_name TEXT NOT NULL DEFAULT '',
                    model TEXT NOT NULL DEFAULT '',
                    tool_name TEXT NOT NULL DEFAULT '',
                    input_tokens INTEGER NOT NULL DEFAULT 0,
                    output_tokens INTEGER NOT NULL DEFAULT 0,
                    cached_input_tokens INTEGER NOT NULL DEFAULT 0,
                    cost_usd REAL NOT NULL DEFAULT 0.0,
                    scenario TEXT NOT NULL DEFAULT '',
                    mode TEXT NOT NULL DEFAULT '',
                    attributes_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_spans_trace ON spans(trace_id);
                CREATE INDEX IF NOT EXISTS idx_spans_conv ON spans(conversation_id);
                CREATE INDEX IF NOT EXISTS idx_spans_op ON spans(op);

                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    trace_id TEXT,
                    span_id TEXT,
                    received_at REAL NOT NULL,
                    level TEXT NOT NULL,
                    exception_type TEXT NOT NULL,
                    exception_value TEXT NOT NULL,
                    scenario TEXT NOT NULL DEFAULT '',
                    mode TEXT NOT NULL DEFAULT '',
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS run_metadata (
                    trace_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    conversation_id TEXT NOT NULL,
                    scenario TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    summary_json TEXT NOT NULL
                );
                """
            )

    def clear(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                "DELETE FROM envelopes; DELETE FROM spans; DELETE FROM events; DELETE FROM run_metadata;"
            )

    def ingest_raw_envelope(
        self,
        raw_bytes: bytes,
        project_id: str = "1",
        content_encoding: str | None = None,
    ) -> dict[str, Any]:
        parsed = parse_sentry_envelope(raw_bytes, content_encoding)
        header = parsed["header"]
        items = parsed["items"]
        trace_id = (header.get("trace") or {}).get("trace_id") or ""
        sdk_info = header.get("sdk") or {}
        sdk_name = str(sdk_info.get("name", ""))
        sdk_version = str(sdk_info.get("version", ""))

        item_types: list[str] = []
        spans_ingested = 0
        events_ingested = 0

        with self._lock, self._connect() as conn:
            for item in items:
                itype = str(item["header"].get("type", "unknown"))
                item_types.append(itype)
                payload = item["payload"]

                if itype == "span" and isinstance(payload, dict):
                    span_items = payload.get("items") or []
                    for sp in span_items:
                        if self._insert_v3_span(conn, sp):
                            spans_ingested += 1
                            if not trace_id:
                                trace_id = str(sp.get("trace_id", ""))
                            attrs = _flatten_attributes(sp.get("attributes"))
                            if not sdk_name and attrs.get("sentry.sdk.name"):
                                sdk_name = str(attrs["sentry.sdk.name"])
                                sdk_version = str(attrs.get("sentry.sdk.version", ""))

                elif itype == "transaction" and isinstance(payload, dict):
                    spans_ingested += self._insert_v2_transaction(conn, payload)
                    ctx_trace = (payload.get("contexts") or {}).get("trace") or {}
                    if not trace_id and ctx_trace.get("trace_id"):
                        trace_id = str(ctx_trace["trace_id"])

                elif itype == "event" and isinstance(payload, dict):
                    if self._insert_error_event(conn, payload):
                        events_ingested += 1

            conn.execute(
                """
                INSERT INTO envelopes (received_at, project_id, trace_id, item_types, byte_length, sdk_name, sdk_version, header_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    project_id,
                    trace_id,
                    ",".join(item_types),
                    parsed["raw_byte_length"],
                    sdk_name,
                    sdk_version,
                    json.dumps(header),
                ),
            )

        return {
            "status": "accepted",
            "trace_id": trace_id,
            "spans_ingested": spans_ingested,
            "events_ingested": events_ingested,
            "item_types": item_types,
            "bytes": parsed["raw_byte_length"],
        }

    def _insert_v3_span(self, conn: sqlite3.Connection, sp: dict[str, Any]) -> bool:
        span_id = str(sp.get("span_id") or "")
        trace_id = str(sp.get("trace_id") or "")
        if not span_id or not trace_id:
            return False
        attrs = _flatten_attributes(sp.get("attributes"))
        op = str(attrs.get("sentry.op") or attrs.get("gen_ai.operation.name") or "default")
        start_ts = float(sp.get("start_timestamp") or 0.0)
        end_ts = float(sp.get("end_timestamp") or start_ts)
        duration_ms = max(0.0, round((end_ts - start_ts) * 1000.0, 3))
        model = str(attrs.get("gen_ai.request.model") or attrs.get("gen_ai.response.model") or "")
        in_tok = int(attrs.get("gen_ai.usage.input_tokens") or 0)
        out_tok = int(attrs.get("gen_ai.usage.output_tokens") or 0)
        cached_tok = int(
            attrs.get("gen_ai.usage.input_tokens.cached")
            or attrs.get("gen_ai.usage.cache_read.input_tokens")
            or 0
        )
        cost = estimate_cost_usd(model, in_tok, out_tok, cached_tok) if (in_tok or out_tok) else 0.0

        conn.execute(
            """
            INSERT OR REPLACE INTO spans (
                span_id, trace_id, parent_span_id, name, op, status, is_segment,
                start_timestamp, end_timestamp, duration_ms, conversation_id, agent_name,
                model, tool_name, input_tokens, output_tokens, cached_input_tokens,
                cost_usd, scenario, mode, attributes_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                span_id,
                trace_id,
                sp.get("parent_span_id"),
                str(sp.get("name") or op),
                op,
                str(sp.get("status") or "ok"),
                1 if sp.get("is_segment") else 0,
                start_ts,
                end_ts,
                duration_ms,
                str(attrs.get("gen_ai.conversation.id") or ""),
                str(attrs.get("gen_ai.agent.name") or ""),
                model,
                str(attrs.get("gen_ai.tool.name") or ""),
                in_tok,
                out_tok,
                cached_tok,
                cost,
                str(attrs.get("traceforge.scenario") or ""),
                str(attrs.get("traceforge.mode") or ""),
                json.dumps(attrs, default=str),
            ),
        )
        return True

    def _insert_v2_transaction(self, conn: sqlite3.Connection, tx: dict[str, Any]) -> int:
        ctx_trace = (tx.get("contexts") or {}).get("trace") or {}
        trace_id = str(ctx_trace.get("trace_id") or "")
        root_span_id = str(ctx_trace.get("span_id") or "")
        count = 0
        if trace_id and root_span_id:
            root_sp = {
                "trace_id": trace_id,
                "span_id": root_span_id,
                "parent_span_id": ctx_trace.get("parent_span_id"),
                "name": tx.get("transaction") or ctx_trace.get("description") or "transaction",
                "status": ctx_trace.get("status") or "ok",
                "is_segment": True,
                "start_timestamp": tx.get("start_timestamp") or 0.0,
                "end_timestamp": tx.get("timestamp") or tx.get("start_timestamp") or 0.0,
                "attributes": {
                    **(ctx_trace.get("data") or {}),
                    "sentry.op": ctx_trace.get("op") or "transaction",
                },
            }
            if self._insert_v3_span(conn, root_sp):
                count += 1
        for child in tx.get("spans") or []:
            mapped = {
                "trace_id": child.get("trace_id") or trace_id,
                "span_id": child.get("span_id"),
                "parent_span_id": child.get("parent_span_id") or root_span_id,
                "name": child.get("description") or child.get("op") or "span",
                "status": child.get("status") or "ok",
                "is_segment": False,
                "start_timestamp": child.get("start_timestamp") or 0.0,
                "end_timestamp": child.get("timestamp") or child.get("start_timestamp") or 0.0,
                "attributes": {
                    **(child.get("data") or {}),
                    "sentry.op": child.get("op") or "default",
                },
            }
            if self._insert_v3_span(conn, mapped):
                count += 1
        return count

    def _insert_error_event(self, conn: sqlite3.Connection, ev: dict[str, Any]) -> bool:
        event_id = str(ev.get("event_id") or "")
        if not event_id:
            return False
        ctx_trace = (ev.get("contexts") or {}).get("trace") or {}
        exc_values = (ev.get("exception") or {}).get("values") or []
        exc_type = str(exc_values[0].get("type", "Error")) if exc_values else "Message"
        exc_val = (
            str(exc_values[0].get("value", ""))
            if exc_values
            else str((ev.get("logentry") or {}).get("message") or ev.get("message") or "")
        )
        tags = ev.get("tags") or {}
        conn.execute(
            """
            INSERT OR REPLACE INTO events (
                event_id, trace_id, span_id, received_at, level,
                exception_type, exception_value, scenario, mode, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                str(ctx_trace.get("trace_id") or ""),
                str(ctx_trace.get("span_id") or ""),
                time.time(),
                str(ev.get("level") or "error"),
                exc_type,
                exc_val,
                str(tags.get("traceforge.scenario") or ""),
                str(tags.get("traceforge.mode") or ""),
                json.dumps(ev, default=str),
            ),
        )
        return True

    def save_run_metadata(self, summary: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO run_metadata (
                    trace_id, run_id, conversation_id, scenario, mode, created_at, summary_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    summary["trace_id"],
                    summary["run_id"],
                    summary["conversation_id"],
                    summary["scenario"],
                    summary["mode"],
                    time.time(),
                    json.dumps(summary),
                ),
            )

    def get_trace_spans(self, trace_id: str, ai_only: bool = False) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            sql = "SELECT * FROM spans WHERE trace_id = ? "
            params: list[Any] = [trace_id]
            if ai_only:
                sql += "AND (op LIKE 'gen_ai.%' OR op LIKE 'ai.%') "
            sql += "ORDER BY start_timestamp ASC, is_segment DESC"
            rows = conn.execute(sql, params).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["attributes"] = json.loads(d.pop("attributes_json") or "{}")
                d["is_segment"] = bool(d["is_segment"])
                out.append(d)
            return out

    def get_trace_events(self, trace_id: str) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT event_id, trace_id, span_id, received_at, level, exception_type, exception_value, scenario, mode "
                "FROM events WHERE trace_id = ? ORDER BY received_at ASC",
                (trace_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def list_traces(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    s.trace_id,
                    MIN(s.start_timestamp) AS start_ts,
                    MAX(s.end_timestamp) AS end_ts,
                    COUNT(*) AS span_count,
                    SUM(CASE WHEN s.op = 'gen_ai.chat' THEN 1 ELSE 0 END) AS llm_calls,
                    SUM(CASE WHEN s.op = 'gen_ai.execute_tool' THEN 1 ELSE 0 END) AS tool_calls,
                    SUM(CASE WHEN s.op = 'gen_ai.execute_tool' AND s.status != 'ok' THEN 1 ELSE 0 END) AS tool_errors,
                    SUM(s.input_tokens) AS input_tokens,
                    SUM(s.output_tokens) AS output_tokens,
                    SUM(s.cached_input_tokens) AS cached_input_tokens,
                    ROUND(SUM(s.cost_usd), 6) AS total_cost_usd,
                    MAX(s.conversation_id) AS conversation_id,
                    MAX(CASE WHEN s.is_segment = 1 THEN s.name ELSE '' END) AS root_name,
                    MAX(s.agent_name) AS agent_name,
                    MAX(s.model) AS model,
                    MAX(s.scenario) AS scenario,
                    MAX(s.mode) AS mode
                FROM spans s
                GROUP BY s.trace_id
                HAVING SUM(CASE WHEN s.op LIKE 'gen_ai.%' OR s.op LIKE 'ai.%' THEN 1 ELSE 0 END) > 0
                ORDER BY start_ts DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

            meta_map = {
                r["trace_id"]: json.loads(r["summary_json"])
                for r in conn.execute("SELECT trace_id, summary_json FROM run_metadata").fetchall()
            }
            err_counts = {
                r["trace_id"]: r["cnt"]
                for r in conn.execute(
                    "SELECT trace_id, COUNT(*) AS cnt FROM events GROUP BY trace_id"
                ).fetchall()
            }

            result: list[dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d["duration_ms"] = round(max(0.0, (d["end_ts"] - d["start_ts"]) * 1000.0), 2)
                d["error_events"] = err_counts.get(d["trace_id"], 0)
                d["run_summary"] = meta_map.get(d["trace_id"])
                result.append(d)
            return result

    def get_ai_agents_dashboard(self) -> dict[str, Any]:
        """Mirror Sentry Dashboards -> AI Agents (Overview, Models, Tools) + Conversations."""
        with self._lock, self._connect() as conn:
            env_stats = dict(
                conn.execute(
                    "SELECT COUNT(*) AS envelope_count, COALESCE(SUM(byte_length), 0) AS total_bytes, "
                    "MAX(sdk_name) AS sdk_name, MAX(sdk_version) AS sdk_version FROM envelopes"
                ).fetchone()
            )
            overview = dict(
                conn.execute(
                    """
                    SELECT
                        COUNT(DISTINCT CASE WHEN op LIKE 'gen_ai.%' OR op LIKE 'ai.%' THEN trace_id END) AS total_runs,
                        COUNT(DISTINCT CASE WHEN conversation_id != '' THEN conversation_id END) AS total_conversations,
                        SUM(CASE WHEN op LIKE 'gen_ai.%' OR op LIKE 'ai.%' THEN 1 ELSE 0 END) AS total_spans,
                        COALESCE(SUM(CASE WHEN op = 'gen_ai.chat' THEN 1 ELSE 0 END), 0) AS llm_calls,
                        COALESCE(SUM(CASE WHEN op = 'gen_ai.execute_tool' THEN 1 ELSE 0 END), 0) AS tool_calls,
                        COALESCE(SUM(CASE WHEN op = 'gen_ai.execute_tool' AND status != 'ok' THEN 1 ELSE 0 END), 0) AS tool_errors,
                        COALESCE(SUM(input_tokens), 0) AS total_input_tokens,
                        COALESCE(SUM(output_tokens), 0) AS total_output_tokens,
                        COALESCE(SUM(cached_input_tokens), 0) AS total_cached_tokens,
                        ROUND(COALESCE(SUM(cost_usd), 0.0), 6) AS total_cost_usd
                    FROM spans
                    """
                ).fetchone()
            )
            models = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT
                        model,
                        COUNT(*) AS calls,
                        ROUND(AVG(duration_ms), 2) AS avg_latency_ms,
                        ROUND(MAX(duration_ms), 2) AS pmax_latency_ms,
                        SUM(input_tokens) AS input_tokens,
                        SUM(output_tokens) AS output_tokens,
                        SUM(cached_input_tokens) AS cached_input_tokens,
                        ROUND(SUM(cost_usd), 6) AS cost_usd
                    FROM spans
                    WHERE op = 'gen_ai.chat' AND model != ''
                    GROUP BY model
                    ORDER BY calls DESC
                    """
                ).fetchall()
            ]
            tools = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT
                        tool_name,
                        COUNT(*) AS calls,
                        SUM(CASE WHEN status != 'ok' THEN 1 ELSE 0 END) AS errors,
                        ROUND(100.0 * SUM(CASE WHEN status != 'ok' THEN 1 ELSE 0 END) / MAX(COUNT(*), 1), 1) AS error_rate_pct,
                        ROUND(AVG(duration_ms), 2) AS avg_latency_ms,
                        ROUND(MAX(duration_ms), 2) AS max_latency_ms
                    FROM spans
                    WHERE op = 'gen_ai.execute_tool' AND tool_name != ''
                    GROUP BY tool_name
                    ORDER BY errors DESC, calls DESC
                    """
                ).fetchall()
            ]
            conversations = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT
                        conversation_id,
                        COUNT(DISTINCT trace_id) AS trace_count,
                        MIN(start_timestamp) AS first_ts,
                        MAX(end_timestamp) AS last_ts,
                        SUM(input_tokens + output_tokens) AS total_tokens,
                        ROUND(SUM(cost_usd), 6) AS total_cost_usd,
                        MAX(scenario) AS scenario,
                        GROUP_CONCAT(DISTINCT mode) AS modes
                    FROM spans
                    WHERE conversation_id != ''
                    GROUP BY conversation_id
                    ORDER BY last_ts DESC
                    LIMIT 30
                    """
                ).fetchall()
            ]
            recent_events = [
                dict(r)
                for r in conn.execute(
                    "SELECT event_id, trace_id, span_id, received_at, level, exception_type, exception_value, scenario, mode "
                    "FROM events ORDER BY received_at DESC LIMIT 30"
                ).fetchall()
            ]

        return {
            "envelopes": env_stats,
            "overview": overview,
            "models": models,
            "tools": tools,
            "conversations": conversations,
            "recent_events": recent_events,
        }
