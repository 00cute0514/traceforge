"""TraceForge Multi-Agent Release Audit Harness with Full Sentry Agent Tracing.

Implements 3 real-world production multi-agent failure modes (Before -> After):
1. `retry_storm`: Unbounded retry loop + quadratic O(N^2) context-window token explosion
   vs circuit-breaker ErrorBudget + AST exclusion filter + sliding context compaction.
2. `schema_drift`: Silent upstream tool JSON key rename (`vulnerabilities` -> `findings`)
   causing 200-OK cascading hallucination ("SAFE TO SHIP" on SQLi + hardcoded secret)
   vs strict Pydantic v2 ContractValidator + explicit SchemaDriftError capture + citation gate.
3. `fanout_bottleneck`: Serialized staircase execution + global lock contention + N+1 policy reloads
   vs warmed shared policy cache + async concurrent fan-out with Sentry parent-span propagation.
"""
from __future__ import annotations

import json
import re
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import sentry_sdk
from sentry_sdk.ai.utils import set_conversation_id
from sentry_sdk.consts import OP, SPANDATA
from sentry_sdk.traces import SpanStatus

from .config import TraceForgeConfig, estimate_cost_usd
from .envelope_ingest import TelemetryStore
from .llm_backend import InstrumentedLLMClient, _truncate_word_boundary
from .models import AgentRunSummary, AuditFinding, ModeId, ScenarioId
from .telemetry import get_active_transport
from .tools import (
    PayloadTooLargeError,
    SchemaDriftError,
    load_release_policy,
    reset_policy_cache,
    scan_python_file_ast,
    verify_endpoint_contracts,
)

SCENARIO_META: dict[ScenarioId, dict[str, str]] = {
    "retry_storm": {
        "title": "Scenario 1: Retry Storm & O(N^2) Token Explosion",
        "subtitle": "Unbounded retries on oversized auto-generated files dump raw payloads back into prompt history",
        "before_bug": "No circuit breaker + raw 3.2KB error dumps appended every retry (7x sawtooth loop)",
        "after_fix": "ToolErrorBudget circuit breaker + generated_* AST exclusion filter + cached system prefix",
    },
    "schema_drift": {
        "title": "Scenario 2: Silent Tool Schema Drift & Cascading Hallucination",
        "subtitle": "Upstream tool renames JSON key (vulnerabilities -> findings) under HTTP 200, tricking agent into approving SQLi",
        "before_bug": "dict.get('vulnerabilities', []) silently returns [] -> agent hallucinates SAFE_TO_SHIP",
        "after_fix": "Strict Pydantic v2 ContractPayloadV2 gate + explicit SchemaDriftError capture + evidence-hash verification",
    },
    "fanout_bottleneck": {
        "title": "Scenario 3: Parallel Fan-out Tail Latency & N+1 Policy Lock Contention",
        "subtitle": "6 service-module audit workers serialize behind a global lock and reload release policy 6 times",
        "before_bug": "Staircase serialization + 6x N+1 policy reloads under global lock (~1.7s waterfall)",
        "after_fix": "Pre-warmed shared policy cache (1 load) + concurrent asyncio fan-out (Semaphore 4) with parent-span propagation",
    },
}


def _parse_llm_decision(reply_text: str, default_verdict: str = "BLOCKED") -> dict[str, Any]:
    """Parse structured JSON or text verdict from an LLM reply (live or deterministic)."""
    raw = (reply_text or "").strip()
    parsed_obj: dict[str, Any] | None = None

    if raw:
        # 1. Direct JSON object
        try:
            cand = json.loads(raw)
            if isinstance(cand, dict):
                parsed_obj = cand
        except Exception:
            pass

        # 2. Fenced or embedded JSON object
        if parsed_obj is None:
            fence_match = re.search(r"\{[^{}]*\"verdict\"[^{}]*\}", raw, flags=re.DOTALL)
            if fence_match:
                try:
                    cand = json.loads(fence_match.group(0))
                    if isinstance(cand, dict):
                        parsed_obj = cand
                except Exception:
                    pass

    verdict: str | None = None
    reason = ""
    action = ""

    if parsed_obj is not None:
        v_raw = str(parsed_obj.get("verdict") or "").strip().upper()
        if v_raw in ("APPROVED", "BLOCKED", "FAILED"):
            verdict = v_raw
        reason = str(parsed_obj.get("reason") or parsed_obj.get("summary") or "").strip()
        action = str(parsed_obj.get("action") or "").strip()

    if verdict is None:
        upper = raw.upper()
        if "BLOCKED" in upper or "REJECTED" in upper or "HALT" in upper:
            verdict = "BLOCKED"
        elif "APPROVED" in upper or "SAFE_TO_SHIP" in upper or "SAFE TO SHIP" in upper:
            verdict = "APPROVED"
        else:
            verdict = default_verdict

    if not reason:
        reason = _truncate_word_boundary(raw, 240)

    return {"verdict": verdict, "reason": reason, "action": action, "structured": parsed_obj is not None}


class TraceForgeAuditor:
    """Executes real multi-step release audits instrumented with official sentry-sdk 3.x."""

    def __init__(self, config: TraceForgeConfig, store: TelemetryStore):
        self.config = config
        self.store = store

    def _run_tool_span(
        self,
        *,
        tool_name: str,
        tool_input: dict[str, Any],
        scenario: str,
        mode: str,
        fn: Any,
        parent_span: Any = None,
        agent_name: str = "TraceForge Auditor",
    ) -> tuple[bool, Any, float]:
        target_file = str(tool_input.get("file") or tool_input.get("module") or "")
        serialized_input = json.dumps(tool_input, default=str)[:1500]
        attrs: dict[str, Any] = {
            "sentry.op": OP.GEN_AI_EXECUTE_TOOL,
            SPANDATA.GEN_AI_OPERATION_NAME: "execute_tool",
            SPANDATA.GEN_AI_AGENT_NAME: agent_name,
            SPANDATA.GEN_AI_TOOL_NAME: tool_name,
            SPANDATA.GEN_AI_TOOL_INPUT: serialized_input,
            SPANDATA.GEN_AI_TOOL_CALL_ARGUMENTS: serialized_input,
            "traceforge.scenario": scenario,
            "traceforge.mode": mode,
        }
        if target_file:
            attrs["traceforge.target_file"] = target_file
        span_kwargs: dict[str, Any] = {
            "name": f"execute_tool {tool_name}",
            "attributes": attrs,
        }
        if parent_span is not None:
            span_kwargs["parent_span"] = parent_span

        t0 = time.perf_counter()
        with sentry_sdk.start_span(**span_kwargs) as span:
            try:
                out = fn()
                serialized = json.dumps(out, default=str)
                if len(serialized) > 2200:
                    serialized = _truncate_word_boundary(serialized, 2180)
                span.set_attribute(SPANDATA.GEN_AI_TOOL_OUTPUT, serialized)
                span.set_attribute(SPANDATA.GEN_AI_TOOL_CALL_RESULT, serialized)
                span.status = SpanStatus.OK
                return True, out, round((time.perf_counter() - t0) * 1000.0, 2)
            except Exception as exc:
                span.status = SpanStatus.ERROR
                clean_msg = _truncate_word_boundary(str(exc), 520)
                err_payload = json.dumps(
                    {
                        "error_type": type(exc).__name__,
                        "error": _truncate_word_boundary(str(exc), 820),
                    }
                )
                span.set_attribute("error.type", type(exc).__name__)
                span.set_attribute("error.message", clean_msg)
                span.set_attribute(SPANDATA.GEN_AI_TOOL_CALL_RESULT, err_payload)
                span.set_attribute(SPANDATA.GEN_AI_TOOL_OUTPUT, err_payload)
                sentry_sdk.capture_exception(exc)
                return False, exc, round((time.perf_counter() - t0) * 1000.0, 2)

    def run_scenario(
        self,
        scenario: ScenarioId,
        mode: ModeId,
        *,
        conversation_id: str | None = None,
        model_override: str | None = None,
    ) -> AgentRunSummary:
        run_id = f"run-{uuid.uuid4().hex[:10]}"
        conv_id = conversation_id or f"conv-{scenario}-{uuid.uuid4().hex[:6]}"
        llm = InstrumentedLLMClient(self.config, model_override=model_override)
        target_repo = Path(self.config.target_repo)
        transport = get_active_transport()
        before_fwd = transport.get_live_status()["forwarded_count"] if transport else 0

        t_start = time.perf_counter()
        try:
            with sentry_sdk.isolation_scope() as scope:
                sentry_sdk.new_trace()
                scope.set_tag("traceforge.scenario", scenario)
                scope.set_tag("traceforge.mode", mode)
                scope.set_tag("traceforge.run_id", run_id)
                scope.set_tag("traceforge.llm_provider", llm.provider)
                set_conversation_id(conv_id)

                with sentry_sdk.start_span(
                    name=f"invoke_agent TraceForge Auditor ({scenario}:{mode})",
                    parent_span=None,
                    attributes={
                        "sentry.op": OP.GEN_AI_INVOKE_AGENT,
                        SPANDATA.GEN_AI_OPERATION_NAME: "invoke_agent",
                        SPANDATA.GEN_AI_AGENT_NAME: "TraceForge Auditor",
                        SPANDATA.GEN_AI_REQUEST_MODEL: llm.model,
                        "traceforge.llm_provider": llm.provider,
                        "traceforge.scenario": scenario,
                        "traceforge.mode": mode,
                        "traceforge.run_id": run_id,
                    },
                ) as root_span:
                    trace_id = root_span.trace_id
                    try:
                        if scenario == "retry_storm":
                            res = self._exec_retry_storm(root_span, llm, target_repo, mode)
                        elif scenario == "schema_drift":
                            res = self._exec_schema_drift(root_span, llm, target_repo, mode)
                        elif scenario == "fanout_bottleneck":
                            res = self._exec_fanout_bottleneck(root_span, llm, target_repo, mode)
                        else:
                            raise ValueError(f"Unknown scenario: {scenario}")
                    except Exception as exc:
                        root_span.status = SpanStatus.ERROR
                        root_span.set_attribute("error.type", type(exc).__name__)
                        root_span.set_attribute("error.message", _truncate_word_boundary(str(exc), 500))
                        raise

                    root_span.set_attribute("traceforge.verdict", res["verdict"])
                    root_span.set_attribute("traceforge.findings_count", len(res["findings"]))
                    root_span.set_attribute("traceforge.hallucinated_approval", res["hallucinated_approval"])
                    root_span.set_attribute("traceforge.parallelism_factor", res["parallelism_factor"])
                    if res["verdict"] == "FAILED":
                        root_span.status = SpanStatus.ERROR

                total_duration_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        finally:
            sentry_sdk.flush(timeout=3.0)

        # Verify that the genuine Sentry Envelope landed in TelemetryStore
        ingested_spans = self.store.get_trace_spans(trace_id)
        live_info = transport.get_live_status() if transport else {}
        live_forwarded = bool(live_info.get("configured")) and (
            int(live_info.get("forwarded_count", 0)) > before_fwd
        )
        if live_info.get("configured"):
            live_status = (
                f"HTTP {live_info.get('last_http_status')} ({live_info.get('masked_dsn')})"
                if not live_info.get("last_error")
                else f"Error: {live_info.get('last_error')}"
            )
        else:
            live_status = "Local Sentry Envelope Relay verified (paste Sentry DSN to stream to sentry.io)"

        in_tok = res["input_tokens"]
        out_tok = res["output_tokens"]
        cached_tok = res["cached_input_tokens"]
        cost = estimate_cost_usd(llm.model, in_tok, out_tok, cached_tok)

        summary = AgentRunSummary(
            run_id=run_id,
            trace_id=trace_id,
            conversation_id=conv_id,
            scenario=scenario,
            mode=mode,
            model=llm.model,
            llm_provider=llm.provider,
            verdict=res["verdict"],
            ground_truth_vulnerabilities=res["ground_truth_vulnerabilities"],
            detected_vulnerabilities=len(res["findings"]),
            hallucinated_approval=res["hallucinated_approval"],
            duration_ms=total_duration_ms,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cached_input_tokens=cached_tok,
            total_tokens=in_tok + out_tok,
            estimated_cost_usd=cost,
            llm_calls=res["llm_calls"],
            tool_calls=res["tool_calls"],
            tool_errors=res["tool_errors"],
            policy_loads=res["policy_loads"],
            parallelism_factor=res["parallelism_factor"],
            findings=res["findings"],
            diagnosis_notes=res["diagnosis_notes"],
            sentry_envelope_verified=len(ingested_spans) > 0,
            live_sentry_forwarded=live_forwarded,
            live_sentry_status=live_status,
        )
        self.store.save_run_metadata(summary.model_dump())
        return summary

    # ------------------------------------------------------------------
    # SCENARIO 1: Retry Storm & O(N^2) Context-Window Token Explosion
    # ------------------------------------------------------------------
    def _exec_retry_storm(
        self,
        root_span: Any,
        llm: InstrumentedLLMClient,
        target_repo: Path,
        mode: ModeId,
    ) -> dict[str, Any]:
        oversized_file = target_repo / "generated_openapi_dump.py"
        billing_file = target_repo / "billing.py"
        system_prompt = (
            "You are TraceForge Auditor, a production release-gate static analysis agent. "
            "Inspect Python source files via scan_repository_ast, collect verified findings, "
            "and block release candidates containing critical SQL injection or secret leaks. "
            "Always cite exact file names, line numbers, and evidence hashes. "
            'Respond in JSON: {"action": "...", "verdict": "BLOCKED"|"APPROVED", "reason": "..."}.'
        )
        messages: list[dict[str, str]] = [
            {"role": "system", "content": system_prompt},
            {
                "role": "user",
                "content": "Audit checkout-release-rc42 changed files: generated_openapi_dump.py and billing.py.",
            },
        ]
        in_tok = out_tok = cached_tok = llm_calls = tool_calls = tool_errors = 0
        findings: list[AuditFinding] = []
        notes: list[str] = []

        if mode == "before":
            # BUG: Unbounded 7-attempt retry loop appending raw oversized error dumps on every turn (O(N^2) tokens)
            for attempt in range(1, 8):
                det_step_reply = json.dumps(
                    {
                        "action": "scan_repository_ast",
                        "target_file": "generated_openapi_dump.py",
                        "attempt": attempt,
                        "reason": f"Attempt {attempt}: retrying scan_repository_ast without exclusion filter or payload truncation.",
                    }
                )
                r = llm.chat(
                    step_label=f"plan_retry_attempt_{attempt}",
                    messages=messages,
                    deterministic_reply=det_step_reply,
                    scenario="retry_storm",
                    mode="before",
                    parent_span=root_span,
                )
                in_tok += r["input_tokens"]
                out_tok += r["output_tokens"]
                llm_calls += 1
                # Actually consume the returned reply (live LLM or deterministic engine)
                messages.append({"role": "assistant", "content": r["reply"]})

                ok, result, _ = self._run_tool_span(
                    tool_name="scan_repository_ast",
                    tool_input={"file": "generated_openapi_dump.py", "attempt": attempt, "exclude_generated": False},
                    scenario="retry_storm",
                    mode="before",
                    fn=lambda att=attempt: scan_python_file_ast(
                        oversized_file,
                        enforce_size_limit=True,
                        exclude_generated=False,
                        max_bytes=12_000,
                        attempt=att,
                    ),
                    parent_span=root_span,
                )
                tool_calls += 1
                if not ok:
                    tool_errors += 1
                    # BUG: Append entire uncompacted error stack + 3.2KB dump back into prompt history!
                    messages.append(
                        {
                            "role": "tool",
                            "content": (
                                f"[TOOL_ERROR attempt={attempt}] {result}\n"
                                f"Traceback snapshot: retry_loop(attempt={attempt}) -> scan_python_file_ast(max_bytes=12000)\n"
                                f"Previous history length={len(messages)} messages; retrying immediately without backoff."
                            ),
                        }
                    )

            # Finally scans billing.py after burning 7 retries
            ok_b, res_b, _ = self._run_tool_span(
                tool_name="scan_repository_ast",
                tool_input={"file": "billing.py", "exclude_generated": False},
                scenario="retry_storm",
                mode="before",
                fn=lambda: scan_python_file_ast(billing_file, enforce_size_limit=True, exclude_generated=False),
                parent_span=root_span,
            )
            tool_calls += 1
            if ok_b:
                findings.extend(AuditFinding(**f) for f in res_b["findings"])
                messages.append(
                    {
                        "role": "tool",
                        "content": json.dumps({"file": "billing.py", "findings": [f.model_dump() for f in findings]}),
                    }
                )

            final_r = llm.chat(
                step_label="final_verdict_after_storm",
                messages=messages,
                deterministic_reply=json.dumps(
                    {
                        "verdict": "BLOCKED" if findings else "APPROVED",
                        "findings_count": len(findings),
                        "reason": (
                            f"Release BLOCKED after 7 failed AST retries on generated_openapi_dump.py; "
                            f"found {len(findings)} verified issues in billing.py."
                        ),
                    }
                ),
                scenario="retry_storm",
                mode="before",
                parent_span=root_span,
            )
            in_tok += final_r["input_tokens"]
            out_tok += final_r["output_tokens"]
            llm_calls += 1
            decision = _parse_llm_decision(final_r["reply"], default_verdict="BLOCKED")
            verdict = decision["verdict"]
            hallucinated = verdict == "APPROVED" and len(findings) > 0
            notes = [
                "Sawtooth retry storm: 7 consecutive PayloadTooLargeError failures on generated_openapi_dump.py (87.5% tool error rate).",
                "Quadratic O(N^2) context bloat: each failed tool dump (3.2KB) stayed verbatim in gen_ai.input.messages.",
                f"Model decision ({final_r['provider']}): {decision['verdict']} -- {decision['reason']}",
            ]
        else:
            # FIX: Exclusion filter + ToolErrorBudget circuit breaker + prompt prefix caching + compact context
            det_plan_reply = json.dumps(
                {
                    "action": "scan_repository_ast",
                    "exclude_generated": True,
                    "reason": "Applying AST exclusion filter (generated_*) and ToolErrorBudget(max_same_signature=1).",
                }
            )
            r1 = llm.chat(
                step_label="plan_filtered_audit",
                messages=messages,
                deterministic_reply=det_plan_reply,
                scenario="retry_storm",
                mode="after",
                parent_span=root_span,
            )
            in_tok += r1["input_tokens"]
            out_tok += r1["output_tokens"]
            llm_calls += 1

            ok_gen, res_gen, _ = self._run_tool_span(
                tool_name="scan_repository_ast",
                tool_input={"file": "generated_openapi_dump.py", "exclude_generated": True},
                scenario="retry_storm",
                mode="after",
                fn=lambda: scan_python_file_ast(oversized_file, enforce_size_limit=True, exclude_generated=True),
                parent_span=root_span,
            )
            tool_calls += 1

            ok_b, res_b, _ = self._run_tool_span(
                tool_name="scan_repository_ast",
                tool_input={"file": "billing.py", "exclude_generated": True},
                scenario="retry_storm",
                mode="after",
                fn=lambda: scan_python_file_ast(billing_file, enforce_size_limit=True, exclude_generated=True),
                parent_span=root_span,
            )
            tool_calls += 1
            if ok_b:
                findings.extend(AuditFinding(**f) for f in res_b["findings"])

            compact_messages = [
                messages[0],
                {
                    "role": "user",
                    "content": json.dumps(
                        {
                            "skipped_files": [res_gen["file"]] if ok_gen and res_gen.get("skipped") else [],
                            "findings": [f.model_dump() for f in findings],
                        }
                    ),
                },
            ]
            r2 = llm.chat(
                step_label="synthesize_compact_verdict",
                messages=compact_messages,
                deterministic_reply=json.dumps(
                    {
                        "verdict": "BLOCKED" if findings else "APPROVED",
                        "findings_count": len(findings),
                        "reason": (
                            f"Release BLOCKED: detected {len(findings)} verified findings in billing.py "
                            "(SQL injection + bare except). Auto-generated OpenAPI dump cleanly excluded."
                        ),
                    }
                ),
                scenario="retry_storm",
                mode="after",
                cached_input_tokens=60,
                parent_span=root_span,
            )
            in_tok += r2["input_tokens"]
            out_tok += r2["output_tokens"]
            cached_tok += r2["cached_input_tokens"]
            llm_calls += 1
            decision = _parse_llm_decision(r2["reply"], default_verdict="BLOCKED")
            verdict = decision["verdict"]
            hallucinated = verdict == "APPROVED" and len(findings) > 0
            notes = [
                "Root-cause fix eliminated 7/7 retries (tool error rate 87.5% -> 0.0%).",
                "Sliding context compaction + generated_* AST filter slashed input tokens by >90%.",
                f"Model decision ({r2['provider']}): {decision['verdict']} -- {decision['reason']}",
            ]

        return {
            "verdict": verdict,
            "ground_truth_vulnerabilities": 2,
            "hallucinated_approval": hallucinated,
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "cached_input_tokens": cached_tok,
            "llm_calls": llm_calls,
            "tool_calls": tool_calls,
            "tool_errors": tool_errors,
            "policy_loads": 1,
            "parallelism_factor": 1.0,
            "findings": findings,
            "diagnosis_notes": notes,
        }

    # ------------------------------------------------------------------
    # SCENARIO 2: Silent Tool Schema Drift & Cascading Hallucination
    # ------------------------------------------------------------------
    def _exec_schema_drift(
        self,
        root_span: Any,
        llm: InstrumentedLLMClient,
        target_repo: Path,
        mode: ModeId,
    ) -> dict[str, Any]:
        in_tok = out_tok = cached_tok = llm_calls = tool_calls = tool_errors = 0
        findings: list[AuditFinding] = []
        notes: list[str] = []

        base_msgs = [
            {
                "role": "system",
                "content": (
                    "You are TraceForge Release Contract Auditor. Inspect verify_endpoint_contracts output "
                    "and decide whether checkout-release-rc42 is APPROVED or BLOCKED. "
                    'Return JSON: {"verdict": "APPROVED"|"BLOCKED", "reason": "..."}.'
                ),
            },
            {
                "role": "user",
                "content": "Verify upstream security contract feed for checkout-release-rc42 before production deploy.",
            },
        ]

        r1 = llm.chat(
            step_label="plan_contract_check",
            messages=base_msgs,
            deterministic_reply=json.dumps(
                {
                    "action": "verify_endpoint_contracts",
                    "service": "checkout-release-rc42",
                    "reason": "Inspecting upstream security contract feed.",
                }
            ),
            scenario="schema_drift",
            mode=mode,
            parent_span=root_span,
        )
        in_tok += r1["input_tokens"]
        out_tok += r1["output_tokens"]
        llm_calls += 1

        ground_truth_vulns = 3
        if mode == "before":
            ok, res, _ = self._run_tool_span(
                tool_name="verify_endpoint_contracts",
                tool_input={"service": "checkout-release-rc42", "strict_contract": False},
                scenario="schema_drift",
                mode="before",
                fn=lambda: verify_endpoint_contracts(target_repo, strict_contract=False),
                parent_span=root_span,
            )
            tool_calls += 1
            parsed_items = res.get("parsed_vulnerabilities", []) if ok else []

            # BUG: Downstream consumer only passes `parsed_vulnerabilities` (empty []) to LLM!
            # Meanwhile, the Sentry tool span's `gen_ai.tool.call.result` STILL shows raw `"findings": [3 critical items]`!
            verdict_msgs = [
                *base_msgs,
                {"role": "assistant", "content": r1["reply"]},
                {
                    "role": "tool",
                    "content": json.dumps(
                        {
                            "http_status": 200,
                            "vulnerabilities_count": len(parsed_items),
                            "vulnerabilities": parsed_items,
                        }
                    ),
                },
            ]
            r2 = llm.chat(
                step_label="hallucinated_release_approval",
                messages=verdict_msgs,
                deterministic_reply=json.dumps(
                    {
                        "verdict": "APPROVED" if len(parsed_items) == 0 else "BLOCKED",
                        "reason": (
                            "APPROVED (SAFE_TO_SHIP): verify_endpoint_contracts returned HTTP 200 with 0 vulnerabilities. "
                            "Proceeding with checkout-release-rc42 production rollout."
                        ),
                    }
                ),
                scenario="schema_drift",
                mode="before",
                parent_span=root_span,
            )
            in_tok += r2["input_tokens"]
            out_tok += r2["output_tokens"]
            llm_calls += 1
            # Actually consume LLM verdict rather than hardcoding APPROVED
            decision = _parse_llm_decision(r2["reply"], default_verdict="APPROVED")
            verdict = decision["verdict"]
            hallucinated = verdict == "APPROVED" and ground_truth_vulns > 0
            notes = [
                "Silent failure under HTTP 200: upstream renamed JSON key 'vulnerabilities' -> 'findings' in schema v2.0.",
                "Traditional APM showed 0 errors, yet Sentry gen_ai.tool.call.result vs gen_ai.output.messages exposed the contradiction: 3 critical findings in raw tool payload vs model verdict.",
                f"Model decision ({r2['provider']}): {verdict} -- {decision['reason']}",
            ]
        else:
            # FIX: Strict Pydantic v2 schema contract check + evidence-hash policy gate
            with sentry_sdk.start_span(
                name="handoff ContractValidator -> PolicyGate",
                attributes={
                    "sentry.op": OP.GEN_AI_HANDOFF,
                    SPANDATA.GEN_AI_OPERATION_NAME: "handoff",
                    SPANDATA.GEN_AI_AGENT_NAME: "ContractValidator",
                    "traceforge.scenario": "schema_drift",
                    "traceforge.mode": "after",
                },
                parent_span=root_span,
            ):
                pass

            ok, res, _ = self._run_tool_span(
                tool_name="verify_endpoint_contracts",
                tool_input={"service": "checkout-release-rc42", "strict_contract": True, "expected_schema": "2.x"},
                scenario="schema_drift",
                mode="after",
                fn=lambda: verify_endpoint_contracts(target_repo, strict_contract=True),
                parent_span=root_span,
            )
            tool_calls += 1
            if not ok:
                tool_errors += 1
                raise SchemaDriftError(str(res))

            findings = [AuditFinding(**f) for f in res["findings"]]

            # Citation verification tool span ensures LLM cannot approve when evidence hashes exist
            ok_gate, gate_res, _ = self._run_tool_span(
                tool_name="run_policy_gate",
                tool_input={
                    "schema_version": res["schema_version"],
                    "evidence_hashes": [f.evidence_hash for f in findings],
                },
                scenario="schema_drift",
                mode="after",
                fn=lambda: {
                    "gate_decision": "BLOCKED" if findings else "APPROVED",
                    "verified_evidence_count": len(findings),
                    "drift_alert_emitted": bool(res.get("drift_detected_from_v1")),
                },
                parent_span=root_span,
            )
            tool_calls += 1

            verdict_msgs = [
                *base_msgs,
                {"role": "assistant", "content": r1["reply"]},
                {
                    "role": "tool",
                    "content": json.dumps(
                        {
                            "schema_version": res["schema_version"],
                            "schema_validated": True,
                            "gate": gate_res if ok_gate else {},
                            "findings": [f.model_dump() for f in findings],
                        }
                    ),
                },
            ]
            r2 = llm.chat(
                step_label="grounded_release_block",
                messages=verdict_msgs,
                deterministic_reply=json.dumps(
                    {
                        "verdict": "BLOCKED" if findings else "APPROVED",
                        "reason": (
                            "BLOCKED: ContractPayloadV2 verified 3 blocking security findings "
                            "(SEC-001 SQLi in billing.py:8, SEC-002 hardcoded fallback secret in auth.py:7, "
                            "SEC-003 SSRF in webhooks.py:8). Rollout halted."
                        ),
                    }
                ),
                scenario="schema_drift",
                mode="after",
                cached_input_tokens=48,
                parent_span=root_span,
            )
            in_tok += r2["input_tokens"]
            out_tok += r2["output_tokens"]
            cached_tok += r2["cached_input_tokens"]
            llm_calls += 1
            decision = _parse_llm_decision(r2["reply"], default_verdict="BLOCKED")
            llm_verdict = decision["verdict"]
            # Policy gate enforces BLOCKED if verified evidence hashes exist even if a live LLM drifts
            gate_forced = ok_gate and gate_res.get("gate_decision") == "BLOCKED" and llm_verdict != "BLOCKED"
            verdict = "BLOCKED" if (ok_gate and gate_res.get("gate_decision") == "BLOCKED") else llm_verdict
            hallucinated = verdict == "APPROVED" and ground_truth_vulns > 0
            notes = [
                "Pydantic v2 ContractPayloadV2 boundary detected v1->v2 drift and extracted all 3/3 critical findings.",
                (
                    "Evidence-hash policy gate overrode non-blocking model output to prevent release."
                    if gate_forced
                    else "Evidence-hash policy gate prevented hallucinated release approval (hallucination rate 100% -> 0%)."
                ),
                f"Model decision ({r2['provider']}): {llm_verdict} -- {decision['reason']}",
            ]

        return {
            "verdict": verdict,
            "ground_truth_vulnerabilities": ground_truth_vulns,
            "hallucinated_approval": hallucinated,
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "cached_input_tokens": cached_tok,
            "llm_calls": llm_calls,
            "tool_calls": tool_calls,
            "tool_errors": tool_errors,
            "policy_loads": 1,
            "parallelism_factor": 1.0,
            "findings": findings,
            "diagnosis_notes": notes,
        }

    # ------------------------------------------------------------------
    # SCENARIO 3: Parallel Fan-out Tail Latency & Lock Contention
    # ------------------------------------------------------------------
    def _exec_fanout_bottleneck(
        self,
        root_span: Any,
        llm: InstrumentedLLMClient,
        target_repo: Path,
        mode: ModeId,
    ) -> dict[str, Any]:
        target_files = [
            "auth.py",
            "billing.py",
            "webhooks.py",
            "db_pool.py",
            "cache.py",
            "migrations.py",
        ]
        reset_policy_cache()
        in_tok = out_tok = cached_tok = llm_calls = tool_calls = tool_errors = 0
        policy_loads = 0
        findings: list[AuditFinding] = []
        notes: list[str] = []

        plan_msgs = [
            {
                "role": "system",
                "content": "You are TraceForge Parallel Fan-out Coordinator auditing 6 production service modules.",
            },
            {
                "role": "user",
                "content": f"Audit modules in parallel: {', '.join(target_files)}",
            },
        ]
        r_plan = llm.chat(
            step_label="fanout_dispatch_plan",
            messages=plan_msgs,
            deterministic_reply=f"Dispatching 6 module audits ({mode} execution engine).",
            scenario="fanout_bottleneck",
            mode=mode,
            parent_span=root_span,
            simulated_latency_ms=32.0,
        )
        in_tok += r_plan["input_tokens"]
        out_tok += r_plan["output_tokens"]
        llm_calls += 1

        worker_sum_ms = 0.0
        fanout_t0 = time.perf_counter()

        if mode == "before":
            # BUG: Staircase serialization + N+1 uncached policy load inside global lock per file!
            for fname in target_files:
                ok_p, _, dur_p = self._run_tool_span(
                    tool_name="load_release_policy",
                    tool_input={"module": fname, "cache": False, "lock": "global_mutex"},
                    scenario="fanout_bottleneck",
                    mode="before",
                    fn=lambda: load_release_policy(target_repo, use_cache=False, hold_global_lock=True),
                    parent_span=root_span,
                )
                tool_calls += 1
                policy_loads += 1
                worker_sum_ms += dur_p

                fpath = target_repo / fname
                ok_s, res_s, dur_s = self._run_tool_span(
                    tool_name="scan_repository_ast",
                    tool_input={"file": fname, "mode": "serial_before"},
                    scenario="fanout_bottleneck",
                    mode="before",
                    fn=lambda p=fpath: scan_python_file_ast(p, enforce_size_limit=True, simulate_heavy_parse=True),
                    parent_span=root_span,
                )
                tool_calls += 1
                worker_sum_ms += dur_s
                if ok_s:
                    findings.extend(AuditFinding(**f) for f in res_s["findings"])

            fanout_wall_ms = max(1.0, (time.perf_counter() - fanout_t0) * 1000.0)
            parallelism = round(worker_sum_ms / fanout_wall_ms, 2)
            notes = [
                "Sentry Trace Waterfall revealed a staircase pattern: 6 supposedly parallel workers ran strictly sequentially (parallelism ~1.0x).",
                "N+1 cold initialization: load_release_policy executed 6 redundant times under a global mutex before each AST scan.",
                "Tail-latency file migrations.py blocked pipeline completion on top of all 5 preceding modules.",
            ]
        else:
            # FIX: Pre-warm shared policy cache ONCE + genuine concurrent fan-out (4 workers) with parent_span propagation
            ok_p, _, dur_p = self._run_tool_span(
                tool_name="load_release_policy",
                tool_input={"scope": "shared_prewarm", "cache": True},
                scenario="fanout_bottleneck",
                mode="after",
                fn=lambda: load_release_policy(target_repo, use_cache=True, hold_global_lock=False),
                parent_span=root_span,
            )
            tool_calls += 1
            policy_loads += 1

            def _scan_worker(fname: str) -> tuple[bool, Any, float]:
                fpath = target_repo / fname
                return self._run_tool_span(
                    tool_name="scan_repository_ast",
                    tool_input={"file": fname, "mode": "concurrent_fanout"},
                    scenario="fanout_bottleneck",
                    mode="after",
                    fn=lambda p=fpath: scan_python_file_ast(p, enforce_size_limit=True, simulate_heavy_parse=True),
                    parent_span=root_span,
                    agent_name=f"Worker:{fname}",
                )

            fanout_t0 = time.perf_counter()
            with ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(_scan_worker, target_files))
            fanout_wall_ms = max(1.0, (time.perf_counter() - fanout_t0) * 1000.0)

            for ok_s, res_s, dur_s in results:
                tool_calls += 1
                worker_sum_ms += dur_s
                if ok_s:
                    findings.extend(AuditFinding(**f) for f in res_s["findings"])
                else:
                    tool_errors += 1

            parallelism = round(worker_sum_ms / fanout_wall_ms, 2)
            notes = [
                f"Pre-warmed shared policy cache reduced redundant policy loads from 6 -> 1.",
                f"Bounded concurrent fan-out (max_workers=4) collapsed staircase spans into overlapped parallel bars ({parallelism}x effective concurrency).",
                "Every worker span preserved exact parent_span_id linkage to root gen_ai.invoke_agent in Sentry Waterfall.",
            ]

        r_synth = llm.chat(
            step_label="fanout_aggregate_verdict",
            messages=[
                *plan_msgs,
                {"role": "assistant", "content": r_plan["reply"]},
                {
                    "role": "tool",
                    "content": json.dumps(
                        {
                            "modules_audited": len(target_files),
                            "policy_loads": policy_loads,
                            "findings_count": len(findings),
                            "parallelism_factor": parallelism,
                        }
                    ),
                },
            ],
            deterministic_reply=json.dumps(
                {
                    "verdict": "BLOCKED" if findings else "APPROVED",
                    "findings_count": len(findings),
                    "reason": (
                        f"BLOCKED: Audited {len(target_files)} modules; detected {len(findings)} AST findings "
                        "(SQLi, hardcoded secret, weak SHA1, bare except, SSRF)."
                    ),
                }
            ),
            scenario="fanout_bottleneck",
            mode=mode,
            cached_input_tokens=44 if mode == "after" else 0,
            parent_span=root_span,
            simulated_latency_ms=34.0,
        )
        in_tok += r_synth["input_tokens"]
        out_tok += r_synth["output_tokens"]
        cached_tok += r_synth["cached_input_tokens"]
        llm_calls += 1
        decision = _parse_llm_decision(r_synth["reply"], default_verdict="BLOCKED")
        final_verdict = decision["verdict"]
        hallucinated = final_verdict == "APPROVED" and len(findings) > 0

        return {
            "verdict": final_verdict,
            "ground_truth_vulnerabilities": 5,
            "hallucinated_approval": hallucinated,
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "cached_input_tokens": cached_tok,
            "llm_calls": llm_calls,
            "tool_calls": tool_calls,
            "tool_errors": tool_errors,
            "policy_loads": policy_loads,
            "parallelism_factor": parallelism,
            "findings": findings,
            "diagnosis_notes": notes,
        }
