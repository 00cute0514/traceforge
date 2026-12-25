"""Strict Pydantic v2 data contracts for TraceForge tools, runs, and Sentry telemetry."""
from __future__ import annotations

from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field


ScenarioId = Literal["retry_storm", "schema_drift", "fanout_bottleneck"]
ModeId = Literal["before", "after"]


class AuditFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    file: str
    line: int
    severity: Literal["critical", "high", "medium", "low"]
    category: str
    summary: str
    evidence_hash: str = ""


class ContractPayloadV2(BaseModel):
    """Strict canonical contract enforced by the fixed (After) tool boundary."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(..., pattern=r"^2\.\d+$")
    service: str
    findings: list[AuditFinding]


class AgentRunRequest(BaseModel):
    scenario: ScenarioId
    mode: ModeId = "before"
    conversation_id: str | None = None
    model: str | None = None
    forward_to_live_dsn: bool = True


class AgentRunSummary(BaseModel):
    run_id: str
    trace_id: str
    conversation_id: str
    scenario: ScenarioId
    mode: ModeId
    model: str
    llm_provider: str = "deterministic"
    verdict: Literal["BLOCKED", "APPROVED", "FAILED"]
    ground_truth_vulnerabilities: int
    detected_vulnerabilities: int
    hallucinated_approval: bool
    duration_ms: float
    input_tokens: int
    output_tokens: int
    cached_input_tokens: int
    total_tokens: int
    estimated_cost_usd: float
    llm_calls: int
    tool_calls: int
    tool_errors: int
    policy_loads: int
    parallelism_factor: float
    findings: list[AuditFinding]
    diagnosis_notes: list[str]
    sentry_envelope_verified: bool
    live_sentry_forwarded: bool
    live_sentry_status: str


class LiveDsnConfigRequest(BaseModel):
    dsn: str = ""
    test_connection: bool = False


class ScenarioDiffMetric(BaseModel):
    scenario: ScenarioId
    title: str
    before: AgentRunSummary
    after: AgentRunSummary
    latency_reduction_pct: float
    input_token_reduction_pct: float
    cost_reduction_pct: float
    tool_error_delta: int
    hallucination_eliminated: bool


class SpanRecord(BaseModel):
    trace_id: str
    span_id: str
    parent_span_id: str | None = None
    name: str
    op: str
    status: str = "ok"
    is_segment: bool = False
    start_timestamp: float
    end_timestamp: float
    duration_ms: float
    conversation_id: str = ""
    agent_name: str = ""
    model: str = ""
    tool_name: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    cached_input_tokens: int = 0
    cost_usd: float = 0.0
    attributes: dict[str, Any] = Field(default_factory=dict)
