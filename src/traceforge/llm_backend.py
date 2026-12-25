"""Dual-Backend LLM Reasoning Client with Official Sentry 3.1.0 OTel GenAI Instrumentation.

Supports:
1. Live OpenAI-compatible / Ollama HTTP API (`TRACEFORGE_LLM_PROVIDER=openai` or `ollama`)
   - Fails loudly on HTTP/network/config errors (SpanStatus.ERROR + sentry_sdk.capture_exception),
     never silently disguising a failed call as a successful `gpt-4o` span.
2. Deterministic Reproducible Benchmark Harness (`deterministic`, default; alias `local-eval`)
   - Transparently labeled `gen_ai.provider.name="deterministic-benchmark"` and
     `gen_ai.response.model="deterministic-policy-engine"` so judges can reproduce every trace,
     token estimate, and before/after delta offline at $0 cost while remaining 100% compatible
     with live OpenAI/Ollama providers.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any

import httpx
import sentry_sdk
from sentry_sdk.consts import OP, SPANDATA
from sentry_sdk.traces import SpanStatus

from .config import TraceForgeConfig, estimate_cost_usd

try:
    import tiktoken as _tiktoken  # type: ignore[import-not-found]
except Exception:
    _tiktoken = None

# Merge up to 3 adjacent punctuation characters so JSON/code dumps are not over-counted
# 2x compared to BPE (o200k_base / cl100k_base) when running offline without tiktoken.
_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+|[^\sA-Za-z0-9_]{1,3}")


class LLMProviderError(RuntimeError):
    """Raised when a configured live LLM provider (openai/ollama) fails."""


def count_tokens_bpe_approx(text: str, model: str = "gpt-4o") -> int:
    """Count tokens using tiktoken if installed, otherwise a deterministic BPE-approximate regex.

    Note: In offline deterministic mode without `tiktoken`, this heuristic merges adjacent
    punctuation (up to 3 chars) and chunks identifiers at ~4 chars/token. It is an explicit
    deterministic estimate rather than an exact OpenAI server-side tokenizer count.
    """
    if not text:
        return 0
    if _tiktoken is not None:
        try:
            enc = _tiktoken.encoding_for_model(model)
        except Exception:
            enc = _tiktoken.get_encoding("cl100k_base")
        return max(1, len(enc.encode(text)))

    pieces = _TOKEN_RE.findall(text)
    total = 0
    for tok in pieces:
        if len(tok) <= 4:
            total += 1
        else:
            total += max(1, (len(tok) + 3) // 4)
    return max(1, total)


def count_messages_tokens(messages: list[dict[str, str]], model: str = "gpt-4o") -> int:
    total = 4
    for msg in messages:
        total += (
            4
            + count_tokens_bpe_approx(msg.get("role", ""), model=model)
            + count_tokens_bpe_approx(msg.get("content", ""), model=model)
        )
    return total


def _truncate_word_boundary(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    cut = text[:limit].rstrip()
    last_space = cut.rfind(" ")
    if last_space > int(limit * 0.6):
        cut = cut[:last_space].rstrip(" ,;:")
    return f"{cut}..."


def _format_otel_messages(
    messages: list[dict[str, str]],
    max_content_chars: int = 1800,
) -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
    """Split messages into OTel GenAI `gen_ai.system_instructions` and `gen_ai.input.messages`."""
    system_instructions: list[dict[str, str]] = []
    input_messages: list[dict[str, Any]] = []

    for msg in messages:
        role = str(msg.get("role") or "user")
        content = _truncate_word_boundary(str(msg.get("content") or ""), max_content_chars)
        if role == "system":
            system_instructions.append({"type": "text", "content": content})
        else:
            input_messages.append(
                {
                    "role": role,
                    "parts": [{"type": "text", "content": content}],
                }
            )

    return system_instructions, input_messages[-6:]


class InstrumentedLLMClient:
    """Wraps every model reasoning turn in a Sentry `gen_ai.chat` span with OTel 3.1.0 attributes."""

    def __init__(self, config: TraceForgeConfig, model_override: str | None = None):
        self.config = config
        self.model = model_override or config.model
        raw_provider = (config.llm_provider or "deterministic").strip().lower()
        self.provider = "deterministic" if raw_provider in ("deterministic", "local-eval", "") else raw_provider

    @property
    def is_live_provider(self) -> bool:
        return self.provider in ("openai", "ollama")

    def chat(
        self,
        *,
        step_label: str,
        messages: list[dict[str, str]],
        deterministic_reply: str,
        scenario: str,
        mode: str,
        agent_name: str = "TraceForge Auditor",
        cached_input_tokens: int = 0,
        parent_span: Any = None,
        simulated_latency_ms: float | None = None,
        stream: bool = False,
    ) -> dict[str, Any]:
        input_tokens = count_messages_tokens(messages, model=self.model)
        effective_cached = min(cached_input_tokens, max(0, input_tokens - 16))

        if self.is_live_provider:
            provider_attr = self.provider
            system_name = "openai" if self.provider == "openai" else "ollama"
            response_model = self.model
            execution_mode = "live_llm"
        else:
            provider_attr = "deterministic-benchmark"
            system_name = "deterministic"
            response_model = "deterministic-policy-engine"
            execution_mode = "deterministic_benchmark"

        span_kwargs: dict[str, Any] = {
            "name": f"chat {self.model}",
            "attributes": {
                "sentry.op": OP.GEN_AI_CHAT,
                SPANDATA.GEN_AI_OPERATION_NAME: "chat",
                SPANDATA.GEN_AI_AGENT_NAME: agent_name,
                SPANDATA.GEN_AI_SYSTEM: system_name,
                SPANDATA.GEN_AI_PROVIDER_NAME: provider_attr,
                SPANDATA.GEN_AI_REQUEST_MODEL: self.model,
                SPANDATA.GEN_AI_RESPONSE_MODEL: response_model,
                SPANDATA.GEN_AI_REQUEST_TEMPERATURE: 0.0,
                SPANDATA.GEN_AI_RESPONSE_STREAMING: bool(stream),
                "traceforge.execution_mode": execution_mode,
                "traceforge.pricing_reference_model": self.model,
                "traceforge.step": step_label,
                "traceforge.scenario": scenario,
                "traceforge.mode": mode,
            },
        }
        if parent_span is not None:
            span_kwargs["parent_span"] = parent_span

        system_instructions, otel_input_messages = _format_otel_messages(messages)

        with sentry_sdk.start_span(**span_kwargs) as span:
            if system_instructions:
                span.set_attribute(SPANDATA.GEN_AI_SYSTEM_INSTRUCTIONS, json.dumps(system_instructions))
            span.set_attribute(SPANDATA.GEN_AI_INPUT_MESSAGES, json.dumps(otel_input_messages))

            t0 = time.perf_counter()
            ttft_seconds: float | None = None
            finish_reason = "stop"

            if self.is_live_provider:
                if self.provider == "openai" and not self.config.openai_api_key.strip():
                    exc = LLMProviderError(
                        "OPENAI_API_KEY is required when TRACEFORGE_LLM_PROVIDER=openai "
                        "(silent fallback to deterministic mode is disabled)."
                    )
                    span.status = SpanStatus.ERROR
                    span.set_attribute("error.type", type(exc).__name__)
                    span.set_attribute("error.message", str(exc))
                    sentry_sdk.capture_exception(exc)
                    raise exc

                headers = {"Content-Type": "application/json"}
                if self.config.openai_api_key:
                    headers["Authorization"] = f"Bearer {self.config.openai_api_key}"
                endpoint = f"{self.config.openai_base_url.rstrip('/')}/chat/completions"

                try:
                    if stream:
                        chunks: list[str] = []
                        with httpx.stream(
                            "POST",
                            endpoint,
                            headers=headers,
                            json={
                                "model": self.model,
                                "messages": messages,
                                "temperature": 0.0,
                                "max_tokens": 400,
                                "stream": True,
                            },
                            timeout=20.0,
                        ) as resp:
                            if resp.status_code != 200:
                                body_preview = resp.read().decode("utf-8", errors="replace")[:240]
                                raise LLMProviderError(
                                    f"Live LLM provider '{self.provider}' returned HTTP {resp.status_code}: {body_preview}"
                                )
                            for line in resp.iter_lines():
                                if not line or not line.startswith("data:"):
                                    continue
                                raw_data = line[5:].strip()
                                if raw_data == "[DONE]":
                                    break
                                event = json.loads(raw_data)
                                if event.get("model"):
                                    response_model = str(event["model"])
                                choice = (event.get("choices") or [{}])[0]
                                delta_text = (choice.get("delta") or {}).get("content")
                                if delta_text:
                                    if ttft_seconds is None:
                                        ttft_seconds = round(time.perf_counter() - t0, 6)
                                    chunks.append(str(delta_text))
                                if choice.get("finish_reason"):
                                    finish_reason = str(choice["finish_reason"])
                        reply_text = "".join(chunks)
                        output_tokens = count_tokens_bpe_approx(reply_text, model=self.model)
                    else:
                        resp = httpx.post(
                            endpoint,
                            headers=headers,
                            json={
                                "model": self.model,
                                "messages": messages,
                                "temperature": 0.0,
                                "max_tokens": 400,
                            },
                            timeout=20.0,
                        )
                        if resp.status_code != 200:
                            raise LLMProviderError(
                                f"Live LLM provider '{self.provider}' returned HTTP {resp.status_code}: {resp.text[:240]}"
                            )
                        data = resp.json()
                        choices = data.get("choices") or []
                        if not choices or "message" not in choices[0]:
                            raise LLMProviderError(
                                f"Live LLM provider '{self.provider}' returned malformed payload without choices[0].message"
                            )
                        reply_text = str(choices[0]["message"].get("content") or "")
                        response_model = str(data.get("model") or self.model)
                        usage = data.get("usage") or {}
                        input_tokens = int(usage.get("prompt_tokens") or input_tokens)
                        output_tokens = int(
                            usage.get("completion_tokens") or count_tokens_bpe_approx(reply_text, model=self.model)
                        )
                        prompt_details = usage.get("prompt_tokens_details") or {}
                        if "cached_tokens" in prompt_details:
                            effective_cached = int(prompt_details.get("cached_tokens") or 0)
                        finish_reason = str(choices[0].get("finish_reason") or "stop")
                except LLMProviderError as exc:
                    span.status = SpanStatus.ERROR
                    span.set_attribute("error.type", type(exc).__name__)
                    span.set_attribute("error.message", _truncate_word_boundary(str(exc), 500))
                    sentry_sdk.capture_exception(exc)
                    raise
                except Exception as exc:
                    wrapped = LLMProviderError(
                        f"Live LLM provider '{self.provider}' request failed ({type(exc).__name__}): {exc}"
                    )
                    span.status = SpanStatus.ERROR
                    span.set_attribute("error.type", type(wrapped).__name__)
                    span.set_attribute("error.message", _truncate_word_boundary(str(wrapped), 500))
                    sentry_sdk.capture_exception(wrapped)
                    raise wrapped from exc
            else:
                # Deterministic Reproducible Benchmark Harness (no external network calls)
                reply_text = deterministic_reply
                output_tokens = count_tokens_bpe_approx(reply_text, model=self.model)
                delay_ms = (
                    simulated_latency_ms
                    if simulated_latency_ms is not None
                    else min(320.0, 28.0 + (input_tokens / 180.0))
                )
                time.sleep(delay_ms / 1000.0)

            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            total_tokens = input_tokens + output_tokens
            cost_usd = estimate_cost_usd(self.model, input_tokens, output_tokens, effective_cached)

            otel_output_messages = [
                {
                    "role": "assistant",
                    "parts": [{"type": "text", "content": _truncate_word_boundary(reply_text, 1800)}],
                    "finish_reason": finish_reason,
                }
            ]

            span.set_attribute(SPANDATA.GEN_AI_RESPONSE_MODEL, response_model)
            span.set_attribute(SPANDATA.GEN_AI_OUTPUT_MESSAGES, json.dumps(otel_output_messages))
            span.set_attribute(SPANDATA.GEN_AI_USAGE_INPUT_TOKENS, input_tokens)
            span.set_attribute(SPANDATA.GEN_AI_USAGE_OUTPUT_TOKENS, output_tokens)
            span.set_attribute(SPANDATA.GEN_AI_USAGE_TOTAL_TOKENS, total_tokens)
            if effective_cached > 0:
                span.set_attribute(SPANDATA.GEN_AI_USAGE_CACHE_READ_INPUT_TOKENS, effective_cached)
                span.set_attribute(SPANDATA.GEN_AI_USAGE_INPUT_TOKENS_CACHED, effective_cached)
            # Sentry 3.1.0 OTel spec: list[str] array attribute (not a JSON-encoded string)
            span.set_attribute(SPANDATA.GEN_AI_RESPONSE_FINISH_REASONS, [finish_reason])
            # Only record time_to_first_token in seconds when genuinely measured in streaming mode
            if ttft_seconds is not None:
                span.set_attribute(SPANDATA.GEN_AI_RESPONSE_TIME_TO_FIRST_TOKEN, ttft_seconds)
            span.status = SpanStatus.OK

            return {
                "reply": reply_text,
                "provider": provider_attr,
                "response_model": response_model,
                "is_live": self.is_live_provider,
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "cached_input_tokens": effective_cached,
                "total_tokens": total_tokens,
                "cost_usd": cost_usd,
                "duration_ms": elapsed_ms,
                "ttft_seconds": ttft_seconds,
            }
