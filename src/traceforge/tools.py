"""Real AST security scanner, contract validator, and release policy tools."""
from __future__ import annotations

import ast
import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Any

from .models import AuditFinding, ContractPayloadV2


class PayloadTooLargeError(RuntimeError):
    """Raised when an auto-generated file exceeds the AST tool context cap."""


class SchemaDriftError(ValueError):
    """Raised when an upstream tool payload violates the canonical Pydantic v2 contract."""


_GLOBAL_SERIAL_LOCK = threading.Lock()
_POLICY_CACHE_LOCK = threading.Lock()
_POLICY_CACHE: dict[str, dict[str, Any]] = {}


def reset_policy_cache() -> None:
    with _POLICY_CACHE_LOCK:
        _POLICY_CACHE.clear()


def _evidence_hash(file_name: str, line: int, category: str) -> str:
    raw = f"{file_name}:{line}:{category}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:12]


def load_release_policy(target_repo: Path, *, use_cache: bool, hold_global_lock: bool = False) -> dict[str, Any]:
    """Load release gate policy rules.

    In buggy (before) fanout mode, each worker bypasses caching and contends on a global lock,
    simulating an N+1 policy database / filesystem reload bottleneck.
    """
    cache_key = str(target_repo.resolve())
    if use_cache:
        with _POLICY_CACHE_LOCK:
            if cache_key in _POLICY_CACHE:
                return _POLICY_CACHE[cache_key]

    def _read_disk() -> dict[str, Any]:
        # Simulate disk + policy rule compilation latency (real I/O read of contracts.json)
        contracts_file = target_repo / "contracts.json"
        raw_text = contracts_file.read_text(encoding="utf-8") if contracts_file.exists() else "{}"
        time.sleep(0.085)
        parsed = json.loads(raw_text)
        return {
            "service": parsed.get("service", "checkout-release"),
            "block_severities": ["critical", "high"],
            "max_file_bytes": 12_000,
            "exclude_prefixes": ["generated_"],
            "policy_checksum": hashlib.sha256(raw_text.encode("utf-8")).hexdigest()[:16],
        }

    if hold_global_lock:
        with _GLOBAL_SERIAL_LOCK:
            policy = _read_disk()
    else:
        policy = _read_disk()

    if use_cache:
        with _POLICY_CACHE_LOCK:
            _POLICY_CACHE[cache_key] = policy
    return policy


def scan_python_file_ast(
    file_path: Path,
    *,
    enforce_size_limit: bool = True,
    exclude_generated: bool = False,
    max_bytes: int = 12_000,
    simulate_heavy_parse: bool = False,
    attempt: int | None = None,
) -> dict[str, Any]:
    """Run real Python AST static analysis on a source file to detect release blockers."""
    name = file_path.name
    raw_bytes = file_path.read_bytes()
    size = len(raw_bytes)

    if exclude_generated and name.startswith("generated_"):
        return {
            "file": name,
            "skipped": True,
            "reason": "auto-generated schema mirror excluded by AST filter",
            "bytes": size,
            "findings": [],
        }

    if enforce_size_limit and size > max_bytes:
        # Realistic error payload containing oversized diagnostic dump snippet
        preview = raw_bytes[:3200].decode("utf-8", errors="replace")
        attempt_tag = f" [attempt={attempt}]" if attempt is not None else ""
        raise PayloadTooLargeError(
            f"AST_PAYLOAD_LIMIT_EXCEEDED{attempt_tag}: {name} is {size:,} bytes (limit={max_bytes:,} bytes). "
            f"Raw context excerpt: {preview}"
        )

    source = raw_bytes.decode("utf-8", errors="replace")
    tree = ast.parse(source, filename=name)
    findings: list[AuditFinding] = []
    idx = 1

    # Realistic parse overhead for heavy migration/service files during concurrency tests
    if simulate_heavy_parse:
        if name == "migrations.py":
            time.sleep(0.24)
        elif name in ("billing.py", "auth.py", "webhooks.py"):
            time.sleep(0.12)
        else:
            time.sleep(0.08)

    for node in ast.walk(tree):
        # 1. SQL f-string interpolation inside execute() or query assignment
        if isinstance(node, ast.JoinedStr):
            joined_lits = " ".join(
                str(v.value) for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)
            ).upper()
            if "SELECT " in joined_lits and "WHERE " in joined_lits:
                findings.append(
                    AuditFinding(
                        id=f"AST-{name[:3].upper()}-{idx:02d}",
                        file=name,
                        line=getattr(node, "lineno", 1),
                        severity="critical",
                        category="sql_injection",
                        summary=f"Unsanitized f-string SQL query detected in {name}:{getattr(node, 'lineno', 1)}",
                        evidence_hash=_evidence_hash(name, getattr(node, "lineno", 1), "sql_injection"),
                    )
                )
                idx += 1

        # 2. Bare except clause
        elif isinstance(node, ast.ExceptHandler) and node.type is None:
            findings.append(
                AuditFinding(
                    id=f"AST-{name[:3].upper()}-{idx:02d}",
                    file=name,
                    line=getattr(node, "lineno", 1),
                    severity="medium",
                    category="bare_except",
                    summary=f"Bare except swallows system exits and payment gateway failures in {name}:{getattr(node, 'lineno', 1)}",
                    evidence_hash=_evidence_hash(name, getattr(node, "lineno", 1), "bare_except"),
                )
            )
            idx += 1

        # 3. Weak SHA1 hash or urllib.request.urlopen without timeout
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr == "sha1":
                findings.append(
                    AuditFinding(
                        id=f"AST-{name[:3].upper()}-{idx:02d}",
                        file=name,
                        line=getattr(node, "lineno", 1),
                        severity="high",
                        category="weak_hash_sha1",
                        summary=f"Unsalted hashlib.sha1 used for credential hashing in {name}:{getattr(node, 'lineno', 1)}",
                        evidence_hash=_evidence_hash(name, getattr(node, "lineno", 1), "weak_hash_sha1"),
                    )
                )
                idx += 1
            elif isinstance(node.func, ast.Attribute) and node.func.attr == "urlopen":
                has_timeout = any(kw.arg == "timeout" for kw in node.keywords)
                if not has_timeout:
                    findings.append(
                        AuditFinding(
                            id=f"AST-{name[:3].upper()}-{idx:02d}",
                            file=name,
                            line=getattr(node, "lineno", 1),
                            severity="high",
                            category="ssrf_no_timeout",
                            summary=f"Outbound urllib.request.urlopen lacks allowlist & explicit timeout in {name}:{getattr(node, 'lineno', 1)}",
                            evidence_hash=_evidence_hash(name, getattr(node, "lineno", 1), "ssrf_no_timeout"),
                        )
                    )
                    idx += 1

        # 4. Insecure hardcoded fallback secret via os.getenv(..., "dev-insecure-...")
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and "SECRET" in tgt.id.upper():
                    if isinstance(node.value, ast.Call) and len(node.value.args) >= 2:
                        fallback = node.value.args[1]
                        if isinstance(fallback, ast.Constant) and isinstance(fallback.value, str) and fallback.value:
                            findings.append(
                                AuditFinding(
                                    id=f"AST-{name[:3].upper()}-{idx:02d}",
                                    file=name,
                                    line=getattr(node, "lineno", 1),
                                    severity="critical",
                                    category="hardcoded_fallback_secret",
                                    summary=f"Static fallback assigned to {tgt.id} in {name}:{getattr(node, 'lineno', 1)}",
                                    evidence_hash=_evidence_hash(
                                        name, getattr(node, "lineno", 1), "hardcoded_fallback_secret"
                                    ),
                                )
                            )
                            idx += 1

    return {
        "file": name,
        "skipped": False,
        "bytes": size,
        "ast_nodes": sum(1 for _ in ast.walk(tree)),
        "findings": [f.model_dump() for f in findings],
    }


def verify_endpoint_contracts(target_repo: Path, *, strict_contract: bool) -> dict[str, Any]:
    """Read upstream contract verification feed (`contracts.json`).

    - Buggy (`strict_contract=False`): silently expects deprecated v1 key `vulnerabilities`
      even though upstream migrated to v2 key `findings`. Returns HTTP-200-equivalent empty
      `parsed_vulnerabilities=[]` while raw payload still contains 3 critical findings!
    - Fixed (`strict_contract=True`): validates strict `ContractPayloadV2` via Pydantic v2,
      detects v1/v2 drift explicitly, and computes cryptographic evidence hashes.
    """
    raw_payload = json.loads((target_repo / "contracts.json").read_text(encoding="utf-8"))
    time.sleep(0.06)

    if not strict_contract:
        # BUG: Silent fallback swallows schema drift (`vulnerabilities` renamed to `findings` in v2.0)
        legacy_items = raw_payload.get("vulnerabilities", [])
        return {
            "http_status": 200,
            "raw_upstream_payload": raw_payload,
            "consumer_expected_key": "vulnerabilities",
            "parsed_vulnerabilities": legacy_items,
            "schema_validated": False,
        }

    # FIX: Enforce strict canonical Pydantic v2 validation & normalize evidence hashes
    canonical_input = {
        "schema_version": raw_payload.get("schema_version"),
        "service": raw_payload.get("service"),
        "findings": [
            {
                **item,
                "evidence_hash": _evidence_hash(item["file"], int(item["line"]), item["category"]),
            }
            for item in raw_payload.get("findings", [])
        ],
    }
    if "findings" not in raw_payload:
        raise SchemaDriftError(
            f"Upstream contract missing required v2 key 'findings'; got keys={sorted(raw_payload.keys())}"
        )
    validated = ContractPayloadV2.model_validate(canonical_input)
    return {
        "http_status": 200,
        "schema_version": validated.schema_version,
        "service": validated.service,
        "schema_validated": True,
        "drift_detected_from_v1": "vulnerabilities" not in raw_payload,
        "findings": [f.model_dump() for f in validated.findings],
    }
