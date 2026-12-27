# SPDX-License-Identifier: Apache-2.0
"""Pure zero-PII telemetry adapter mapping local Memory Core traces to hussh One `one.memory_*` counters."""

from __future__ import annotations

import logging
from collections.abc import Callable
from contextlib import suppress
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, ConfigDict, Field

if TYPE_CHECKING:
    from ..agents.contracts import AgentStageTelemetry, MemoryPipelineTurnResult
    from .agent_loop import ExecutionTrace

logger = logging.getLogger(__name__)

ONE_MEMORY_OPERATIONS: frozenset[str] = frozenset(
    {
        "memory_autowriter",
        "memory_review",
        "scheduled_memory_review",
        "wiki_recall",
        "core_files_sync",
        "chat_stm",
    }
)
ONE_MEMORY_MODELS: frozenset[str] = frozenset(
    {
        "gemini-helium",
        "gemini-4-hydrogen",
        "puppy-one",
        "azure-openai",
        "other",
        "unknown",
    }
)
ONE_MEMORY_PROVIDERS: frozenset[str] = frozenset(
    {
        "gemini",
        "vertex",
        "openai",
        "azure_openai",
        "anthropic",
        "puppy",
        "other",
        "unknown",
    }
)
ONE_MEMORY_OUTCOMES: frozenset[str] = frozenset(
    {
        "prepared",
        "error",
        "accepted",
        "stale",
        "ok",
        "absent",
        "unavailable",
        "applied",
        "nothing_to_save",
        "nothing_to_review",
        "refused_authority",
        "timeout",
        "failed",
        "disabled",
        "saved",
        "pending",
        "withdrawn",
        "blocked",
        "cancelled",
        "unchanged",
        "cleared",
        "refused",
        "unknown",
    }
)

_AGENT_ID_TO_OPERATION: dict[str, str] = {
    "agent_chat_stm": "chat_stm",
    "agent_chat_memory_manager": "memory_autowriter",
    "agent_memory_segmentation": "memory_autowriter",
    "agent_memory_intent": "memory_autowriter",
    "agent_memory_merge": "memory_autowriter",
    "agent_pkm_structure": "memory_autowriter",
}


def safe_provider_label(provider: str) -> str:
    """Normalize a provider name to a closed canonical label without leaking custom identifiers."""
    normalized = (provider or "").strip().lower()
    if not normalized:
        return "unknown"
    if normalized == "azure-openai":
        normalized = "azure_openai"
    return normalized if normalized in ONE_MEMORY_PROVIDERS - {"other", "unknown"} else "other"


def safe_model_label(model_id: str, *, provider: str = "puppy") -> str:
    """Map local or cloud model IDs to closed canonical labels; never leak GGUF or deployment names."""
    raw = (model_id or "").strip().lower()
    if not raw:
        return "unknown"
    leaf = raw.rsplit("/", 1)[-1]
    if leaf == "gemini-helium" or leaf.startswith("gemini-helium-"):
        return "gemini-helium"
    if leaf == "gemini-4-hydrogen" or leaf.startswith("gemini-4-hydrogen-"):
        return "gemini-4-hydrogen"
    prov = safe_provider_label(provider)
    if leaf in ("puppy-one", "puppy") or leaf.startswith(("puppy-one-", "puppy-")) or prov == "puppy":
        return "puppy-one"
    if (
        leaf in ("azure-openai", "azure_openai")
        or leaf.startswith(("azure-openai-", "azure_openai_"))
        or prov == "azure_openai"
    ):
        return "azure-openai"
    return "other"


def _safe_outcome(outcome: str) -> str:
    normalized = (outcome or "").strip().lower()
    return normalized if normalized in ONE_MEMORY_OUTCOMES else "unknown"


class OneMemoryTelemetryEvent(BaseModel):
    """Closed-set, content-free operational counter matching hussh One `one.memory_*` wire format."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    operation: str
    model: str
    provider: str
    outcome: str
    ops_count: int = Field(ge=0)
    elapsed_ms: int = Field(ge=0)

    def to_payload(self) -> dict[str, str | int]:
        return {
            "operation": self.operation,
            "model": self.model,
            "provider": self.provider,
            "outcome": self.outcome,
            "ops_count": self.ops_count,
            "elapsed_ms": self.elapsed_ms,
        }

    def to_log_line(self) -> str:
        return (
            f"one.{self.operation} model={self.model} provider={self.provider} "
            f"outcome={self.outcome} ops_count={self.ops_count} elapsed_ms={self.elapsed_ms}"
        )


def execution_trace_to_one_memory_event(
    trace: ExecutionTrace,
    *,
    operation: str,
    outcome: str,
    ops_count: int = 0,
    provider: str = "puppy",
) -> OneMemoryTelemetryEvent:
    """Convert a Track A / Track B `ExecutionTrace` into a zero-PII `one.memory_*` event."""
    if operation not in ONE_MEMORY_OPERATIONS:
        raise ValueError(f"Unsupported one.memory operation: {operation!r}")
    safe_prov = safe_provider_label(provider)
    safe_mod = safe_model_label(trace.model_id, provider=safe_prov)
    total_ms = max(0, round(float(trace.t_model_ms) + float(trace.t_commit_ms)))
    return OneMemoryTelemetryEvent(
        operation=operation,
        model=safe_mod,
        provider=safe_prov,
        outcome=_safe_outcome(outcome),
        ops_count=max(0, int(ops_count)),
        elapsed_ms=total_ms,
    )


def stage_telemetry_to_one_memory_event(
    telemetry: AgentStageTelemetry,
    *,
    outcome: str,
    ops_count: int = 0,
    operation: str | None = None,
    provider: str = "puppy",
) -> OneMemoryTelemetryEvent:
    """Convert one operating Memory Agent stage trace into a zero-PII `one.memory_*` event."""
    resolved_op = operation or _AGENT_ID_TO_OPERATION.get(telemetry.agent_id, "memory_autowriter")
    if resolved_op not in ONE_MEMORY_OPERATIONS:
        raise ValueError(f"Unsupported one.memory operation: {resolved_op!r}")
    safe_prov = safe_provider_label(provider)
    safe_mod = safe_model_label(telemetry.model_id, provider=safe_prov)
    effective_outcome = _safe_outcome(outcome if telemetry.schema_valid else "failed")
    return OneMemoryTelemetryEvent(
        operation=resolved_op,
        model=safe_mod,
        provider=safe_prov,
        outcome=effective_outcome,
        ops_count=max(0, int(ops_count)),
        elapsed_ms=max(0, round(float(telemetry.t_model_ms))),
    )


def pipeline_result_to_one_memory_event(
    result: MemoryPipelineTurnResult,
    *,
    operation: str = "memory_autowriter",
    provider: str = "puppy",
) -> OneMemoryTelemetryEvent:
    """Summarize a full 4-stage `MemoryPipelineTurnResult` as one content-free `one.memory_*` event."""
    if operation not in ONE_MEMORY_OPERATIONS:
        raise ValueError(f"Unsupported one.memory operation: {operation!r}")
    committed = sum(1 for item in result.outcomes if item.committed)
    pending = sum(1 for item in result.outcomes if item.pending_confirmation)
    refused = sum(1 for item in result.outcomes if item.refusal)
    if committed > 0:
        outcome, ops_count = "applied", committed
    elif pending > 0:
        outcome, ops_count = "prepared", pending
    elif refused > 0:
        outcome, ops_count = "refused", 0
    else:
        outcome, ops_count = "nothing_to_save", 0
    first_model = result.stage_telemetry[0].model_id if result.stage_telemetry else ""
    safe_prov = safe_provider_label(provider)
    safe_mod = safe_model_label(first_model, provider=safe_prov)
    total_ms = max(0, round(float(result.t_model_total_ms) + float(result.t_commit_ms)))
    return OneMemoryTelemetryEvent(
        operation=operation,
        model=safe_mod,
        provider=safe_prov,
        outcome=outcome,
        ops_count=ops_count,
        elapsed_ms=total_ms,
    )


def local_benchmark_summary(trace: ExecutionTrace) -> dict[str, Any]:
    """Opt-in local benchmark breakdown kept strictly separate from operational `one.memory_*` telemetry."""
    return {
        "track": trace.track,
        "t_model_ms": round(float(trace.t_model_ms), 3),
        "t_commit_ms": round(float(trace.t_commit_ms), 3),
        "total_tokens": max(0, int(trace.total_tokens)),
        "relay_frames_exchanged": max(0, int(trace.relay_frames_exchanged)),
        "is_ci_test_double": bool(trace.is_ci_test_double),
        "semantic_boundary_clean": bool(trace.semantic_boundary_clean),
    }


def emit_one_memory_event(
    event: OneMemoryTelemetryEvent,
    *,
    sink: Callable[[str], Any] | None = None,
) -> None:
    """Emit a formatted `one.memory_*` log line fail-safely so telemetry can never abort a commit."""
    line = event.to_log_line()
    with suppress(Exception):
        if sink is not None:
            sink(line)
        else:
            logger.info("%s", line)
