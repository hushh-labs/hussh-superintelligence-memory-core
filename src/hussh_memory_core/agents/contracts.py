# SPDX-License-Identifier: Apache-2.0
"""Typed contracts, strict JSON Schemas, and manifest loader for all 6 operating Memory Agents."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator

MANIFESTS_DIR = Path(__file__).resolve().parent / "manifests"

OPERATING_MEMORY_AGENT_IDS: tuple[str, ...] = (
    "agent_memory_segmentation",
    "agent_memory_intent",
    "agent_memory_merge",
    "agent_pkm_structure",
    "agent_chat_memory_manager",
    "agent_chat_stm",
)

_ID_TO_FILENAME: dict[str, str] = {
    "agent_memory_segmentation": "memory_segmentation.yaml",
    "agent_memory_intent": "memory_intent.yaml",
    "agent_memory_merge": "memory_merge.yaml",
    "agent_pkm_structure": "pkm_structure.yaml",
    "agent_chat_memory_manager": "chat_memory_manager.yaml",
    "agent_chat_stm": "chat_stm.yaml",
}


@dataclass(frozen=True)
class AgentManifest:
    """Loaded operating Memory Agent manifest with composed kernel + system instruction."""

    manifest_version: int
    id: str
    name: str
    version: str
    description: str
    prompt_reference: str
    system_instruction: str
    composed_system_prompt: str
    # Rules for one document format. The host adds the one in use, so formats cannot mix.
    plain_instruction: str = ""
    paged_instruction: str = ""


def load_memory_kernel() -> str:
    """Load the shared PKM memory kernel (`pkm_memory_kernel.v3.md`)."""
    return (MANIFESTS_DIR / "pkm_memory_kernel.v3.md").read_text(encoding="utf-8").strip()


def _parse_simple_agent_yaml(raw: str) -> dict[str, str]:
    """Zero-dependency parser for the flat scalar + `system_instruction: |` manifest format."""
    fields: dict[str, str] = {}
    lines = raw.splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        if not line.strip() or line.lstrip().startswith("#"):
            idx += 1
            continue
        if ":" not in line:
            idx += 1
            continue
        key, _, val = line.partition(":")
        key = key.strip()
        val = val.strip()
        if val == "|":
            block_lines: list[str] = []
            idx += 1
            while idx < len(lines):
                nxt = lines[idx]
                if nxt == "":
                    block_lines.append("")
                    idx += 1
                elif nxt.startswith("  "):
                    block_lines.append(nxt[2:])
                    idx += 1
                else:
                    break
            fields[key] = "\n".join(block_lines).strip()
            continue
        if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
            val = val[1:-1]
        fields[key] = val
        idx += 1
    return fields


def load_agent_manifest(agent_id: str) -> AgentManifest:
    """Load one operating Memory Agent manifest by ID and prepend the shared kernel when referenced."""
    if agent_id not in _ID_TO_FILENAME:
        raise KeyError(f"Unknown operating memory agent manifest: {agent_id!r}")
    raw = (MANIFESTS_DIR / _ID_TO_FILENAME[agent_id]).read_text(encoding="utf-8")
    parsed = _parse_simple_agent_yaml(raw)
    prompt_ref = parsed.get("prompt_reference", "").strip()
    sys_inst = parsed.get("system_instruction", "").strip()
    if prompt_ref:
        kernel = (MANIFESTS_DIR / prompt_ref).read_text(encoding="utf-8").strip()
        composed = f"{kernel}\n\n---\n\n{sys_inst}"
    else:
        composed = sys_inst
    return AgentManifest(
        manifest_version=int(parsed.get("manifest_version", "2")),
        id=parsed["id"],
        name=parsed["name"],
        version=parsed.get("version", "1.0.0"),
        description=parsed.get("description", ""),
        prompt_reference=prompt_ref,
        system_instruction=sys_inst,
        composed_system_prompt=composed,
        plain_instruction=parsed.get("plain_instruction", "").strip(),
        paged_instruction=parsed.get("paged_instruction", "").strip(),
    )


def list_agent_manifests() -> list[AgentManifest]:
    """Load all 6 canonical operating Memory Agent manifests in pipeline order."""
    return [load_agent_manifest(aid) for aid in OPERATING_MEMORY_AGENT_IDS]


# ---------------------------------------------------------------------------
# Stage 1: Memory Segmentation Agent (`agent_memory_segmentation`)
# ---------------------------------------------------------------------------


class MemorySegment(BaseModel):
    model_config = ConfigDict(frozen=True)

    source_text: str
    context_quotes: tuple[str, ...] = ()


class NotMemoryItem(BaseModel):
    model_config = ConfigDict(frozen=True)

    quote: str
    reason: Literal["duplicate", "disclaimer"]


class SegmentationOutput(BaseModel):
    model_config = ConfigDict(frozen=True)

    segments: tuple[MemorySegment, ...] = ()
    not_memory: tuple[NotMemoryItem, ...] = ()
    has_more_candidates: bool = False
    source_agent: str = "agent_memory_segmentation"
    contract_version: int = 1


SEGMENTATION_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "segments": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "source_text": {"type": "string"},
                    "context_quotes": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["source_text", "context_quotes"],
                "additionalProperties": False,
            },
        },
        "not_memory": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "quote": {"type": "string"},
                    "reason": {"type": "string", "enum": ["duplicate", "disclaimer"]},
                },
                "required": ["quote", "reason"],
                "additionalProperties": False,
            },
        },
        "has_more_candidates": {"type": "boolean"},
        "source_agent": {"type": "string"},
        "contract_version": {"type": "integer"},
    },
    "required": ["segments", "not_memory", "has_more_candidates", "source_agent", "contract_version"],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# Stage 2: Memory Intent Agent (`agent_memory_intent`)
# ---------------------------------------------------------------------------


SaveClass = Literal["durable", "ephemeral", "ambiguous"]
IntentClass = Literal[
    "preference",
    "profile_fact",
    "routine",
    "relationship",
    "health",
    "plan_or_goal",
    "financial_event",
    "travel",
    "shopping_need",
    "task_or_reminder",
    "command",
    "correction",
    "deletion",
    "note",
    "ambiguous",
]
MutationIntent = Literal["create", "extend", "correct", "delete", "no_op"]


class IntentOutput(BaseModel):
    model_config = ConfigDict(frozen=True)

    save_class: SaveClass
    intent_class: IntentClass
    mutation_intent: MutationIntent
    requires_confirmation: bool = True
    confirmation_reason: str = ""
    candidate_domain_choices: tuple[str, ...] = ()
    confidence: float = Field(default=0.9, ge=0.0, le=1.0)
    source_agent: str = "agent_memory_intent"
    contract_version: int = 1


INTENT_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "save_class": {"type": "string", "enum": ["durable", "ephemeral", "ambiguous"]},
        "intent_class": {
            "type": "string",
            "enum": [
                "preference",
                "profile_fact",
                "routine",
                "relationship",
                "health",
                "plan_or_goal",
                "financial_event",
                "travel",
                "shopping_need",
                "task_or_reminder",
                "command",
                "correction",
                "deletion",
                "note",
                "ambiguous",
            ],
        },
        "mutation_intent": {"type": "string", "enum": ["create", "extend", "correct", "delete", "no_op"]},
        "requires_confirmation": {"type": "boolean"},
        "confirmation_reason": {"type": "string"},
        "candidate_domain_choices": {"type": "array", "items": {"type": "string"}},
        "confidence": {"type": "number"},
        "source_agent": {"type": "string"},
        "contract_version": {"type": "integer"},
    },
    "required": [
        "save_class",
        "intent_class",
        "mutation_intent",
        "requires_confirmation",
        "confirmation_reason",
        "candidate_domain_choices",
        "confidence",
        "source_agent",
        "contract_version",
    ],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# Stage 3: Memory Merge Agent (`agent_memory_merge`)
# ---------------------------------------------------------------------------


MergeMode = Literal["create_entity", "extend_entity", "correct_entity", "delete_entity", "no_op"]


class MergeOutput(BaseModel):
    model_config = ConfigDict(frozen=True)

    @field_validator("target_domain", "target_entity_path", mode="before")
    @classmethod
    def missing_target(cls, value: Any) -> Any:
        return "" if value is None else value

    merge_mode: MergeMode
    target_domain: str = ""
    target_entity_id: str = ""
    target_entity_path: str = ""
    match_confidence: float = Field(default=0.9, ge=0.0, le=1.0)
    match_reason: str = ""
    source_agent: str = "agent_memory_merge"
    contract_version: int = 1


MERGE_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "match_reason": {"type": "string"},
        "merge_mode": {
            "type": "string",
            "enum": ["create_entity", "extend_entity", "correct_entity", "delete_entity", "no_op"],
        },
        "target_domain": {"type": "string"},
        "target_entity_id": {"type": "string"},
        "target_entity_path": {"type": "string"},
        "match_confidence": {"type": "number"},
        "source_agent": {"type": "string"},
        "contract_version": {"type": "integer"},
    },
    "required": [
        "match_reason",
        "merge_mode",
        "target_domain",
        "target_entity_id",
        "target_entity_path",
        "match_confidence",
        "source_agent",
        "contract_version",
    ],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# Stage 4: PKM Structure & Sensitivity Agent (`agent_pkm_structure`)
# ---------------------------------------------------------------------------


class ReservedOffer(BaseModel):
    model_config = ConfigDict(frozen=True)

    branch: str
    label: str


class StructureDecision(BaseModel):
    model_config = ConfigDict(frozen=True)

    action: Literal["match_existing_domain", "create_domain", "extend_domain"]
    target_domain: str
    domain_icon: str = "folder"
    json_paths: tuple[str, ...] = ()
    top_level_scope_paths: tuple[str, ...] = ()
    externalizable_paths: tuple[str, ...] = ()
    summary_projection: dict[str, Any] = Field(default_factory=dict)
    sensitivity_labels: dict[str, Literal["restricted", "confidential", "standard"]] = Field(
        default_factory=dict
    )
    confidence: float = Field(default=0.9, ge=0.0, le=1.0)
    source_agent: str = "pkm_structure_agent"
    contract_version: int = 1


class PkmStructureOutput(BaseModel):
    model_config = ConfigDict(frozen=True)

    candidate_payload: dict[str, Any] = Field(default_factory=dict)
    structure_decision: StructureDecision
    write_mode: Literal["can_save", "confirm_first", "do_not_save"] = "confirm_first"
    primary_json_path: str
    target_entity_scope: str
    validation_hints: tuple[str, ...] = ()
    reserved_offer: ReservedOffer | None = None


PKM_STRUCTURE_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        # A working note written before the labels. It is not part of the stored contract.
        "exposure": {"type": "string"},
        "candidate_payload": {"type": "object", "additionalProperties": True},
        "structure_decision": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["match_existing_domain", "create_domain", "extend_domain"],
                },
                "target_domain": {"type": "string"},
                "domain_icon": {"type": "string"},
                "json_paths": {"type": "array", "items": {"type": "string"}},
                "top_level_scope_paths": {"type": "array", "items": {"type": "string"}},
                "externalizable_paths": {"type": "array", "items": {"type": "string"}},
                "summary_projection": {"type": "object", "additionalProperties": True},
                "sensitivity_labels": {
                    "type": "object",
                    "additionalProperties": {"type": "string", "enum": ["restricted", "confidential", "standard"]},
                },
                "confidence": {"type": "number"},
                "source_agent": {"type": "string"},
                "contract_version": {"type": "integer"},
            },
            "required": [
                "action",
                "target_domain",
                "domain_icon",
                "json_paths",
                "top_level_scope_paths",
                "externalizable_paths",
                "summary_projection",
                "sensitivity_labels",
                "confidence",
                "source_agent",
                "contract_version",
            ],
            "additionalProperties": False,
        },
        "write_mode": {"type": "string", "enum": ["can_save", "confirm_first", "do_not_save"]},
        "primary_json_path": {"type": "string"},
        "target_entity_scope": {"type": "string"},
        "validation_hints": {"type": "array", "items": {"type": "string"}},
        "reserved_offer": {
            "anyOf": [
                {"type": "null"},
                {
                    "type": "object",
                    "properties": {"branch": {"type": "string"}, "label": {"type": "string"}},
                    "required": ["branch", "label"],
                    "additionalProperties": False,
                },
            ]
        },
    },
    "required": [
        "exposure",
        "candidate_payload",
        "structure_decision",
        "write_mode",
        "primary_json_path",
        "target_entity_scope",
        "validation_hints",
        "reserved_offer",
    ],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# Stage 5 & 6: Chat Memory Manager (`one.memory.md.v1`) & Conversation STM
# ---------------------------------------------------------------------------


class ChatMemoryProposal(BaseModel):
    model_config = ConfigDict(frozen=True)

    markdown: str
    contract_version: int = 1
    already_empty: bool = False
    pending_conflicts: tuple[dict[str, Any], ...] = ()
    pending_overflow_count: int = 0


CHAT_MEMORY_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "markdown": {"type": "string"},
    },
    "required": ["markdown"],
    "additionalProperties": False,
}
# Why an item is, or is not, something to keep. Only the first two may change a page.
PLACEMENT_BASES = ("lasting", "removal", "this_request", "passing", "not_real", "not_the_owners_claim")
KEPT_BASES = frozenset({"lasting", "removal"})
# The paged document places every item before any page is written.
CHAT_MEMORY_PAGED_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "reading": {"type": "string"},
        "placements": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "item": {"type": "string"},
                    "basis": {"type": "string", "enum": list(PLACEMENT_BASES)},
                    "page": {"type": "string", "enum": ["memory", "identity", "soul", "style", "none"]},
                },
                "required": ["item", "basis", "page"],
                "additionalProperties": False,
            },
        },
        "markdown": {"type": "string"},
    },
    "required": ["reading", "placements", "markdown"],
    "additionalProperties": False,
}


class ShortTermSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    summary: str = Field(max_length=12000)
    cutoff: str
    contract_version: int = 1


CHAT_STM_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "cutoff": {"type": "string"},
    },
    "required": ["summary", "cutoff"],
    "additionalProperties": False,
}


# ---------------------------------------------------------------------------
# Telemetry & Pluggable Pipeline Port (Decomposed vs. Fused Local Models)
# ---------------------------------------------------------------------------


class AgentStageTelemetry(BaseModel):
    model_config = ConfigDict(frozen=True)

    agent_id: str
    model_id: str
    is_ci_test_double: bool
    t_model_ms: float
    total_tokens: int
    schema_valid: bool = True


class SegmentedCommitOutcome(BaseModel):
    model_config = ConfigDict(frozen=True)

    source_text: str
    intent: IntentOutput
    merge: MergeOutput
    structure: PkmStructureOutput | None = None
    committed: bool = False
    pending_confirmation: bool = False
    refusal: str | None = None
    projection_state: str | None = None
    local_only_sensitive: bool = False
    wiki_claim_id: str | None = None
    pkm_target: str | None = None
    forgotten_items: int = 0
    forget_scope: Literal["pkm_only", "pkm_and_linked_claim", "record_part"] | None = None
    target_revision: int | None = None


class MemoryPipelineTurnResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    segmentation: SegmentationOutput
    outcomes: tuple[SegmentedCommitOutcome, ...]
    stage_telemetry: tuple[AgentStageTelemetry, ...]
    t_model_total_ms: float
    t_commit_ms: float
    total_tokens: int
    semantic_boundary_clean: bool = True


class MemoryPipelinePort(Protocol):
    """Port allowing either the 6-agent reference pipeline OR a fused/distilled checkpoint."""

    def segment(self, *, message: str, user_id: str = "owner") -> tuple[SegmentationOutput, AgentStageTelemetry]: ...

    def classify_intent(
        self,
        *,
        message: str,
        section_context: list[str] | tuple[str, ...] = (),
        current_domains: list[str] | tuple[str, ...] = (),
        existing_entities: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    ) -> tuple[IntentOutput, AgentStageTelemetry]: ...

    def decide_merge(
        self,
        *,
        message: str,
        intent_frame: IntentOutput,
        section_context: list[str] | tuple[str, ...] = (),
        current_domains: list[str] | tuple[str, ...] = (),
        existing_entities: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    ) -> tuple[MergeOutput, AgentStageTelemetry]: ...

    def structure_pkm(
        self,
        *,
        message: str,
        intent_frame: IntentOutput,
        merge_decision: MergeOutput,
        section_context: list[str] | tuple[str, ...] = (),
        current_domains: list[str] | tuple[str, ...] = (),
        existing_entities: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        reserved_branches: list[tuple[str, str]] | tuple[tuple[str, str], ...] = (),
    ) -> tuple[PkmStructureOutput, AgentStageTelemetry]: ...

    def consolidate_chat_memory(
        self,
        *,
        current_markdown: str,
        new_messages: list[dict[str, Any]],
        target_tokens: int = 2048,
    ) -> tuple[ChatMemoryProposal, AgentStageTelemetry]: ...

    def summarize_short_term(
        self,
        *,
        previous_summary: str,
        messages: list[dict[str, Any]],
        cutoff: str,
    ) -> tuple[ShortTermSummary, AgentStageTelemetry]: ...
