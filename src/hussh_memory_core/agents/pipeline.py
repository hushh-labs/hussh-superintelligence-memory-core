# SPDX-License-Identifier: Apache-2.0
"""Operating 6-Agent Memory Pipeline wired directly onto LocalModelPort, Encrypted Memory, and PCHP."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError

from ..memory import (
    CHAT_MESSAGE_MAX_CHARS,
    NON_EXTERNALIZABLE_DOMAINS,
    WIKI_RETRIEVED_MAX_CHARS,
    MemoryRefused,
    WikiSourceRef,
    admit_chat_message,
    is_memory_markdown_empty,
    mint_prefixed_id,
    strip_secret_spans,
)
from ..memory.contracts import MAX_CLAIM_CHARS, require_clean_value, validate_domain, validate_item_path
from ..memory.core_files import keep_unplaced_pages
from ..memory.paged_memory import (
    CHAT_MEMORY_DELTA_JSON_SCHEMA,
    DeltaPagedMemoryOutput,
    DeltaReconstructionError,
    MemoryPendingConflict,
    PendingClarificationRequired,
    UnauthorizedDeltaOperationError,
    apply_paged_memory_deltas,
    is_valid_paged_v2_document,
    keep_unplaced_v2_pages,
    parse_paged_v2_document,
)
from ..memory.review import is_paged_memory
from ..memory.wiki import describe_value
from ..pchp.scope_registry import MEMORY_WRITER
from .contracts import (
    CHAT_MEMORY_JSON_SCHEMA,
    CHAT_MEMORY_PAGED_JSON_SCHEMA,
    CHAT_STM_JSON_SCHEMA,
    INTENT_JSON_SCHEMA,
    KEPT_BASES,
    MERGE_JSON_SCHEMA,
    PKM_STRUCTURE_JSON_SCHEMA,
    SEGMENTATION_JSON_SCHEMA,
    AgentStageTelemetry,
    ChatMemoryProposal,
    IntentOutput,
    MemoryPipelineTurnResult,
    MergeOutput,
    PkmStructureOutput,
    SegmentationOutput,
    SegmentedCommitOutcome,
    ShortTermSummary,
    load_agent_manifest,
)

if TYPE_CHECKING:
    from ..memory.cas import ObjectVersion
    from ..runtime.agent_loop import PersonalIntelligenceNode
    from ..runtime.local_model import LocalModelPort

DEFAULT_DOMAIN_CHOICES: tuple[str, ...] = (
    "career",
    "professional",
    "education",
    "prefs",
    "wants",
    "profile",
    "health",
    "travel",
    "relationships",
    "financial",
)


def _contains_collection(value: Any) -> bool:
    """A whole-leaf tombstone cannot express a selection inside a multi-value array."""
    if isinstance(value, dict):
        return any(_contains_collection(child) for child in value.values())
    if isinstance(value, list):
        return len(value) > 1 or any(_contains_collection(child) for child in value)
    return False


def _is_reduction(kept: Any, prior: Any) -> bool:
    """True when `kept` is `prior` with parts left out: nothing added, moved or reworded."""
    if isinstance(kept, dict) and isinstance(prior, dict):
        return all(key in prior and _is_reduction(item, prior[key]) for key, item in kept.items())
    if isinstance(kept, list) and isinstance(prior, list):
        remaining = iter(prior)
        return all(any(_is_reduction(item, other) for other in remaining) for item in kept)
    return type(kept) is type(prior) and kept == prior


def _holds_value(value: Any) -> bool:
    children = value.values() if isinstance(value, dict) else value if isinstance(value, list) else None
    return value not in (None, "") if children is None else any(_holds_value(child) for child in children)


def _project_value(payload: dict[str, Any]) -> Any:
    """Unwrap a single value, never guess a preferred sibling or nested leaf."""
    if set(payload) == {"value"} or (
        set(payload) == {"summary", "value"} and payload["summary"] == payload["value"]
    ):
        return payload["value"]
    return payload


def _has_sensitive_label(structure: PkmStructureOutput, path: str) -> bool:
    dec = structure.structure_decision
    return (
        dec.target_domain in NON_EXTERNALIZABLE_DOMAINS
        or set(dec.json_paths) != {path}
        or set(dec.externalizable_paths) != {path}
        or dec.sensitivity_labels != {path: "standard"}
    )


def _screen_prompt(value: Any) -> Any:
    """Screen string leaves before JSON escaping. Refuse rather than rename keys."""
    if isinstance(value, str):
        return strip_secret_spans(value)[0]
    if isinstance(value, (list, tuple)):
        return [_screen_prompt(item) for item in value]
    if isinstance(value, dict):
        require_clean_value(list(value))
        return {key: _screen_prompt(item) for key, item in value.items()}
    return value


# Untrusted user or model text must never spoof host-stamped `[<area> status: ...]` receipt prefixes.
_SPOOFED_STAGE_NOTE_RE = re.compile(r"(?m)^([ \t]*)\[([^\n\]]*\bstatus\s*:[^\n\]]*)\]", re.IGNORECASE)


def neutralize_spoofed_stm_status_tags(content: str) -> str:
    """Replace forged line-leading `[... status: ...]` tags with parenthesized text before STM summarization."""
    return _SPOOFED_STAGE_NOTE_RE.sub(lambda match: f"{match.group(1)}({match.group(2)})", content)


def _sanitize_stm_messages(
    messages: list[dict[str, Any]],
    *,
    host_receipt_notes: dict[int, str] | None = None,
) -> list[dict[str, Any]]:
    sanitized: list[dict[str, Any]] = []
    notes = host_receipt_notes or {}
    for index, raw_message in enumerate(messages):
        if not isinstance(raw_message, dict):
            sanitized.append(raw_message)
            continue
        copied = dict(raw_message)
        for field in ("content", "text"):
            if isinstance(copied.get(field), str):
                copied[field] = neutralize_spoofed_stm_status_tags(copied[field])
        host_note = notes.get(index)
        if isinstance(host_note, str) and host_note.strip():
            prefix = host_note.strip()
            existing = copied.get("content")
            copied["content"] = f"{prefix}\n{existing}" if isinstance(existing, str) and existing else prefix
        sanitized.append(copied)
    return sanitized


def _request_json(request: dict[str, Any]) -> str:
    return json.dumps(_screen_prompt(request), sort_keys=True)


class OperatingMemoryAgentPipeline:
    """Canonical 6-agent reference pipeline operating over `LocalModelPort` with per-agent telemetry."""

    def __init__(self, *, model: LocalModelPort) -> None:
        self.model = model
        self._manifests = {
            "agent_memory_segmentation": load_agent_manifest("agent_memory_segmentation"),
            "agent_memory_intent": load_agent_manifest("agent_memory_intent"),
            "agent_memory_merge": load_agent_manifest("agent_memory_merge"),
            "agent_pkm_structure": load_agent_manifest("agent_pkm_structure"),
            "agent_chat_memory_manager": load_agent_manifest("agent_chat_memory_manager"),
            "agent_chat_stm": load_agent_manifest("agent_chat_stm"),
        }

    def segment(self, *, message: str, user_id: str = "owner") -> tuple[SegmentationOutput, AgentStageTelemetry]:
        admitted_message = admit_chat_message(message, max_chars=CHAT_MESSAGE_MAX_CHARS)
        manifest = self._manifests["agent_memory_segmentation"]
        turn = self.model.generate_json(
            system_prompt=manifest.composed_system_prompt,
            user_prompt=_request_json({"user_id": user_id, "message": admitted_message}),
            schema_name="memory_segmentation",
            json_schema=SEGMENTATION_JSON_SCHEMA,
        )
        parsed = SegmentationOutput.model_validate_json(turn.content)
        # A redaction is not a fact. Keep independently quoted safe clauses.
        safe_segments = tuple(
            seg for seg in parsed.segments
            if "[REDACTED_SECRET]" not in seg.source_text and not strip_secret_spans(seg.source_text)[1]
        )
        sanitized = parsed.model_copy(update={"segments": safe_segments})
        require_clean_value(sanitized.model_dump(mode="json"))
        return (
            sanitized,
            AgentStageTelemetry(
                agent_id=manifest.id,
                model_id=turn.model_id,
                is_ci_test_double=turn.is_ci_test_double,
                t_model_ms=turn.t_model_ms,
                total_tokens=turn.total_tokens,
                schema_valid=True,
            ),
        )

    def classify_intent(
        self,
        *,
        message: str,
        section_context: list[str] | tuple[str, ...] = (),
        current_domains: list[str] | tuple[str, ...] = (),
        existing_entities: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    ) -> tuple[IntentOutput, AgentStageTelemetry]:
        manifest = self._manifests["agent_memory_intent"]
        req = {
            "message": message,
            "section_context": list(section_context),
            "current_domains": list(current_domains),
            "domain_choices": list(DEFAULT_DOMAIN_CHOICES),
            "existing_entities": list(existing_entities),
        }
        turn = self.model.generate_json(
            system_prompt=manifest.composed_system_prompt,
            user_prompt=_request_json(req),
            schema_name="memory_intent",
            json_schema=INTENT_JSON_SCHEMA,
        )
        parsed = IntentOutput.model_validate_json(turn.content)
        return (
            parsed,
            AgentStageTelemetry(
                agent_id=manifest.id,
                model_id=turn.model_id,
                is_ci_test_double=turn.is_ci_test_double,
                t_model_ms=turn.t_model_ms,
                total_tokens=turn.total_tokens,
                schema_valid=True,
            ),
        )

    def decide_merge(
        self,
        *,
        message: str,
        intent_frame: IntentOutput,
        section_context: list[str] | tuple[str, ...] = (),
        current_domains: list[str] | tuple[str, ...] = (),
        existing_entities: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    ) -> tuple[MergeOutput, AgentStageTelemetry]:
        manifest = self._manifests["agent_memory_merge"]
        req = {
            "message": message,
            "intent_frame": intent_frame.model_dump(mode="json"),
            "current_domains": list(current_domains),
            "existing_entities": list(existing_entities),
        }
        schema = MERGE_JSON_SCHEMA
        if intent_frame.mutation_intent == "delete":
            req["section_context"] = list(section_context)
            # Narrow decoding without changing the shared contract for saves.
            schema = {
                **schema,
                "properties": {
                    **schema["properties"],
                    "merge_mode": {"type": "string", "enum": ["delete_entity", "no_op"]},
                },
            }
        turn = self.model.generate_json(
            system_prompt=manifest.composed_system_prompt,
            user_prompt=_request_json(req),
            schema_name="memory_merge",
            json_schema=schema,
        )
        parsed = MergeOutput.model_validate_json(turn.content)
        return (
            parsed,
            AgentStageTelemetry(
                agent_id=manifest.id,
                model_id=turn.model_id,
                is_ci_test_double=turn.is_ci_test_double,
                t_model_ms=turn.t_model_ms,
                total_tokens=turn.total_tokens,
                schema_valid=True,
            ),
        )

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
    ) -> tuple[PkmStructureOutput, AgentStageTelemetry]:
        manifest = self._manifests["agent_pkm_structure"]
        req = {
            "message": message,
            "section_context": list(section_context),
            "intent_frame": intent_frame.model_dump(mode="json"),
            "merge_decision": merge_decision.model_dump(mode="json"),
            "current_domains": list(current_domains),
            "domain_choices": list(DEFAULT_DOMAIN_CHOICES),
            "existing_entities": list(existing_entities),
            "reserved_branches": [list(pair) for pair in reserved_branches],
        }
        turn = self.model.generate_json(
            system_prompt=manifest.composed_system_prompt,
            user_prompt=_request_json(req),
            schema_name="pkm_structure",
            json_schema=PKM_STRUCTURE_JSON_SCHEMA,
        )
        parsed = PkmStructureOutput.model_validate_json(turn.content)
        return (
            parsed,
            AgentStageTelemetry(
                agent_id=manifest.id,
                model_id=turn.model_id,
                is_ci_test_double=turn.is_ci_test_double,
                t_model_ms=turn.t_model_ms,
                total_tokens=turn.total_tokens,
                schema_valid=True,
            ),
        )

    def consolidate_chat_memory(
        self,
        *,
        current_markdown: str,
        new_messages: list[dict[str, Any]],
        target_tokens: int = 2048,
        forget_requested: bool = False,
        delta_mode: bool = False,
        mode: str = "chat",
        pending_conflicts_out: list[MemoryPendingConflict] | None = None,
    ) -> tuple[ChatMemoryProposal, AgentStageTelemetry]:
        current_markdown, _ = strip_secret_spans(current_markdown)
        manifest = self._manifests["agent_chat_memory_manager"]
        # Empty-memory honesty: forgetting on an empty memory has nothing to remove, so return
        # cleanly (`already_empty=True`) instead of calling the model or failing as an unsafe edit.
        if forget_requested and is_memory_markdown_empty(current_markdown):
            return (
                ChatMemoryProposal(markdown=current_markdown, already_empty=True),
                AgentStageTelemetry(
                    agent_id=manifest.id,
                    model_id=self.model.model_id,
                    is_ci_test_double=self.model.is_ci_test_double,
                    t_model_ms=0.0,
                    total_tokens=0,
                    schema_valid=True,
                ),
            )
        paged = is_paged_memory(current_markdown)
        rules = manifest.paged_instruction if paged else manifest.plain_instruction
        if delta_mode and paged and is_valid_paged_v2_document(current_markdown):
            delta_req = {
                "format": "v2",
                "mode": mode,
                "delta_mode": True,
                "current_markdown": current_markdown,
                "new_messages": new_messages,
                "target_tokens": target_tokens,
            }
            delta_turn = self.model.generate_json(
                system_prompt=f"{manifest.composed_system_prompt}\n\n{rules}",
                user_prompt=_request_json(delta_req),
                schema_name="chat_memory_manager_delta",
                json_schema=CHAT_MEMORY_DELTA_JSON_SCHEMA,
            )
            owner_texts = [
                str(msg.get("content") or msg.get("text") or "")
                for msg in new_messages
                if isinstance(msg, dict) and msg.get("role") == "user"
            ]
            try:
                validated_delta = DeltaPagedMemoryOutput.model_validate_json(delta_turn.content)
                staged: list[MemoryPendingConflict] = []
                staged_overflow: list[int] = []
                rebuilt = apply_paged_memory_deltas(
                    current_markdown,
                    validated_delta,
                    mode=mode if mode in ("chat", "edit", "import") else "chat",
                    owner_messages=owner_texts,
                    skip_unauthorized=True,
                    pending_conflicts_out=staged,
                    pending_overflow_out=staged_overflow,
                )
                if staged and pending_conflicts_out is not None:
                    pending_conflicts_out.extend(staged)
                cleaned_md, hits = strip_secret_spans(rebuilt)
                if hits > 0:
                    raise MemoryRefused(
                        "CHAT_MEMORY_SECRET_REJECTED",
                        "Credential span refused in memory.md delta proposal",
                    )
                already_empty = is_memory_markdown_empty(current_markdown) and is_memory_markdown_empty(
                    cleaned_md
                )
                return (
                    ChatMemoryProposal(
                        markdown=cleaned_md,
                        already_empty=already_empty,
                        pending_conflicts=tuple(c.model_dump() for c in staged),
                        pending_overflow_count=sum(staged_overflow),
                    ),
                    AgentStageTelemetry(
                        agent_id=manifest.id,
                        model_id=delta_turn.model_id,
                        is_ci_test_double=delta_turn.is_ci_test_double,
                        t_model_ms=delta_turn.t_model_ms,
                        total_tokens=delta_turn.total_tokens,
                        schema_valid=True,
                    ),
                )
            except UnauthorizedDeltaOperationError:
                raise
            except (DeltaReconstructionError, ValidationError):
                # Fall through once to full-document rewrite on structural delta mismatch.
                pass
        req = {
            "format": "v2" if paged else "plain",
            "current_markdown": current_markdown,
            "new_messages": new_messages,
            "target_tokens": target_tokens,
        }
        turn = self.model.generate_json(
            system_prompt=f"{manifest.composed_system_prompt}\n\n{rules}",
            user_prompt=_request_json(req),
            schema_name="chat_memory_manager",
            json_schema=CHAT_MEMORY_PAGED_JSON_SCHEMA if paged else CHAT_MEMORY_JSON_SCHEMA,
        )
        parsed = ChatMemoryProposal.model_validate_json(turn.content)
        placements = json.loads(turn.content).get("placements") if paged else None
        fallback_conflicts: list[MemoryPendingConflict] = []
        fallback_overflow: list[int] = []
        if placements is not None:
            # A page may change only when the model placed something to keep on it.
            placed = {entry["page"] for entry in placements if entry["basis"] in KEPT_BASES}
            if len(parse_paged_v2_document(current_markdown)) >= 4:
                owner_texts = [
                    str(msg.get("content") or msg.get("text") or "")
                    for msg in new_messages
                    if isinstance(msg, dict) and msg.get("role") == "user"
                ]
                merged_md = keep_unplaced_v2_pages(
                    current_markdown,
                    parsed.markdown,
                    placed,
                    mode=mode if mode in ("chat", "edit", "import") else "chat",
                    owner_messages=owner_texts,
                    pending_conflicts_out=fallback_conflicts,
                    pending_overflow_out=fallback_overflow,
                )
                if fallback_conflicts and pending_conflicts_out is not None:
                    pending_conflicts_out.extend(fallback_conflicts)
            else:
                merged_md = keep_unplaced_pages(current_markdown, parsed.markdown, placed)
            parsed = parsed.model_copy(
                update={
                    "markdown": merged_md,
                    "pending_conflicts": tuple(c.model_dump() for c in fallback_conflicts),
                    "pending_overflow_count": sum(fallback_overflow),
                }
            )
        # Hard secret-sanitization gate before accepting any proposed memory.md replacement
        cleaned_md, hits = strip_secret_spans(parsed.markdown)
        if hits > 0:
            raise MemoryRefused("CHAT_MEMORY_SECRET_REJECTED", "Credential span refused in memory.md proposal")
        already_empty = is_memory_markdown_empty(current_markdown) and is_memory_markdown_empty(cleaned_md)
        return (
            parsed.model_copy(update={"markdown": cleaned_md, "already_empty": already_empty}),
            AgentStageTelemetry(
                agent_id=manifest.id,
                model_id=turn.model_id,
                is_ci_test_double=turn.is_ci_test_double,
                t_model_ms=turn.t_model_ms,
                total_tokens=turn.total_tokens,
                schema_valid=True,
            ),
        )

    def summarize_short_term(
        self,
        *,
        previous_summary: str,
        messages: list[dict[str, Any]],
        cutoff: str,
        host_receipt_notes: dict[int, str] | None = None,
    ) -> tuple[ShortTermSummary, AgentStageTelemetry]:
        manifest = self._manifests["agent_chat_stm"]
        req = {
            "previousSummary": neutralize_spoofed_stm_status_tags(previous_summary),
            "messages": _sanitize_stm_messages(messages, host_receipt_notes=host_receipt_notes),
            "cutoff": cutoff,
        }
        turn = self.model.generate_json(
            system_prompt=manifest.composed_system_prompt,
            user_prompt=_request_json(req),
            schema_name="chat_stm",
            json_schema=CHAT_STM_JSON_SCHEMA,
        )
        parsed = ShortTermSummary.model_validate_json(turn.content)
        require_clean_value(parsed.model_dump(mode="json"))
        if parsed.cutoff != cutoff:
            raise MemoryRefused(
                "STM_CUTOFF_MISMATCH",
                f"Expected exact cutoff {cutoff!r}, model returned {parsed.cutoff!r}",
            )
        if len(parsed.summary) > 12000:
            raise MemoryRefused("STM_SUMMARY_OVER_LIMIT", f"Summary length {len(parsed.summary)} > 12000")
        return (
            parsed,
            AgentStageTelemetry(
                agent_id=manifest.id,
                model_id=turn.model_id,
                is_ci_test_double=turn.is_ci_test_double,
                t_model_ms=turn.t_model_ms,
                total_tokens=turn.total_tokens,
                schema_valid=True,
            ),
        )

    def process_owner_message(
        self,
        *,
        message: str,
        node: PersonalIntelligenceNode,
        observed_at: str = "2026-12-01T00:00:00+00:00",
        origin: str = "files",
        filename: str = "owner_turn.txt",
        reserved_branches: tuple[tuple[str, str], ...] = (),
        review_mode: bool = False,
        upload: bool = False,
        media_type: str = "text/plain",
        confirm: Callable[[SegmentedCommitOutcome], bool] | None = None,
    ) -> MemoryPipelineTurnResult:
        """Run full 4-stage pipeline (`Segmentation -> Intent -> Merge -> Structure`) and commit encrypted state."""
        telemetries: list[AgentStageTelemetry] = []
        t_commit_total_ms = 0.0

        admit_chat_message(message, max_chars=CHAT_MESSAGE_MAX_CHARS)
        # Preserve the screened source. Never retain a known credential in provenance.
        message, _ = strip_secret_spans(message)
        require_clean_value([filename, media_type, origin])
        t_c0 = time.perf_counter()
        raw_blob = node.blobs.put_blob(
            origin=origin,
            filename=filename,
            payload=message,
            media_type=media_type,
            tags=("private_turn_source",),
            observed_at=observed_at,
        )
        t_commit_total_ms += (time.perf_counter() - t_c0) * 1000.0

        seg_out, seg_tel = self.segment(message=message, user_id=node.custody.owner_id)
        telemetries.append(seg_tel)

        outcomes: list[SegmentedCommitOutcome] = []

        # Stage only model-identified replacements of an existing leaf. Every
        # segment still has an outcome, indexed by its original source position.
        corrections: dict[tuple[str, str], tuple[int, ObjectVersion]] = {}

        def commit(
            idx: int, domain: str, path: str, generation: ObjectVersion,
            needs_review: bool = True, linked: tuple[str, str] | None = None,
        ) -> None:
            nonlocal t_commit_total_ms
            proposal = outcomes[idx - 1]
            deleting = proposal.merge.merge_mode == "delete_entity"
            trimming = not deleting and proposal.intent.mutation_intent == "delete"
            private = proposal.local_only_sensitive
            struct_out = proposal.structure
            pending = proposal.model_copy(update={"pending_confirmation": True})
            try:
                if (confirm is None and needs_review) or (
                    confirm is not None and confirm(pending.model_copy(deep=True)) is not True
                ):
                    outcomes[idx - 1] = pending
                    return

                # Check before any Wiki change, then carry the same generation to storage.
                started = time.perf_counter()
                node.pkm.check_writable_generation(domain, path, generation)
                # A review callback can grant access without changing the PKM generation.
                if (deleting or trimming) and node.data_door.active_recipient_count_for_domain(domain):
                    raise MemoryRefused("PKM_GRANT_PINNED")
                if deleting:
                    if linked:
                        statements = [
                            c.statement for page in node.wiki.list_pages() for c in page.claims
                            if c.target_domain == domain and c.target_item_path == path
                            and (c.claim_id == linked[1] or c.status == "superseded")
                        ]
                        node.record_chat_memory_transition(
                            previous_markdown="\n".join(statements), next_markdown=""
                        )
                    forgotten = node.pkm.forget_document(
                        domain, path, writer=MEMORY_WRITER, expected_generation=generation,
                    )
                    proposal = proposal.model_copy(update={"forgotten_items": forgotten, "forget_scope": "pkm_only"})
                    # The request itself names the forgotten item, so it must not be replayed.
                    node.deletion_fence.record_request(proposal.source_text, message)
                    if linked:
                        node.wiki.retract_claim(*linked)
                        proposal = proposal.model_copy(update={"forget_scope": "pkm_and_linked_claim"})
                    result = proposal.model_copy(update={"committed": forgotten > 0})
                elif trimming:
                    assert struct_out is not None
                    kept = _project_value(struct_out.candidate_payload)
                    current = node.pkm.get_document_optional(domain, path)
                    assert current is not None
                    # What survives still comes from the messages which first said it.
                    past = [
                        (page.page_id, c) for page in node.wiki.list_pages() for c in page.claims
                        if (c.target_domain, c.target_item_path) == (domain, path) and c.status != "retracted"
                    ]
                    cited = [s for _, c in past for s in c.sources] or list(current.source_refs)
                    sources = {s.ref_id: s.model_copy(update={"excerpt": ""}) for s in cited}
                    # The active restatement is substituted before replay filtering.
                    # If it later disappears, never fall back to its original turns.
                    node.deletion_fence.record_request(
                        proposal.source_text, message,
                        retired_sources=(
                            node.blobs.get_blob(source.ref_id).text for source in sources.values()
                            if source.kind == "blob_object"
                        ),
                    )
                    if private or not past:
                        doc = node.pkm.put_document(
                            domain=domain, item_path=path, value=kept,
                            source_refs=tuple(sources.values()), writer=MEMORY_WRITER, local_only=private,
                            expected_generation=generation, updated_at=observed_at,
                        )
                        state, refusal = doc.projection_state, None
                    else:
                        rev, claim, _ = node.wiki.upsert_claim(
                            folder=domain, title=f"{domain.replace('_', ' ').title()} Memory",
                            topic_key=f"{domain}.{path}", statement=describe_value(kept),
                            sources=tuple(sources.values()), structured_value=kept, target_domain=domain,
                            target_item_path=path, observed_at=observed_at,
                        )
                        receipt = node.pkm.project_wiki_claim(
                            page_id=rev.page_id, page_revision=rev.revision, claim=claim,
                            expected_generation=generation,
                        )
                        state, refusal = receipt.state, receipt.conflict_reason
                        proposal = proposal.model_copy(update={"wiki_claim_id": claim.claim_id})
                    # Retire the prior public projection even when the replacement
                    # is local-only. Invalidate only after the new PKM write.
                    if state != "conflicted":
                        for page_id, old in past:
                            node.wiki.retract_claim(page_id, old.claim_id)
                    result = proposal.model_copy(update={
                        "committed": state != "conflicted", "refusal": refusal, "projection_state": state,
                        "forgotten_items": int(state != "conflicted"), "forget_scope": "record_part",
                    })
                else:
                    assert struct_out is not None
                    src_ref = WikiSourceRef(
                        source_id=mint_prefixed_id("wsr", f"{raw_blob.blob_id}:seg:{idx}".encode("utf-8")),
                        kind="blob_object", ref_id=raw_blob.blob_id, observed_at=observed_at,
                        excerpt=proposal.source_text[:160],
                    )
                    concise = _project_value(struct_out.candidate_payload) if struct_out.candidate_payload else proposal.source_text
                    if private:
                        doc = node.pkm.put_document(
                            domain=domain, item_path=path, value=struct_out.candidate_payload or concise,
                            source_refs=(src_ref,), writer=MEMORY_WRITER, local_only=True,
                            expected_generation=generation, updated_at=observed_at,
                        )
                        result = proposal.model_copy(update={"committed": True, "projection_state": doc.projection_state})
                    else:
                        rev, claim, _ = node.wiki.upsert_claim(
                            folder=domain, title=f"{domain.replace('_', ' ').title()} Memory",
                            topic_key=f"{domain}.{path}", statement=proposal.source_text,
                            sources=(src_ref,), structured_value=concise, target_domain=domain,
                            target_item_path=path, observed_at=observed_at,
                        )
                        proposal = proposal.model_copy(update={"wiki_claim_id": claim.claim_id})
                        receipt = node.pkm.project_wiki_claim(
                            page_id=rev.page_id, page_revision=rev.revision, claim=claim,
                            expected_generation=generation,
                        )
                        result = proposal.model_copy(update={
                            "committed": receipt.state != "conflicted", "refusal": receipt.conflict_reason,
                            "projection_state": receipt.state,
                        })
                t_commit_total_ms += (time.perf_counter() - started) * 1000.0
                outcomes[idx - 1] = result
            except MemoryRefused as exc:
                outcomes[idx - 1] = proposal.model_copy(update={"refusal": exc.code})

        for idx, seg in enumerate(seg_out.segments, start=1):
            existing_docs = node.pkm.list_documents()
            current_domains = sorted({d.domain for d in existing_docs})
            existing_entities = [
                {
                    "domain": d.domain,
                    "entity_id": d.item_path.split(".")[-1],
                    "entity_scope": d.item_path.rsplit(".", 1)[0] if "." in d.item_path else d.item_path,
                    "item_path": d.item_path,
                    "summary": (summary := str(d.value))[:200],
                    "summary_truncated": len(summary) > 200,
                }
                for d in existing_docs
                if d.projection_state != "stale" and node.reserved_branches.rule_for(d.domain, d.item_path) is None
            ]

            intent_out, intent_tel = self.classify_intent(
                message=seg.source_text,
                section_context=seg.context_quotes,
                current_domains=current_domains,
                existing_entities=existing_entities,
            )
            telemetries.append(intent_tel)

            if intent_out.save_class != "durable" or intent_out.mutation_intent == "no_op":
                outcomes.append(
                    SegmentedCommitOutcome(
                        source_text=seg.source_text,
                        intent=intent_out,
                        merge=MergeOutput(
                            merge_mode="no_op",
                            match_reason=(
                                f"Skipped save_class={intent_out.save_class}, "
                                f"mutation_intent={intent_out.mutation_intent}"
                            ),
                        ),
                        # A contradictory deletion frame is an unresolved request.
                        # Never promote non-durable input to destructive authority.
                        refusal=(
                            "PKM_DELETE_TARGET_UNRESOLVED"
                            if intent_out.intent_class == "deletion" or intent_out.mutation_intent == "delete"
                            else None
                        ),
                        committed=False,
                    )
                )
                continue

            merge_out, merge_tel = self.decide_merge(
                message=seg.source_text,
                intent_frame=intent_out,
                section_context=seg.context_quotes,
                current_domains=current_domains,
                existing_entities=existing_entities,
            )
            telemetries.append(merge_tel)

            if merge_out.merge_mode == "delete_entity" and any(
                (d.domain, d.item_path) == (merge_out.target_domain, merge_out.target_entity_path)
                and _contains_collection(d.value) for d in existing_docs
            ):
                # The record holds several things and the owner named one. Take out that part only.
                merge_out = merge_out.model_copy(update={"merge_mode": "correct_entity"})
            deleting = merge_out.merge_mode == "delete_entity"
            proposal = SegmentedCommitOutcome(source_text=seg.source_text, intent=intent_out, merge=merge_out)
            try:
                trimming = merge_out.merge_mode == "correct_entity" and intent_out.mutation_intent == "delete"
                if deleting or intent_out.mutation_intent == "delete" or intent_out.intent_class == "deletion":
                    if not deleting and not trimming:
                        raise MemoryRefused("PKM_DELETE_TARGET_UNRESOLVED")
                    if not merge_out.target_domain or not merge_out.target_entity_path:
                        raise MemoryRefused("PKM_DELETE_TARGET_REQUIRED")
                    if (
                        upload or origin != "files" or intent_out.mutation_intent != "delete"
                        or intent_out.intent_class != "deletion" or not seg.source_text.strip()
                        or seg.source_text not in message or any(q not in message for q in seg.context_quotes)
                    ):
                        raise MemoryRefused("PKM_DELETE_AUTHORITY_REQUIRED")
                    domain, path = merge_out.target_domain, merge_out.target_entity_path
                if deleting:
                    pass
                elif merge_out.merge_mode == "no_op":
                    outcomes.append(proposal)
                    continue
                else:
                    structure_entities = existing_entities
                    updating = merge_out.merge_mode in ("extend_entity", "correct_entity")
                    if updating:
                        # Structure replaces the entire value. Give it only the matched
                        # snapshot, never a truncated summary or a sibling's attributes.
                        domain, path = merge_out.target_domain, merge_out.target_entity_path
                        target = next((
                            e for e in existing_entities
                            if e["domain"] == domain and e["item_path"] == path
                            and (not merge_out.target_entity_id or e["entity_id"] == merge_out.target_entity_id)
                        ), None)
                        if target is None:
                            raise MemoryRefused("PKM_DOCUMENT_NOT_FOUND")
                        if merge_out.merge_mode == "extend_entity" and (domain, path) in corrections:
                            earlier, version = corrections.pop((domain, path))
                            commit(earlier, domain, path, version)
                        prior, prior_generation = node.pkm.get_document_with_generation(domain, path)
                        if prior is None or prior.projection_state == "stale":
                            raise MemoryRefused("PKM_DOCUMENT_NOT_FOUND")
                        if len(json.dumps(prior.value)) > WIKI_RETRIEVED_MAX_CHARS:
                            raise MemoryRefused("PKM_PRIOR_VALUE_OVER_LIMIT")
                        structure_entities = [{
                            "domain": domain, "item_path": path, "entity_id": target["entity_id"],
                            "entity_scope": target["entity_scope"], "prior_value": prior.value,
                            "local_only": prior.local_only,
                        }]
                    try:
                        struct_out, struct_tel = self.structure_pkm(
                            message=seg.source_text, intent_frame=intent_out, merge_decision=merge_out,
                            section_context=seg.context_quotes, current_domains=current_domains,
                            existing_entities=structure_entities, reserved_branches=reserved_branches,
                        )
                    except ValidationError as exc:
                        raise MemoryRefused("PKM_INVALID_STRUCTURE") from exc
                    telemetries.append(struct_tel)
                    proposal = proposal.model_copy(update={"structure": struct_out})
                    kept = _project_value(struct_out.candidate_payload or {})
                    if trimming and (
                        not _holds_value(kept) or kept == prior.value or not _is_reduction(kept, prior.value)
                        or len(describe_value(prior.value)) > MAX_CLAIM_CHARS
                    ):
                        raise MemoryRefused("PKM_DELETE_TARGET_UNRESOLVED")
                    if struct_out.write_mode == "do_not_save" and not trimming:
                        outcomes.append(proposal)
                        continue
                    require_clean_value(struct_out.model_dump(mode="json"))
                    domain = struct_out.structure_decision.target_domain
                    path = struct_out.primary_json_path
                    if updating:
                        if not struct_out.candidate_payload:
                            raise MemoryRefused("PKM_EMPTY_REPLACEMENT")
                        if domain != merge_out.target_domain or path != merge_out.target_entity_path:
                            raise MemoryRefused("PKM_TARGET_MISMATCH")
                domain = validate_domain(domain, allow_internal=True)
                path = validate_item_path(path)
                key = (domain, path)
                correction = intent_out.mutation_intent == "correct" and merge_out.merge_mode == "correct_entity"
                # A different operation at this leaf must see the preceding write.
                if not correction and key in corrections:
                    earlier, version = corrections.pop(key)
                    commit(earlier, domain, path, version)
                existing, generation = node.pkm.get_document_with_generation(domain, path)
                if not deleting and updating and generation != prior_generation:
                    raise MemoryRefused("PKM_CAS_CONFLICT")
                private = bool(existing and existing.local_only) or (
                    proposal.structure is not None and _has_sensitive_label(proposal.structure, path)
                )
                if key in corrections:
                    earlier, version = corrections[key]
                    if generation != version:
                        raise MemoryRefused("PKM_CAS_CONFLICT")
                    private = private or outcomes[earlier - 1].local_only_sensitive
                proposal = proposal.model_copy(update={
                    "pkm_target": f"{domain}.{path}", "target_revision": existing.revision if existing else 0,
                    "local_only_sensitive": private,
                })
                node.reserved_branches.require_write(domain, path, MEMORY_WRITER)
                if (deleting or trimming or private) and existing and existing.writer_authority == "specialist":
                    raise MemoryRefused("PKM_SPECIALIST_CONFLICT")
                if deleting:
                    selected = next((
                        e for e in existing_entities if
                        e["domain"] == domain and e["item_path"] == path
                        and (not merge_out.target_entity_id or e["entity_id"] == merge_out.target_entity_id)
                    ), None)
                    if existing is None or selected is None:
                        raise MemoryRefused("PKM_DOCUMENT_NOT_FOUND")
                linked = None
                if trimming and node.data_door.active_recipient_count_for_domain(domain):
                    raise MemoryRefused("PKM_GRANT_PINNED")
                if deleting:
                    if (
                        domain != merge_out.target_domain or selected["summary_truncated"]
                        or _contains_collection(existing.value)
                    ):
                        raise MemoryRefused("PKM_DELETE_TARGET_UNRESOLVED")
                    # A path may now refer to a replacement the model never saw.
                    if existing not in existing_docs:
                        raise MemoryRefused("PKM_CAS_CONFLICT")
                    if node.data_door.active_recipient_count_for_domain(domain):
                        raise MemoryRefused("PKM_GRANT_PINNED")
                    if existing.writer_authority == "wiki_projection" and existing.source_refs:
                        ref = existing.source_refs[-1]
                        linked = next((
                            (page.page_id, claim.claim_id)
                            for page in node.wiki.list_pages() for claim in page.claims
                            if ref.kind == "pkm_record" and claim.claim_id == ref.ref_id
                            and claim.target_domain == domain and claim.target_item_path == path
                            and claim.status == "active"
                        ), None)
                    proposal = proposal.model_copy(update={
                        "forget_scope": "pkm_and_linked_claim" if linked else "pkm_only",
                        "wiki_claim_id": linked[1] if linked else None,
                    })

                # A callback is always a veto. Silent writes require both model stages
                # and an ordinary, unshared, new owner fact. Files are evidence only.
                needs_review = (
                    review_mode or upload or origin != "files" or deleting or private
                    or existing is not None or intent_out.requires_confirmation
                    or intent_out.mutation_intent != "create"
                    or struct_out.write_mode != "can_save" or not struct_out.candidate_payload
                    or seg.source_text not in message or seg_out.has_more_candidates
                    or merge_out.merge_mode != "create_entity"
                    or (merge_out.target_domain and merge_out.target_domain != domain)
                    or node.data_door.active_recipient_count_for_domain(domain) > 0
                )
                outcomes.append(proposal)
                if correction:
                    # An earlier correction stays in the turn as a no-write outcome.
                    # Review only the replacement, never retry the precursor on veto.
                    corrections[key] = (idx, generation)
                else:
                    commit(idx, domain, path, generation, needs_review, linked)
            except MemoryRefused as exc:
                outcomes.append(proposal.model_copy(update={"refusal": exc.code}))

        for (domain, path), (idx, generation) in corrections.items():
            commit(idx, domain, path, generation)

        t_model_total = round(sum(t.t_model_ms for t in telemetries), 3)
        total_tokens = sum(t.total_tokens for t in telemetries)
        return MemoryPipelineTurnResult(
            segmentation=seg_out,
            outcomes=tuple(outcomes),
            stage_telemetry=tuple(telemetries),
            t_model_total_ms=t_model_total,
            t_commit_ms=round(t_commit_total_ms, 3),
            total_tokens=total_tokens,
            semantic_boundary_clean=not seg_out.has_more_candidates and all(t.schema_valid for t in telemetries)
            and not any(o.refusal == "PKM_INVALID_STRUCTURE" for o in outcomes),
        )
