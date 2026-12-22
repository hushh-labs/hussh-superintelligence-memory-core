# SPDX-License-Identifier: Apache-2.0
"""Operating 6-Agent Memory Pipeline wired directly onto LocalModelPort, Encrypted Memory, and PCHP."""

from __future__ import annotations

import json
import re
import time
from typing import TYPE_CHECKING, Any

from ..memory import (
    CHAT_MESSAGE_MAX_CHARS,
    NON_EXTERNALIZABLE_DOMAINS,
    MemoryRefused,
    WikiSourceRef,
    admit_chat_message,
    is_memory_markdown_empty,
    mint_prefixed_id,
    strip_secret_spans,
)
from .contracts import (
    CHAT_MEMORY_JSON_SCHEMA,
    CHAT_STM_JSON_SCHEMA,
    INTENT_JSON_SCHEMA,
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


def _slug_topic_key(path: str, fallback: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_]+", "_", path.replace(".", "_")).strip("_").lower()
    return cleaned[:64] or fallback


def _extract_concise_value(payload: dict[str, Any], fallback: str) -> Any:
    """Pull a crisp value or summary from nested `candidate_payload` for Wiki + PKM projection."""
    if not payload:
        return fallback
    if "value" in payload and payload["value"] not in (None, ""):
        return payload["value"]
    if "summary" in payload and isinstance(payload["summary"], str) and payload["summary"].strip():
        return payload["summary"].strip()
    for val in payload.values():
        if isinstance(val, dict):
            nested = _extract_concise_value(val, "")
            if nested not in (None, ""):
                return nested
        elif isinstance(val, (str, int, float, bool)) and str(val).strip():
            return val
    return payload


def _has_sensitive_label(structure: PkmStructureOutput) -> bool:
    """Return True if any sensitivity label is restricted/confidential or domain is non-externalizable."""
    dec = structure.structure_decision
    if dec.target_domain.strip().lower() in NON_EXTERNALIZABLE_DOMAINS:
        return True
    if any(level in ("restricted", "confidential") for level in dec.sensitivity_labels.values()):
        return True
    if dec.json_paths and not dec.externalizable_paths:
        return True
    return False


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
            user_prompt=json.dumps({"user_id": user_id, "message": admitted_message}, sort_keys=True),
            schema_name="memory_segmentation",
            json_schema=SEGMENTATION_JSON_SCHEMA,
        )
        parsed = SegmentationOutput.model_validate_json(turn.content)
        # Fail-closed secret hygiene: drop any segment containing raw credential patterns.
        safe_segments = tuple(
            seg for seg in parsed.segments if strip_secret_spans(seg.source_text)[1] == 0
        )
        sanitized = parsed.model_copy(update={"segments": safe_segments})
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
            user_prompt=json.dumps(req, sort_keys=True),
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
        turn = self.model.generate_json(
            system_prompt=manifest.composed_system_prompt,
            user_prompt=json.dumps(req, sort_keys=True),
            schema_name="memory_merge",
            json_schema=MERGE_JSON_SCHEMA,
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
            user_prompt=json.dumps(req, sort_keys=True),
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
    ) -> tuple[ChatMemoryProposal, AgentStageTelemetry]:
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
        req = {
            "current_markdown": current_markdown,
            "new_messages": new_messages,
            "target_tokens": target_tokens,
        }
        turn = self.model.generate_json(
            system_prompt=manifest.composed_system_prompt,
            user_prompt=json.dumps(req, sort_keys=True),
            schema_name="chat_memory_manager",
            json_schema=CHAT_MEMORY_JSON_SCHEMA,
        )
        parsed = ChatMemoryProposal.model_validate_json(turn.content)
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
    ) -> tuple[ShortTermSummary, AgentStageTelemetry]:
        manifest = self._manifests["agent_chat_stm"]
        req = {
            "previousSummary": previous_summary,
            "messages": messages,
            "cutoff": cutoff,
        }
        turn = self.model.generate_json(
            system_prompt=manifest.composed_system_prompt,
            user_prompt=json.dumps(req, sort_keys=True),
            schema_name="chat_stm",
            json_schema=CHAT_STM_JSON_SCHEMA,
        )
        parsed = ShortTermSummary.model_validate_json(turn.content)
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
    ) -> MemoryPipelineTurnResult:
        """Run full 4-stage pipeline (`Segmentation -> Intent -> Merge -> Structure`) and commit encrypted state."""
        telemetries: list[AgentStageTelemetry] = []
        t_commit_total_ms = 0.0

        # Persist raw inbound utterance as an encrypted blob for immutable provenance
        t_c0 = time.perf_counter()
        raw_blob = node.blobs.put_blob(
            origin=origin,
            filename=filename,
            payload=message,
            media_type="text/plain",
            observed_at=observed_at,
        )
        t_commit_total_ms += (time.perf_counter() - t_c0) * 1000.0

        seg_out, seg_tel = self.segment(message=message, user_id=node.custody.owner_id)
        telemetries.append(seg_tel)

        outcomes: list[SegmentedCommitOutcome] = []
        for idx, seg in enumerate(seg_out.segments, start=1):
            existing_docs = node.pkm.list_documents()
            current_domains = sorted({d.domain for d in existing_docs})
            existing_entities = [
                {
                    "domain": d.domain,
                    "entity_id": d.item_path.split(".")[-1],
                    "entity_scope": d.item_path.rsplit(".", 1)[0] if "." in d.item_path else d.item_path,
                    "item_path": d.item_path,
                    "summary": str(d.value)[:200],
                }
                for d in existing_docs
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
                            match_reason=f"Skipped non-durable save_class={intent_out.save_class}",
                        ),
                        committed=False,
                    )
                )
                continue

            merge_out, merge_tel = self.decide_merge(
                message=seg.source_text,
                intent_frame=intent_out,
                current_domains=current_domains,
                existing_entities=existing_entities,
            )
            telemetries.append(merge_tel)

            if merge_out.merge_mode == "no_op":
                outcomes.append(
                    SegmentedCommitOutcome(
                        source_text=seg.source_text,
                        intent=intent_out,
                        merge=merge_out,
                        committed=False,
                    )
                )
                continue

            if merge_out.merge_mode == "delete_entity":
                t_del = time.perf_counter()
                forgotten = 0
                if merge_out.target_domain and merge_out.target_entity_path:
                    forgotten += node.pkm.forget_document(merge_out.target_domain, merge_out.target_entity_path)
                t_commit_total_ms += (time.perf_counter() - t_del) * 1000.0
                outcomes.append(
                    SegmentedCommitOutcome(
                        source_text=seg.source_text,
                        intent=intent_out,
                        merge=merge_out,
                        committed=forgotten > 0,
                        pkm_target=(
                            f"{merge_out.target_domain}.{merge_out.target_entity_path}"
                            if merge_out.target_domain
                            else None
                        ),
                        forgotten_items=forgotten,
                    )
                )
                continue

            struct_out, struct_tel = self.structure_pkm(
                message=seg.source_text,
                intent_frame=intent_out,
                merge_decision=merge_out,
                section_context=seg.context_quotes,
                current_domains=current_domains,
                existing_entities=existing_entities,
                reserved_branches=reserved_branches,
            )
            telemetries.append(struct_tel)

            if struct_out.write_mode == "do_not_save":
                outcomes.append(
                    SegmentedCommitOutcome(
                        source_text=seg.source_text,
                        intent=intent_out,
                        merge=merge_out,
                        structure=struct_out,
                        committed=False,
                    )
                )
                continue

            t_w = time.perf_counter()
            target_domain = struct_out.structure_decision.target_domain.strip().lower()
            target_path = (
                merge_out.target_entity_path
                if merge_out.merge_mode in ("extend_entity", "correct_entity") and merge_out.target_entity_path
                else struct_out.primary_json_path
            )
            local_only = _has_sensitive_label(struct_out)
            is_non_ext_domain = target_domain in NON_EXTERNALIZABLE_DOMAINS
            src_ref = WikiSourceRef(
                source_id=mint_prefixed_id("wsr", f"{raw_blob.blob_id}:seg:{idx}".encode("utf-8")),
                kind="blob_object",
                ref_id=raw_blob.blob_id,
                observed_at=observed_at,
                excerpt=seg.source_text[:160],
            )
            concise_val = _extract_concise_value(struct_out.candidate_payload, seg.source_text)

            if is_non_ext_domain:
                # Sensitive non-externalizable domains persist strictly in local encrypted PKM (`exposure_eligibility=False`)
                doc = node.pkm.put_document(
                    domain=target_domain,
                    item_path=target_path,
                    value=struct_out.candidate_payload or concise_val,
                    source_refs=(src_ref,),
                    writer_authority="owner_direct",
                    projection_state="private_candidate",
                    exposure_eligibility=False,
                    updated_at=observed_at,
                )
                t_commit_total_ms += (time.perf_counter() - t_w) * 1000.0
                outcomes.append(
                    SegmentedCommitOutcome(
                        source_text=seg.source_text,
                        intent=intent_out,
                        merge=merge_out,
                        structure=struct_out,
                        committed=True,
                        local_only_sensitive=True,
                        wiki_claim_id=None,
                        pkm_target=f"{doc.domain}.{doc.item_path}",
                    )
                )
                continue

            topic_key = _slug_topic_key(target_path, f"claim_{idx}")
            rev, claim, _ = node.wiki.upsert_claim(
                folder=target_domain,
                title=f"{target_domain.replace('_', ' ').title()} Memory",
                topic_key=topic_key,
                statement=seg.source_text,
                sources=(src_ref,),
                structured_value=concise_val,
                target_domain=target_domain,
                target_item_path=target_path,
                observed_at=observed_at,
            )
            active_recipients = node.data_door.active_recipient_count_for_domain(target_domain)
            node.pkm.project_wiki_claim(
                page_id=rev.page_id,
                page_revision=rev.revision,
                claim=claim,
                active_recipient_count=active_recipients,
                force_private=local_only,
            )
            t_commit_total_ms += (time.perf_counter() - t_w) * 1000.0
            outcomes.append(
                SegmentedCommitOutcome(
                    source_text=seg.source_text,
                    intent=intent_out,
                    merge=merge_out,
                    structure=struct_out,
                    committed=True,
                    local_only_sensitive=local_only,
                    wiki_claim_id=claim.claim_id,
                    pkm_target=f"{target_domain}.{target_path}",
                )
            )

        t_model_total = round(sum(t.t_model_ms for t in telemetries), 3)
        total_tokens = sum(t.total_tokens for t in telemetries)
        return MemoryPipelineTurnResult(
            segmentation=seg_out,
            outcomes=tuple(outcomes),
            stage_telemetry=tuple(telemetries),
            t_model_total_ms=t_model_total,
            t_commit_ms=round(t_commit_total_ms, 3),
            total_tokens=total_tokens,
            semantic_boundary_clean=all(t.schema_valid for t in telemetries),
        )
