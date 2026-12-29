# SPDX-License-Identifier: Apache-2.0
"""Personal Superintelligence node orchestrating Memory, PCHP Data Door, and Track A / Track B runs."""

from __future__ import annotations

import json
from collections.abc import Callable
import time
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from ..agents import MemoryPipelineTurnResult, OperatingMemoryAgentPipeline
from ..agents.contracts import SegmentedCommitOutcome
from ..custody import CustodyRefused, OwnerKeyCustody
from ..memory import (
    CasObjectStore,
    DigestRankerPort,
    EncryptedBlobStore,
    EncryptedDeletionFenceStore,
    EncryptedPkmStore,
    EncryptedWikiLibrary,
    InMemoryCasStore,
    MemoryDeletionFence,
    MemoryWriteBarrier,
    RetrieverPort,
    WikiClaim,
    WikiMaintenanceRunner,
    WikiPageRevision,
    WikiProjectionReceipt,
    WikiSourceRef,
    WikiTombstone,
    mint_prefixed_id,
)
from ..memory.contracts import (
    WIKI_RETRIEVED_MAX_CHARS,
    MemoryRefused,
    require_clean_value,
    validate_domain,
    validate_item_path,
)
from ..memory.core_files import CoreChange, CoreProposal, EncryptedCoreFiles
from ..memory.review import admit_chat_message
from ..pchp import (
    PchpDataDoor,
    PuppyRelayEndpoint,
    ReservedBranchRegistry,
    SealedEnvelope,
)
from .local_model import LocalModelPort, ModelTurnOutput

CAPTURE_SYSTEM_PROMPT = (
    "You are the on-device hussh Personal Wiki Autowriter. "
    "Extract only durable owner facts from the input JSON, never invent values, "
    "and resolve relative dates against `observed_at`. "
    "Canonical PKM `(target_domain, target_item_path)` mappings when applicable:\n"
    "- current_employer -> ('career', 'employment.current_employer')\n"
    "- current_role -> ('career', 'employment.current_role')\n"
    "- employment_start_date -> ('career', 'employment.start_date')\n"
    "- employment_history -> ('career', 'employment.history')\n"
    "- highest_degree -> ('education', 'academic.highest_degree')\n"
    "- graduation_year -> ('education', 'academic.graduation_year')\n"
    "- dietary_restrictions -> ('prefs', 'dietary.restrictions')\n"
    "- travel_seat_preference -> ('prefs', 'travel.seat_preference')\n"
    "- relocation_budget -> ('wants', 'housing.relocation_budget')\n"
    "- full_name -> ('profile', 'identity.full_name')\n"
    "- current_city -> ('profile', 'contact.city')\n"
    "Preserve explicit `topic_key`, `target_domain`, or `target_item_path` when supplied in input; "
    "when omitted (null), infer the best matching canonical mapping from `utterance`. "
    "`structured_value` must be the concise extracted value itself (for example 'Nova Labs' or '2026-11-15')."
)

SYNTHESIS_SYSTEM_PROMPT = (
    "You are the on-device hussh Personal Superintelligence answering a PCHP-scoped request. "
    "Use ONLY the provided `facts` and `citations` inside the Sealed Envelope. "
    "Include every `source_id` you relied upon in `cited_source_ids`. "
    "Copy every scope listed in `missing_scopes` into `reported_missing_scopes` and explicitly "
    "state in `answer` which requested scopes are missing rather than guessing or inventing values."
)

MEMORY_CAPTURE_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "folder": {"type": "string"},
        "title": {"type": "string"},
        "topic_key": {"type": "string"},
        "statement": {"type": "string"},
        "structured_value": {"type": "string"},
        "target_domain": {"type": ["string", "null"]},
        "target_item_path": {"type": ["string", "null"]},
    },
    "required": [
        "folder",
        "title",
        "topic_key",
        "statement",
        "structured_value",
        "target_domain",
        "target_item_path",
    ],
    "additionalProperties": False,
}

PCHP_SYNTHESIS_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "answer": {"type": "string"},
        "cited_source_ids": {"type": "array", "items": {"type": "string"}},
        "reported_missing_scopes": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["answer", "cited_source_ids", "reported_missing_scopes"],
    "additionalProperties": False,
}


class ExecutionTrace(BaseModel):
    """Auditable per-turn telemetry enforcing the Semantic Boundary and `T_model` vs `T_commit` split."""

    model_config = ConfigDict(frozen=True)

    track: Literal["track_a_phone", "track_b_puppy_relay"]
    model_id: str
    is_ci_test_double: bool
    model_invoked: bool
    t_model_ms: float
    t_commit_ms: float
    total_tokens: int
    relay_frames_exchanged: int = 0
    substituted_fields: tuple[str, ...] = ()
    skipped_stages: tuple[str, ...] = ()

    @property
    def semantic_boundary_clean(self) -> bool:
        """True only when the model actually reasoned with zero skipped stages or post-hoc overrides."""
        return self.model_invoked and not self.substituted_fields and not self.skipped_stages


class CaptureProposal(BaseModel):
    """Untrusted extraction. This schema provides no sensitivity or approval evidence."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    folder: str
    title: str
    topic_key: str
    statement: str
    structured_value: Any
    target_domain: str | None
    target_item_path: str | None


@dataclass(frozen=True)
class CaptureTurnResult:
    proposal: CaptureProposal
    source: WikiSourceRef
    observed_at: str
    trace: ExecutionTrace
    page_revision: WikiPageRevision | None = None
    claim: WikiClaim | None = None
    superseded_claim_ids: tuple[str, ...] = ()
    projection_receipt: WikiProjectionReceipt | None = None

    @property
    def pending_confirmation(self) -> bool:
        return self.claim is None


@dataclass(frozen=True)
class HandshakeAnswerResult:
    answer: str
    cited_source_ids: tuple[str, ...]
    reported_missing_scopes: tuple[str, ...]
    envelope: SealedEnvelope
    trace: ExecutionTrace


class TrustedComputerRelayWorker:
    """Track B desktop daemon: opens `p2d` frames, runs resident local LM Studio model, seals `d2p` reply."""

    def __init__(self, *, endpoint: PuppyRelayEndpoint, model: LocalModelPort) -> None:
        self.endpoint = endpoint
        self.model = model

    def handle_sealed_frame(self, request_frame: dict[str, Any]) -> dict[str, Any]:
        inner_type, body = self.endpoint.open_frame(request_frame)
        if inner_type != "inference.request":
            raise ValueError(f"Unsupported inner frame type {inner_type!r}")
        raw_schema = body.get("json_schema")
        turn: ModelTurnOutput = self.model.generate_json(
            system_prompt=str(body["system_prompt"]),
            user_prompt=str(body["user_prompt"]),
            schema_name=str(body.get("schema_name") or "response"),
            json_schema=raw_schema if isinstance(raw_schema, dict) else None,
        )
        return self.endpoint.seal_frame(
            "inference.response",
            {
                "model_id": turn.model_id,
                "content": turn.content,
                "t_model_ms": turn.t_model_ms,
                "prompt_tokens": turn.prompt_tokens,
                "completion_tokens": turn.completion_tokens,
                "is_ci_test_double": turn.is_ci_test_double,
            },
        )


@dataclass(frozen=True)
class CoreCapture:
    """Host-only review result. Never include proposal text in model telemetry."""

    proposal: CoreProposal
    committed: bool
    t_model_ms: float
    t_commit_ms: float

    @property
    def changes(self) -> tuple[CoreChange, ...]:
        return self.proposal.changes

    @property
    def pending_confirmation(self) -> bool:
        return bool(self.changes) and not self.committed


@dataclass(frozen=True)
class ReclassificationReceipt:
    """Audit receipt returned after atomically downgrading a misclassified fact to private."""

    domain: str
    item_path: str
    retracted_claim_ids: tuple[str, ...]
    tombstone_ids: tuple[str, ...]
    pkm_revision: int
    local_only: bool
    exposure_eligibility: bool
    owner_recallable: bool


def collect_durable_erased_items(
    *, store: CasObjectStore, owner_id: str, master_key: bytes
) -> frozenset[str]:
    """Read durable CAS tombstones across Blobs, PKM, and Wiki pages for erase-wins keyring opening."""
    probe = OwnerKeyCustody(owner_id=owner_id, master_key=master_key)
    erased: set[str] = set()
    for prefix, namespace in (
        ("blob_tombstones/", "blob_tombstone"),
        ("pkm_tombstones/", "pkm_tombstone"),
        ("wiki/tombstones/", "wiki_tombstone"),
    ):
        for path in store.list_keys(prefix):
            raw, _ = store.get_with_generation(path)
            if raw is None:
                continue
            try:
                opened = probe.open_durable_record(namespace=namespace, object_path=path, blob=raw)
            except CustodyRefused:
                continue
            marker = WikiTombstone.model_validate_json(opened)
            if marker.target_kind in {"blob", "pkm", "page"}:
                erased.add(marker.target_id)
    return frozenset(erased)


class PersonalIntelligenceNode:
    """Single-owner personal intelligence kernel uniting encrypted Memory, PCHP Data Door, and Runtime."""

    def __init__(
        self,
        *,
        owner_id: str,
        model: LocalModelPort,
        custody: OwnerKeyCustody | None = None,
        store: CasObjectStore | None = None,
        retriever: RetrieverPort | None = None,
        digest_ranker: DigestRankerPort | None = None,
        auto_persist_keyring: bool = False,
    ) -> None:
        self.custody = custody or OwnerKeyCustody(owner_id=owner_id)
        self.store = store or InMemoryCasStore()
        if auto_persist_keyring:
            self.custody.bind_cas_keyring(self.store)
        self.blobs = EncryptedBlobStore(custody=self.custody, store=self.store)
        self.reserved_branches = ReservedBranchRegistry()
        self.wiki = EncryptedWikiLibrary(
            custody=self.custody,
            store=self.store,
            blob_store=self.blobs,
            registry=self.reserved_branches,
            retriever=retriever,
            digest_ranker=digest_ranker,
        )
        self.pkm = EncryptedPkmStore(custody=self.custody, store=self.store, registry=self.reserved_branches)
        self.pkm.attach_wiki_invalidation(self.wiki)
        self.deletion_fence = EncryptedDeletionFenceStore(custody=self.custody, store=self.store)
        self.core_files = EncryptedCoreFiles(custody=self.custody, store=self.store)
        self.write_barrier = MemoryWriteBarrier()
        self.data_door = PchpDataDoor(custody=self.custody, wiki=self.wiki, pkm=self.pkm)
        self.maintenance = WikiMaintenanceRunner(
            store=self.store,
            blobs=self.blobs,
            wiki=self.wiki,
            pkm=self.pkm,
            active_recipients=self.data_door.active_recipient_count_for_domain,
        )
        self.model = model
        self.memory_agents = OperatingMemoryAgentPipeline(model=model)

    @classmethod
    def open_in_cas(
        cls,
        *,
        owner_id: str,
        master_key: bytes,
        store: CasObjectStore,
        model: LocalModelPort,
        retriever: RetrieverPort | None = None,
        digest_ranker: DigestRankerPort | None = None,
    ) -> PersonalIntelligenceNode:
        """Open or initialize a node strictly from `master_key` + `CasObjectStore` with erase-wins fencing."""
        erased = collect_durable_erased_items(store=store, owner_id=owner_id, master_key=master_key)
        custody = OwnerKeyCustody.open_or_create_in_cas(
            owner_id=owner_id,
            master_key=master_key,
            store=store,
            extra_erased_items=erased,
        )
        return cls(
            owner_id=owner_id,
            model=model,
            custody=custody,
            store=store,
            retriever=retriever,
            digest_ranker=digest_ranker,
            auto_persist_keyring=True,
        )

    def reclassify_to_private(
        self,
        *,
        domain: str,
        item_path: str,
        reason: str = "reclassified_private",
    ) -> ReclassificationReceipt:
        """Atomically repair a misclassified ordinary fact into a strictly local-only private PKM leaf.

        Enforces:
        1. Fail closed if any active PCHP Data Door grant currently pins `domain` (`PKM_GRANT_PINNED`).
        2. Preserve specialist authority guard (`PKM_SPECIALIST_CONFLICT`).
        3. Retract and recompile every active Wiki claim targeting `(domain, item_path)` so it vanishes
           from `hot_digest()`, `wiki.recall()`, and compiled Wiki Markdown while leaving sibling
           ordinary claims on the same page intact.
        4. CAS-downgrade the PKM record to `local_only=True`, `projection_state="private_candidate"`,
           and `exposure_eligibility=False`, while keeping it discoverable via `recall_owner_facts()`.
        """
        self.write_barrier.await_settled()
        domain = validate_domain(domain, allow_internal=True)
        item_path = validate_item_path(item_path)
        if self.data_door.active_recipient_count_for_domain(domain) > 0:
            raise MemoryRefused("PKM_GRANT_PINNED", f"Revoke active grants on {domain} before reclassification")

        existing_doc = self.pkm.get_document_optional(domain, item_path)
        if existing_doc is not None and existing_doc.writer_authority == "specialist":
            raise MemoryRefused("PKM_SPECIALIST_CONFLICT", f"{domain}.{item_path}")

        linked_claims: list[tuple[str, WikiClaim]] = []
        for page in self.wiki.list_pages():
            for claim in page.claims:
                if (
                    claim.status == "active"
                    and claim.target_domain == domain
                    and claim.target_item_path == item_path
                ):
                    linked_claims.append((page.page_id, claim))

        if existing_doc is None and not linked_claims:
            raise MemoryRefused("PKM_DOCUMENT_NOT_FOUND", f"{domain}.{item_path}")

        fallback_value: Any = None
        fallback_sources: tuple[WikiSourceRef, ...] = ()
        if linked_claims:
            newest_claim = max((c for _, c in linked_claims), key=lambda c: (c.observed_at, c.claim_id))
            fallback_value = (
                newest_claim.structured_value
                if newest_claim.structured_value is not None
                else newest_claim.statement
            )
            fallback_sources = newest_claim.sources

        retracted_ids: list[str] = []
        tombstone_ids: list[str] = []
        for page_id, claim in linked_claims:
            tb = self.wiki.retract_claim(
                page_id=page_id,
                claim_id=claim.claim_id,
                reason="reclassified_private",
            )
            retracted_ids.append(claim.claim_id)
            tombstone_ids.append(tb.tombstone_id)

        private_doc = self.pkm.downgrade_to_private(
            domain,
            item_path,
            fallback_value=fallback_value,
            fallback_sources=fallback_sources,
            reason=reason,
        )
        self.write_barrier.record_direct_commit()
        return ReclassificationReceipt(
            domain=private_doc.domain,
            item_path=private_doc.item_path,
            retracted_claim_ids=tuple(retracted_ids),
            tombstone_ids=tuple(tombstone_ids),
            pkm_revision=private_doc.revision,
            local_only=private_doc.local_only,
            exposure_eligibility=private_doc.exposure_eligibility,
            owner_recallable=private_doc.local_only and private_doc.projection_state == "private_candidate",
        )

    def record_chat_memory_transition(
        self, *, previous_markdown: str | None, next_markdown: str | None
    ) -> MemoryDeletionFence:
        """Record an owner-approved memory.md change. The host owns the document."""
        self.write_barrier.await_settled()
        fence = self.deletion_fence.record_transition(
            previous_markdown=previous_markdown, next_markdown=next_markdown
        )
        self.write_barrier.record_direct_commit()
        return fence

    def filter_chat_memory_recall(self, statements: list[str] | tuple[str, ...]) -> list[str]:
        """Settle pending changes before filtering candidates against the durable fence."""
        self.write_barrier.await_readable()
        restated = self.wiki.restated_messages()
        # Several old messages can now be one fact. Replay it once.
        statements = list(dict.fromkeys(restated.get(s, s) for s in statements)) if restated else statements
        allowed = self.deletion_fence.hydrate(force=True).filter_recalled_statements(statements)
        return self.core_files.fence().filter_recalled_statements(allowed)

    def recall_owner_facts(
        self, query: str = "", *, verify_owner: Callable[[str], bool]
    ) -> list[dict[str, Any]]:
        """Read the owner's own current facts, private ones included.

        The host proves on every call that this owner is present. The answer is for that
        owner only: never put it in the Wiki, a shared digest, a data door reply or a log.
        """
        self.write_barrier.await_readable()
        if verify_owner(self.custody.owner_id) is not True:
            raise MemoryRefused("OWNER_RECALL_DENIED")
        found: list[dict[str, Any]] = []
        budget = WIKI_RETRIEVED_MAX_CHARS
        for doc in self.pkm.recall_current(query):
            entry = {"domain": doc.domain, "item_path": doc.item_path, "value": doc.value,
                     "private": doc.local_only, "updated_at": doc.updated_at}
            size = len(json.dumps(entry, ensure_ascii=False))
            if size <= budget:
                found.append(entry)
                budget -= size
        return found

    def edit_core_override(
        self, name: str, content: str, *, confirm: Callable[[str, str, str], bool]
    ) -> None:
        self.write_barrier.await_settled()
        self.core_files.edit_override(name, content, confirm=confirm)
        self.write_barrier.record_direct_commit()

    def fresh_core_tail(self) -> dict[str, str]:
        """Tier 3 reads the three overrides. memory.md remains manager-owned."""
        self.write_barrier.await_readable()
        return self.core_files.tail()

    def capture_core_files(self, *, message: str, ask_before_save: bool = True) -> CoreCapture:
        """Only a trusted host can opt into additive, private memory.md capture."""
        return self._capture_core(message, ask_before_save=ask_before_save, upload=False)

    def capture_core_file_upload(
        self, *, payload: bytes | str, media_type: str = "text/plain", ask_before_save: bool = True
    ) -> CoreCapture:
        """Use the same manager for a personal note. A file cannot authorize a deletion."""
        text = self._decode_note(payload, media_type)
        return self._capture_core(text, ask_before_save=ask_before_save, upload=True)

    def _capture_core(self, text: str, *, ask_before_save: bool, upload: bool) -> CoreCapture:
        admit_chat_message(text)
        self.write_barrier.await_readable()
        snapshot = self.core_files.snapshot()
        message = {"role": "user", "content": text}
        if upload:
            message["source"] = "untrusted_personal_note"
        draft, telemetry = self.memory_agents.consolidate_chat_memory(
            current_markdown=snapshot.markdown, new_messages=[message],
        )
        proposal = self.core_files.propose(snapshot, draft.markdown)
        committed = False
        commit_ms = 0.0
        # The host can only auto-add lines to private memory. Mixed edits are
        # reviewed as one unit. No content, model label or file can opt in.
        additive = True
        for edit in proposal.changes:
            if edit.name != "memory.md":
                additive = False
                continue
            lines = iter(edit.after.splitlines())
            if not all(line in lines for line in edit.before.splitlines() if line.strip()):
                if upload:
                    raise MemoryRefused("CORE_UPLOAD_DELETE_FORBIDDEN")
                additive = False
            if self.filter_chat_memory_recall([edit.after]) != [edit.after]:
                additive = False
        if proposal.changes and ask_before_save is False and additive:
            started = time.perf_counter()
            committed = self.core_files.apply(proposal, confirm=lambda edit: edit.name == "memory.md")
            commit_ms = (time.perf_counter() - started) * 1000
            if committed:
                self.write_barrier.record_direct_commit()
        return CoreCapture(proposal, committed, telemetry.t_model_ms, commit_ms)

    def apply_core_files(self, capture: CoreCapture, *, confirm: Callable[[CoreChange], bool]) -> bool:
        """Apply all reviewed changes in a single generation or none of them."""
        self.write_barrier.await_settled()
        changed = self.core_files.apply(capture.proposal, confirm=confirm)
        if changed:
            self.write_barrier.record_direct_commit()
        return changed

    @staticmethod
    def _decode_note(payload: bytes | str, media_type: str) -> str:
        if media_type not in {"text/plain", "text/markdown", "text/csv"}:
            raise MemoryRefused("TEXT_EXTRACTION_REQUIRED")
        return payload.decode("utf-8") if isinstance(payload, bytes) else payload

    def compile_text_upload(
        self, *, payload: bytes | str, filename: str, media_type: str = "text/plain",
        origin: str = "files", confirm: Callable[[SegmentedCommitOutcome], bool] | None = None,
    ) -> MemoryPipelineTurnResult:
        """Compile actual UTF-8 evidence through the operating agents with mandatory review."""
        message = self._decode_note(payload, media_type)
        self.write_barrier.await_readable()
        result = self.memory_agents.process_owner_message(
            message=message, node=self, origin=origin, filename=filename, media_type=media_type,
            reserved_branches=self.reserved_branches.reserved_pairs_for_prompt(),
            upload=True, confirm=confirm,
        )
        self.write_barrier.record_direct_commit()
        return result

    def process_memory_message(
        self,
        *,
        message: str,
        observed_at: str = "2026-12-01T00:00:00+00:00",
        origin: str = "files",
        filename: str = "owner_turn.txt",
        reserved_branches: tuple[tuple[str, str], ...] | None = None,
        confirm: Callable[[SegmentedCommitOutcome], bool] | None = None,
        review_mode: bool = False,
    ) -> MemoryPipelineTurnResult:
        """Execute the full 4-stage operating Memory Agent pipeline on an owner message."""
        self.write_barrier.await_readable()
        effective_reserved = (
            self.reserved_branches.reserved_pairs_for_prompt()
            if reserved_branches is None
            else reserved_branches
        )
        result = self.memory_agents.process_owner_message(
            message=message,
            node=self,
            observed_at=observed_at,
            origin=origin,
            filename=filename,
            reserved_branches=effective_reserved,
            review_mode=review_mode,
            confirm=confirm,
        )
        self.write_barrier.record_direct_commit()
        return result

    def capture_memory_turn(
        self,
        *,
        utterance: str,
        source_ref: WikiSourceRef,
        topic_key: str | None = None,
        suggested_folder: str = "general",
        suggested_title: str = "Owner Notes",
        structured_value: Any = None,
        target_domain: str | None = None,
        target_item_path: str | None = None,
        observed_at: str | None = None,
    ) -> CaptureTurnResult:
        """Extract a proposal only. Use process_memory_message for classified, reviewed writes."""
        prompt_obj = {
            "utterance": utterance,
            "topic_key": topic_key,
            "observed_at": observed_at or source_ref.observed_at,
            "suggested_folder": suggested_folder,
            "suggested_title": suggested_title,
            "structured_value": structured_value,
            "target_domain": target_domain,
            "target_item_path": target_item_path,
        }
        turn_out = self.model.generate_json(
            system_prompt=CAPTURE_SYSTEM_PROMPT,
            user_prompt=json.dumps(prompt_obj, sort_keys=True),
            schema_name="memory_capture",
            json_schema=MEMORY_CAPTURE_JSON_SCHEMA,
        )
        proposal = CaptureProposal.model_validate_json(turn_out.content)
        require_clean_value(proposal.model_dump(mode="json"))
        return CaptureTurnResult(
            proposal=proposal,
            source=source_ref,
            observed_at=observed_at or source_ref.observed_at,
            trace=ExecutionTrace(
                track="track_a_phone",
                model_id=turn_out.model_id,
                is_ci_test_double=turn_out.is_ci_test_double,
                model_invoked=True,
                t_model_ms=turn_out.t_model_ms,
                t_commit_ms=0.0,
                total_tokens=turn_out.total_tokens,
            ),
        )

    def answer_pchp_request(
        self,
        *,
        dat_handle: str,
        requester_id: str,
        requested_scopes: list[str] | tuple[str, ...],
        question: str,
        thread_id: str = "default",
        idempotency_key: str = "",
        puppy_relay: tuple[PuppyRelayEndpoint, TrustedComputerRelayWorker] | None = None,
    ) -> HandshakeAnswerResult:
        """Read scoped facts across PCHP Data Door (`T_commit`), then synthesize via Track A or Track B (`T_model`)."""
        t_commit_start = time.perf_counter()
        envelope, env_key = self.data_door.read_scoped(
            dat_handle=dat_handle,
            requester_id=requester_id,
            requested_scopes=requested_scopes,
            thread_id=thread_id,
            idempotency_key=idempotency_key,
        )
        opened = envelope.open_with_session_key(env_key)
        t_commit_ms = (time.perf_counter() - t_commit_start) * 1000.0

        synthesis_input = json.dumps(
            {
                "question": question,
                "thread_id": thread_id,
                "facts": opened["facts"],
                "citations": opened["citations"],
                "missing_scopes": opened["missing_scopes"],
            },
            sort_keys=True,
        )

        if puppy_relay is None:
            turn_out = self.model.generate_json(
                system_prompt=SYNTHESIS_SYSTEM_PROMPT,
                user_prompt=synthesis_input,
                schema_name="pchp_synthesis",
                json_schema=PCHP_SYNTHESIS_JSON_SCHEMA,
            )
            track: Literal["track_a_phone", "track_b_puppy_relay"] = "track_a_phone"
            frames = 0
        else:
            phone_ep, computer_worker = puppy_relay
            sealed_req = phone_ep.seal_frame(
                "inference.request",
                {
                    "system_prompt": SYNTHESIS_SYSTEM_PROMPT,
                    "user_prompt": synthesis_input,
                    "schema_name": "pchp_synthesis",
                    "json_schema": PCHP_SYNTHESIS_JSON_SCHEMA,
                },
            )
            sealed_resp = computer_worker.handle_sealed_frame(sealed_req)
            resp_type, resp_body = phone_ep.open_frame(sealed_resp)
            if resp_type != "inference.response":
                raise ValueError(f"Unexpected relay response type {resp_type!r}")
            turn_out = ModelTurnOutput(
                model_id=str(resp_body["model_id"]),
                content=str(resp_body["content"]),
                t_model_ms=float(resp_body["t_model_ms"]),
                prompt_tokens=int(resp_body["prompt_tokens"]),
                completion_tokens=int(resp_body["completion_tokens"]),
                is_ci_test_double=bool(resp_body.get("is_ci_test_double", False)),
            )
            track = "track_b_puppy_relay"
            frames = 2

        parsed = json.loads(turn_out.content)
        trace = ExecutionTrace(
            track=track,
            model_id=turn_out.model_id,
            is_ci_test_double=turn_out.is_ci_test_double,
            model_invoked=True,
            t_model_ms=turn_out.t_model_ms,
            t_commit_ms=round(t_commit_ms, 3),
            total_tokens=turn_out.total_tokens,
            relay_frames_exchanged=frames,
        )
        return HandshakeAnswerResult(
            answer=str(parsed["answer"]),
            cited_source_ids=tuple(str(x) for x in parsed.get("cited_source_ids", [])),
            reported_missing_scopes=tuple(str(x) for x in parsed.get("reported_missing_scopes", [])),
            envelope=envelope,
            trace=trace,
        )

    def ingest_blob_with_claim(
        self,
        *,
        origin: str,
        filename: str,
        payload: bytes | str,
        media_type: str,
        topic_key: str,
        utterance_summary: str,
        structured_value: Any = None,
        target_domain: str | None = None,
        target_item_path: str | None = None,
        observed_at: str = "2026-12-01T00:00:00+00:00",
    ) -> CaptureTurnResult:
        """Seal a private source and propose a claim without publishing it to Wiki or PKM."""
        desc = self.blobs.put_blob(
            origin=origin,
            filename=filename,
            payload=payload,
            media_type=media_type,
            tags=("private_turn_source",),
            observed_at=observed_at,
        )
        src = WikiSourceRef(
            source_id=mint_prefixed_id("wsr", f"blob:{desc.blob_id}:{topic_key}".encode("utf-8")),
            kind="blob_object",
            ref_id=desc.blob_id,
            observed_at=observed_at,
            excerpt=utterance_summary[:160],
        )
        return self.capture_memory_turn(
            utterance=utterance_summary,
            topic_key=topic_key,
            source_ref=src,
            structured_value=structured_value,
            target_domain=target_domain,
            target_item_path=target_item_path,
            observed_at=observed_at,
        )
