# SPDX-License-Identifier: Apache-2.0
"""Schema-Flexible Encrypted NoSQL PKM Document Store and `wiki_claim_projection_v1` Engine."""

from __future__ import annotations

from collections.abc import Callable
import json
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from ..pchp.scope_registry import HostWriter, MEMORY_WRITER, OWNER_WRITER, ReservedBranchRegistry
from ..custody import CustodyRefused, OwnerKeyCustody
from .cas import ABSENT, CasObjectStore, ObjectVersion
from .contracts import (
    NON_EXTERNALIZABLE_DOMAINS,
    NON_REQUESTABLE_PROJECTION_STATES,
    MemoryRefused,
    UnreadablePkmRecord,
    WikiClaim,
    WikiProjectionReceipt,
    WikiSourceRef,
    WikiTombstone,
    mint_prefixed_id,
    require_clean_value,
    validate_domain,
    validate_item_path,
)
from .review import _extract_all_tokens
from .wiki import EncryptedWikiLibrary


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class PkmDocument(BaseModel):
    """Flexible nested JSON document keyed by `(domain, item_path)` with CAS revision & provenance."""

    model_config = ConfigDict(frozen=True)

    domain: str
    item_path: str
    value: Any
    revision: int
    writer_authority: Literal["owner_direct", "specialist", "wiki_projection", "memory_agent"]
    approval_required: bool = False
    local_only: bool = False
    source_refs: tuple[WikiSourceRef, ...]
    projection_state: Literal["materialized", "private_candidate", "conflicted", "stale"] = "materialized"
    exposure_eligibility: bool = True
    conflict_flags: tuple[str, ...] = ()
    updated_at: str


class EncryptedPkmStore:
    """Encrypted local NoSQL document store supporting CAS revisions, conflict protection, and erasure."""

    def __init__(self, *, custody: OwnerKeyCustody, store: CasObjectStore,
                 registry: ReservedBranchRegistry | None = None) -> None:
        self.registry = registry or ReservedBranchRegistry()
        self.custody = custody
        self.store = store
        self._wiki: EncryptedWikiLibrary | None = None
        self.active_recipients: Callable[[str], int] | None = None
        # Only our own supersession hook can advance a reviewed generation.
        self._superseded: dict[tuple[str, str], tuple[ObjectVersion, ObjectVersion]] = {}
        self._projection_receipts: dict[str, WikiProjectionReceipt] = {}
        self._claim_to_key: dict[str, tuple[str, str, str]] = {}
        self._tombstones: dict[str, WikiTombstone] = {}
        for path in store.list_keys("pkm_tombstones/"):
            rel = path.removeprefix("pkm_tombstones/").removesuffix(".hce")
            dom, _, ipath = rel.partition("/")
            expected_id = self._doc_id(dom, ipath)
            raw, _ = store.get_with_generation(path)
            if raw is None:
                continue
            try:
                opened = custody.open_durable_record(namespace="pkm_tombstone", object_path=path, blob=raw)
            except CustodyRefused as exc:
                raise MemoryRefused(exc.code, str(exc)) from exc
            marker = WikiTombstone.model_validate_json(opened)
            if marker.target_kind != "pkm" or marker.target_id != expected_id:
                raise MemoryRefused("PKM_TOMBSTONE_MISMATCH", expected_id)
            self._tombstones[expected_id] = marker
            custody.block_erased_item(expected_id)

    def _tombstone_path(self, domain: str, item_path: str) -> str:
        return f"pkm_tombstones/{domain}/{item_path}.hce"

    def _record_tombstone(self, domain: str, item_path: str, marker: WikiTombstone) -> None:
        path = self._tombstone_path(domain, item_path)
        _, ver = self.store.get_with_generation(path)
        sealed = self.custody.seal_durable_record(
            namespace="pkm_tombstone",
            object_path=path,
            plaintext=marker.model_dump_json().encode("utf-8"),
        )
        expected = ABSENT if ver.is_absent else ver
        if self.store.put_if_generation(path, sealed, expected) is None:
            raise MemoryRefused("PKM_TOMBSTONE_CONFLICT", marker.target_id)
        self._tombstones[marker.target_id] = marker

    def is_tombstoned(self, domain: str, item_path: str) -> bool:
        return self._doc_id(domain, item_path) in self._tombstones

    def tombstones(self) -> list[WikiTombstone]:
        return list(self._tombstones.values())

    def _doc_id(self, domain: str, item_path: str) -> str:
        return f"pkm:{domain}:{item_path}"

    def _doc_path(self, domain: str, item_path: str) -> str:
        return f"pkm/{domain}/{item_path}.hce"

    def check_writable_generation(self, domain: str, item_path: str, expected: ObjectVersion) -> None:
        """Reject a changed or already erased target before creating a Wiki claim."""
        if self.get_document_with_generation(domain, item_path)[1] != expected:
            raise MemoryRefused("PKM_CAS_CONFLICT")
        try:
            self.custody.current_epoch(self._doc_id(domain, item_path))
        except CustodyRefused as exc:
            raise MemoryRefused(exc.code) from exc

    def put_document(
        self,
        *,
        domain: str,
        item_path: str,
        value: Any,
        source_refs: list[WikiSourceRef] | tuple[WikiSourceRef, ...],
        expected_revision: int | None = None,
        expected_generation: ObjectVersion | None = None,
        writer_authority: Literal["owner_direct", "specialist", "wiki_projection"] = "owner_direct",
        writer: HostWriter = OWNER_WRITER,
        local_only: bool = False,
        projection_state: Literal["materialized", "private_candidate", "conflicted", "stale"] = "materialized",
        exposure_eligibility: bool = True,
        conflict_flags: tuple[str, ...] = (),
        updated_at: str | None = None,
    ) -> PkmDocument:
        """Write or CAS-update a nested JSON record at `(domain, item_path)`."""
        domain = validate_domain(domain, allow_internal=(writer_authority != "wiki_projection"))
        item_path = validate_item_path(item_path)
        if writer_authority == "wiki_projection":
            writer = MEMORY_WRITER
        spec = self.registry.require_write(domain, item_path, writer)
        if not source_refs:
            raise MemoryRefused("PKM_SOURCE_REQUIRED", f"{domain}.{item_path} requires provenance")

        require_clean_value(value)
        require_clean_value([s.model_dump(mode="json") for s in source_refs])
        current, generation = self.get_document_with_generation(domain, item_path)
        if expected_generation is not None and generation != expected_generation:
            raise MemoryRefused("PKM_CAS_CONFLICT")
        if spec.writer_class == "memory_agent" and current and current.writer_authority == "specialist":
            raise MemoryRefused("PKM_SPECIALIST_CONFLICT")
        if expected_revision is not None:
            actual_rev = 0 if current is None else current.revision
            if actual_rev != expected_revision:
                raise MemoryRefused(
                    "PKM_CAS_REVISION_MISMATCH",
                    f"Expected revision {expected_revision}, got {actual_rev} for {domain}.{item_path}",
                )

        next_rev = 1 if current is None else current.revision + 1
        # A stale transition must not discard a previous approval requirement.
        local_only = local_only or domain in NON_EXTERNALIZABLE_DOMAINS or bool(current and current.local_only)
        pending = projection_state == "private_candidate" or bool(
            current and (current.approval_required or current.projection_state == "private_candidate")
        )
        if local_only or pending:
            projection_state = "private_candidate"
        authority = writer_authority
        if writer_authority != "wiki_projection" and writer != OWNER_WRITER:
            authority = "memory_agent" if spec.writer_class == "memory_agent" else "specialist"
        doc = PkmDocument(
            domain=domain,
            item_path=item_path,
            value=value,
            revision=next_rev,
            writer_authority=authority,
            approval_required=pending or local_only,
            local_only=local_only,
            source_refs=tuple(source_refs),
            projection_state=projection_state,
            exposure_eligibility=bool(
                exposure_eligibility and projection_state not in NON_REQUESTABLE_PROJECTION_STATES
            ),
            conflict_flags=conflict_flags,
            updated_at=updated_at or _utc_now_iso(),
        )
        self._save_raw_doc(doc, expected=generation, writer=writer)
        self._superseded.pop((domain, item_path), None)
        return doc

    def _save_raw_doc(
        self, doc: PkmDocument, *, expected: ObjectVersion, writer: HostWriter = MEMORY_WRITER,
    ) -> ObjectVersion:
        self.registry.require_write(doc.domain, doc.item_path, writer)
        if doc.exposure_eligibility and (doc.local_only or doc.approval_required
                                         or doc.domain in NON_EXTERNALIZABLE_DOMAINS):
            raise MemoryRefused("PKM_PRIVATE_DOCUMENT")
        path = self._doc_path(doc.domain, doc.item_path)
        item_id = self._doc_id(doc.domain, doc.item_path)
        sealed = self.custody.seal(
            namespace="pkm",
            item_id=item_id,
            object_path=path,
            plaintext=doc.model_dump_json().encode("utf-8"),
        )
        saved = self.store.put_if_generation(path, sealed, expected)
        if saved is None:
            raise MemoryRefused("PKM_CAS_CONFLICT", f"{doc.domain}.{doc.item_path}")
        return saved

    def get_document_optional(self, domain: str, item_path: str) -> PkmDocument | None:
        return self.get_document_with_generation(domain, item_path)[0]

    def get_document_with_generation(
        self, domain: str, item_path: str,
    ) -> tuple[PkmDocument | None, ObjectVersion]:
        """Bind writes and Door retries to the exact object version read."""
        domain = validate_domain(domain, allow_internal=True)
        item_path = validate_item_path(item_path)
        path = self._doc_path(domain, item_path)
        item_id = self._doc_id(domain, item_path)
        try:
            sealed, ver = self.store.get_with_generation(path)
            if sealed is None or ver.is_absent:
                return None, ver
            opened = self.custody.open(
                namespace="pkm",
                item_id=item_id,
                object_path=path,
                blob=sealed,
            )
            doc = PkmDocument.model_validate_json(opened)
            if (doc.domain, doc.item_path) != (domain, item_path):
                raise UnreadablePkmRecord("PKM_IDENTITY_MISMATCH")
        except CustodyRefused as exc:
            raise UnreadablePkmRecord(exc.code) from exc
        except (OSError, ValueError) as exc:
            raise UnreadablePkmRecord("PKM_UNREADABLE") from exc
        if domain in NON_EXTERNALIZABLE_DOMAINS and doc.exposure_eligibility:
            doc = doc.model_copy(update={"exposure_eligibility": False, "local_only": True})
        return doc, ver

    def list_documents(self, *, domain: str | None = None, eligible_only: bool = False) -> list[PkmDocument]:
        docs, _ = self.scan_documents(domain=domain, eligible_only=eligible_only)
        return docs

    def recall_current(self, query: str = "") -> list[PkmDocument]:
        """Find current facts for the owner, private ones included. The caller proves authority."""
        wanted = _extract_all_tokens(query)
        ranked: list[tuple[int, PkmDocument]] = []
        for doc in self.list_documents():
            # Private facts are current. Stale, conflicted and unapproved ones are not.
            if doc.projection_state != "materialized" and not (
                doc.local_only and doc.projection_state == "private_candidate"
            ):
                continue
            # The owner may ask in the words they used, which the record need not repeat.
            said = " ".join(source.excerpt for source in doc.source_refs)
            held = _extract_all_tokens(
                f"{doc.domain} {doc.item_path} {json.dumps(doc.value, ensure_ascii=False)} {said}"
            )
            overlap = len(wanted & held)
            if overlap or not query.strip():
                ranked.append((overlap, doc))
        ranked.sort(key=lambda pair: pair[0], reverse=True)
        return [doc for _, doc in ranked]

    def scan_documents(
        self, *, domain: str | None = None, eligible_only: bool = False,
    ) -> tuple[list[PkmDocument], int]:
        """Keep strict point reads, isolating bad records only during enumeration."""
        unreadable = 0
        prefix = f"pkm/{domain}/" if domain else "pkm/"
        docs: list[PkmDocument] = []
        for key in self.store.list_keys(prefix):
            rel = key.removeprefix("pkm/").removesuffix(".hce")
            dom, _, ipath = rel.partition("/")
            try:
                doc = self.get_document_optional(dom, ipath)
            except MemoryRefused:
                doc = None
            if doc is None:
                unreadable += 1
                continue
            if eligible_only and not doc.exposure_eligibility:
                continue
            docs.append(doc)
        return sorted(docs, key=lambda d: (d.domain, d.item_path)), unreadable

    def forget_document(
        self, domain: str, item_path: str, *, writer: HostWriter = OWNER_WRITER,
        expected_generation: ObjectVersion | None = None,
    ) -> int:
        domain = validate_domain(domain, allow_internal=True)
        item_path = validate_item_path(item_path)
        spec = self.registry.require_write(domain, item_path, writer)
        if self.active_recipients and self.active_recipients(domain):
            raise MemoryRefused("PKM_GRANT_PINNED")
        path = self._doc_path(domain, item_path)
        # Explicit owner cleanup needs the exact key and generation, never plaintext.
        if spec.writer_class == "memory_agent":
            current, generation = self.get_document_with_generation(domain, item_path)
            if current and current.writer_authority == "specialist":
                raise MemoryRefused("PKM_SPECIALIST_CONFLICT")
        else:
            _, generation = self.store.get_with_generation(path)
        if expected_generation is not None and generation != expected_generation:
            raise MemoryRefused("PKM_CAS_CONFLICT")
        if generation.is_absent:
            return 0
        if not self.store.delete(path, expected=generation):
            raise MemoryRefused("PKM_CAS_CONFLICT")
        self._superseded.pop((domain, item_path), None)
        doc_id = self._doc_id(domain, item_path)
        shredded = self.custody.destroy_item_key(doc_id)
        ts = _utc_now_iso()
        marker = WikiTombstone(
            tombstone_id=mint_prefixed_id("wtb", f"pkm:{doc_id}:{ts}".encode("utf-8")),
            target_kind="pkm",
            target_id=doc_id,
            reason="owner_forget",
            erased_at=ts,
            shredded_key_slots=shredded,
        )
        self._record_tombstone(domain, item_path, marker)
        return shredded

    def downgrade_to_private(
        self,
        domain: str,
        item_path: str,
        *,
        fallback_value: Any = None,
        fallback_sources: tuple[WikiSourceRef, ...] = (),
        reason: str = "reclassified_private",
        writer: HostWriter = OWNER_WRITER,
    ) -> PkmDocument:
        """Atomically fence an existing or misclassified PKM leaf as local-only private."""
        domain = validate_domain(domain, allow_internal=True)
        item_path = validate_item_path(item_path)
        self.registry.require_write(domain, item_path, writer)
        if self.active_recipients and self.active_recipients(domain):
            raise MemoryRefused("PKM_GRANT_PINNED")
        doc, generation = self.get_document_with_generation(domain, item_path)
        if doc is None:
            if fallback_value is None or not fallback_sources:
                raise MemoryRefused("PKM_DOCUMENT_NOT_FOUND", f"{domain}.{item_path}")
            return self.put_document(
                domain=domain,
                item_path=item_path,
                value=fallback_value,
                source_refs=fallback_sources,
                expected_generation=generation,
                writer_authority="owner_direct",
                writer=writer,
                local_only=True,
                projection_state="private_candidate",
                exposure_eligibility=False,
                conflict_flags=(reason,),
            )
        if doc.writer_authority == "specialist":
            raise MemoryRefused("PKM_SPECIALIST_CONFLICT")
        updated = doc.model_copy(
            update={
                "revision": doc.revision + 1,
                "writer_authority": "owner_direct",
                "approval_required": True,
                "local_only": True,
                "projection_state": "private_candidate",
                "exposure_eligibility": False,
                "conflict_flags": tuple(sorted(set(doc.conflict_flags) | {reason})),
                "updated_at": _utc_now_iso(),
            }
        )
        self._save_raw_doc(updated, expected=generation, writer=writer)
        self._superseded.pop((domain, item_path), None)
        for receipt_id, receipt in self._projection_receipts.items():
            if receipt.domain == domain and receipt.item_path == item_path:
                self._projection_receipts[receipt_id] = receipt.model_copy(
                    update={
                        "state": "private_candidate",
                        "document_revision": updated.revision,
                        "exposure_eligibility": False,
                        "conflict_reason": reason,
                    }
                )
        return updated

    def attach_wiki_invalidation(self, wiki: EncryptedWikiLibrary) -> None:
        """Bind automatic staleness propagation when Wiki claims are superseded, retracted, or forgotten."""
        self._wiki = wiki
        # The final, store-created reference is the durable reverse link.
        for doc in self.list_documents():
            if doc.writer_authority == "wiki_projection" and doc.source_refs:
                source = doc.source_refs[-1]
                if source.kind == "pkm_record":
                    self._claim_to_key[source.ref_id] = ("", doc.domain, doc.item_path)
        wiki.register_invalidation_hook(self._handle_claim_invalidated)

    def _handle_claim_invalidated(
        self, *, page_id: str, claim_id: str, page_revision: int, reason: str
    ) -> None:
        tracked = self._claim_to_key.get(claim_id)
        if tracked is None:
            return
        receipt_id, domain, item_path = tracked
        prior_receipt = self._projection_receipts.get(receipt_id)
        if prior_receipt is not None and page_revision >= prior_receipt.page_revision:
            self._projection_receipts[receipt_id] = prior_receipt.model_copy(
                update={
                    "page_revision": page_revision,
                    "state": "stale",
                    "exposure_eligibility": False,
                    "conflict_reason": reason,
                }
            )
        try:
            doc, generation = self.get_document_with_generation(domain, item_path)
        except UnreadablePkmRecord:
            return  # Strict reads already refuse it. Lint retains the fault.
        # Only mark the live PKM document stale if it is still backed by this invalidated claim!
        if doc is not None and doc.writer_authority == "wiki_projection":
            still_backed_by_claim = any(s.ref_id == claim_id for s in doc.source_refs)
            if still_backed_by_claim and doc.projection_state != "stale":
                stale_doc = doc.model_copy(
                    update={
                        "revision": doc.revision + 1,
                        "projection_state": "stale",
                        "approval_required": doc.approval_required or doc.projection_state == "private_candidate",
                        "exposure_eligibility": False,
                        "conflict_flags": tuple(set(doc.conflict_flags) | {f"stale:{reason}"}),
                        "updated_at": _utc_now_iso(),
                    }
                )
                saved = self._save_raw_doc(stale_doc, expected=generation)
                if reason == "superseded":
                    self._superseded[(domain, item_path)] = (generation, saved)

    def project_wiki_claim(
        self,
        *,
        page_id: str,
        page_revision: int,
        claim: WikiClaim,
        active_recipient_count: int = 0,
        force_private: bool = False,
        expected_generation: ObjectVersion | None = None,
    ) -> WikiProjectionReceipt:
        """Project an active Wiki claim into PKM following `wiki_claim_projection_v1` invariants."""
        if claim.status != "active" or not claim.sources:
            raise MemoryRefused("WIKI_PROJECTION_INELIGIBLE", claim.claim_id)
        if not claim.target_domain or not claim.target_item_path:
            raise MemoryRefused("WIKI_PROJECTION_MISSING_TARGET", claim.claim_id)

        if self._wiki is not None:
            page = self._wiki.get_page_optional(page_id)
            if page is None or claim not in page.claims:
                raise MemoryRefused("WIKI_PROJECTION_INELIGIBLE", claim.claim_id)
        domain = validate_domain(claim.target_domain, allow_internal=False)
        item_path = validate_item_path(claim.target_item_path)
        self.registry.require_write(domain, item_path, MEMORY_WRITER)
        existing, generation = self.get_document_with_generation(domain, item_path)
        if expected_generation is not None and generation != expected_generation:
            if self._superseded.get((domain, item_path)) != (expected_generation, generation):
                raise MemoryRefused("PKM_CAS_CONFLICT")
        revision = existing.revision + 1 if existing else 1
        receipt_id = mint_prefixed_id("wpr", f"{page_id}:{claim.claim_id}:{domain}:{item_path}:{revision}".encode())
        proposed_val = claim.structured_value if claim.structured_value is not None else claim.statement

        # Invariant 1: Never overwrite authoritative `specialist` records; mark projection conflicted.
        if existing is not None and existing.writer_authority == "specialist":
            receipt = WikiProjectionReceipt(
                receipt_id=receipt_id,
                claim_id=claim.claim_id,
                page_id=page_id,
                page_revision=page_revision,
                domain=domain,
                item_path=item_path,
                state="conflicted",
                exposure_eligibility=False,
                conflict_reason="specialist_disagreement",
            )
            self._projection_receipts[receipt_id] = receipt
            return receipt

        # Invariant 2: Anti-broadening fence + explicit sensitivity isolation (`force_private`).
        private = force_private or active_recipient_count > 0 or bool(
            self.active_recipients and self.active_recipients(domain)
        )
        proj_source = WikiSourceRef(
            source_id=mint_prefixed_id("wsr", f"proj:{claim.claim_id}".encode("utf-8")),
            kind="pkm_record",
            ref_id=claim.claim_id,
            observed_at=claim.observed_at,
            excerpt=claim.statement[:160],
        )
        doc = self.put_document(
            domain=domain,
            item_path=item_path,
            value=proposed_val,
            source_refs=(*claim.sources, proj_source),
            writer_authority="wiki_projection",
            expected_revision=revision - 1,
            expected_generation=generation,
            projection_state="private_candidate" if private else "materialized",
            local_only=force_private,
            updated_at=claim.observed_at,
        )
        receipt = WikiProjectionReceipt(
            receipt_id=receipt_id,
            claim_id=claim.claim_id,
            page_id=page_id,
            page_revision=page_revision,
            domain=domain,
            item_path=item_path,
            state=doc.projection_state,
            document_revision=doc.revision,
            exposure_eligibility=doc.exposure_eligibility,
        )
        self._projection_receipts[receipt_id] = receipt
        self._claim_to_key[claim.claim_id] = (receipt_id, domain, item_path)
        return receipt

    def confirm_private_candidate(self, receipt_id: str) -> WikiProjectionReceipt:
        """Explicit owner confirmation promoting a `private_candidate` leaf to `materialized`."""
        receipt = self._projection_receipts.get(receipt_id)
        if receipt is None or receipt.state != "private_candidate":
            raise MemoryRefused("PKM_CANDIDATE_NOT_FOUND", receipt_id)
        doc, generation = self.get_document_with_generation(receipt.domain, receipt.item_path)
        if doc is None:
            raise MemoryRefused("PKM_DOCUMENT_NOT_FOUND", f"{receipt.domain}.{receipt.item_path}")
        if (doc.revision != receipt.document_revision or doc.projection_state != "private_candidate"
                or doc.local_only or doc.domain in NON_EXTERNALIZABLE_DOMAINS
                or doc.writer_authority != "wiki_projection" or doc.source_refs[-1].ref_id != receipt.claim_id):
            raise MemoryRefused("PKM_CANDIDATE_CHANGED_OR_PRIVATE")
        self._save_raw_doc(
            doc.model_copy(
                update={
                    "revision": doc.revision + 1,
                    "projection_state": "materialized",
                    "approval_required": False,
                    "exposure_eligibility": True,
                    "updated_at": _utc_now_iso(),
                }
            ),
            expected=generation,
        )
        updated = receipt.model_copy(update={
            "state": "materialized", "exposure_eligibility": True, "document_revision": doc.revision + 1,
        })
        self._projection_receipts[receipt_id] = updated
        return updated

    def projection_receipts(self) -> list[WikiProjectionReceipt]:
        return list(self._projection_receipts.values())
