# SPDX-License-Identifier: Apache-2.0
"""Schema-Flexible Encrypted NoSQL PKM Document Store and `wiki_claim_projection_v1` Engine."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from ..custody import CustodyRefused, OwnerKeyCustody
from .cas import ABSENT, CasObjectStore
from .contracts import (
    NON_REQUESTABLE_PROJECTION_STATES,
    MemoryRefused,
    WikiClaim,
    WikiProjectionReceipt,
    WikiSourceRef,
    mint_prefixed_id,
    strip_secret_spans,
    validate_domain,
    validate_item_path,
)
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
    writer_authority: Literal["owner_direct", "specialist", "wiki_projection"]
    source_refs: tuple[WikiSourceRef, ...]
    projection_state: Literal["materialized", "private_candidate", "conflicted", "stale"] = "materialized"
    exposure_eligibility: bool = True
    conflict_flags: tuple[str, ...] = ()
    updated_at: str


class EncryptedPkmStore:
    """Encrypted local NoSQL document store supporting CAS revisions, conflict protection, and erasure."""

    def __init__(self, *, custody: OwnerKeyCustody, store: CasObjectStore) -> None:
        self.custody = custody
        self.store = store
        self._projection_receipts: dict[str, WikiProjectionReceipt] = {}
        self._claim_to_key: dict[str, tuple[str, str, str]] = {}

    def _doc_id(self, domain: str, item_path: str) -> str:
        return f"pkm:{domain}:{item_path}"

    def _doc_path(self, domain: str, item_path: str) -> str:
        return f"pkm/{domain}/{item_path}.hce"

    def put_document(
        self,
        *,
        domain: str,
        item_path: str,
        value: Any,
        source_refs: list[WikiSourceRef] | tuple[WikiSourceRef, ...],
        expected_revision: int | None = None,
        writer_authority: Literal["owner_direct", "specialist", "wiki_projection"] = "owner_direct",
        projection_state: Literal["materialized", "private_candidate", "conflicted", "stale"] = "materialized",
        exposure_eligibility: bool = True,
        conflict_flags: tuple[str, ...] = (),
        updated_at: str | None = None,
    ) -> PkmDocument:
        """Write or CAS-update a nested JSON record at `(domain, item_path)`."""
        domain = validate_domain(domain, allow_internal=(writer_authority != "wiki_projection"))
        item_path = validate_item_path(item_path)
        if not source_refs:
            raise MemoryRefused("PKM_SOURCE_REQUIRED", f"{domain}.{item_path} requires provenance")

        if isinstance(value, str):
            _, hits = strip_secret_spans(value)
            if hits > 0:
                raise MemoryRefused("PKM_SECRET_REJECTED", "Credential pattern refused in PKM document")

        current = self.get_document_optional(domain, item_path)
        if expected_revision is not None:
            actual_rev = 0 if current is None else current.revision
            if actual_rev != expected_revision:
                raise MemoryRefused(
                    "PKM_CAS_REVISION_MISMATCH",
                    f"Expected revision {expected_revision}, got {actual_rev} for {domain}.{item_path}",
                )

        next_rev = 1 if current is None else current.revision + 1
        doc = PkmDocument(
            domain=domain,
            item_path=item_path,
            value=value,
            revision=next_rev,
            writer_authority=writer_authority,
            source_refs=tuple(source_refs),
            projection_state=projection_state,
            exposure_eligibility=bool(
                exposure_eligibility and projection_state not in NON_REQUESTABLE_PROJECTION_STATES
            ),
            conflict_flags=conflict_flags,
            updated_at=updated_at or _utc_now_iso(),
        )
        self._save_raw_doc(doc)
        return doc

    def _save_raw_doc(self, doc: PkmDocument) -> None:
        path = self._doc_path(doc.domain, doc.item_path)
        item_id = self._doc_id(doc.domain, doc.item_path)
        _, ver = self.store.get_with_generation(path)
        sealed = self.custody.seal(
            namespace="pkm",
            item_id=item_id,
            object_path=path,
            plaintext=doc.model_dump_json().encode("utf-8"),
        )
        expected = ABSENT if ver.is_absent else ver
        if self.store.put_if_generation(path, sealed, expected) is None:
            raise MemoryRefused("PKM_CAS_CONFLICT", f"{doc.domain}.{doc.item_path}")

    def get_document_optional(self, domain: str, item_path: str) -> PkmDocument | None:
        domain = validate_domain(domain, allow_internal=True)
        item_path = validate_item_path(item_path)
        path = self._doc_path(domain, item_path)
        item_id = self._doc_id(domain, item_path)
        sealed, ver = self.store.get_with_generation(path)
        if sealed is None or ver.is_absent:
            return None
        try:
            opened = self.custody.open(
                namespace="pkm",
                item_id=item_id,
                object_path=path,
                blob=sealed,
            )
        except CustodyRefused as exc:
            raise MemoryRefused(exc.code, str(exc)) from exc
        return PkmDocument.model_validate_json(opened)

    def list_documents(self, *, domain: str | None = None, eligible_only: bool = False) -> list[PkmDocument]:
        prefix = f"pkm/{domain}/" if domain else "pkm/"
        docs: list[PkmDocument] = []
        for key in self.store.list_keys(prefix):
            rel = key.removeprefix("pkm/").removesuffix(".hce")
            dom, _, ipath = rel.partition("/")
            try:
                doc = self.get_document_optional(dom, ipath)
            except MemoryRefused:
                continue
            if doc is None:
                continue
            if eligible_only and not doc.exposure_eligibility:
                continue
            docs.append(doc)
        return sorted(docs, key=lambda d: (d.domain, d.item_path))

    def forget_document(self, domain: str, item_path: str) -> int:
        domain = validate_domain(domain, allow_internal=True)
        item_path = validate_item_path(item_path)
        shredded = self.custody.destroy_item_key(self._doc_id(domain, item_path))
        self.store.delete(self._doc_path(domain, item_path))
        return shredded

    def attach_wiki_invalidation(self, wiki: EncryptedWikiLibrary) -> None:
        """Bind automatic staleness propagation when Wiki claims are superseded, retracted, or forgotten."""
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
        doc = self.get_document_optional(domain, item_path)
        # Only mark the live PKM document stale if it is still backed by this invalidated claim!
        if doc is not None and doc.writer_authority == "wiki_projection":
            still_backed_by_claim = any(s.ref_id == claim_id for s in doc.source_refs)
            if still_backed_by_claim:
                stale_doc = doc.model_copy(
                    update={
                        "revision": doc.revision + 1,
                        "projection_state": "stale",
                        "exposure_eligibility": False,
                        "conflict_flags": tuple(set(doc.conflict_flags) | {f"stale:{reason}"}),
                        "updated_at": _utc_now_iso(),
                    }
                )
                self._save_raw_doc(stale_doc)

    def project_wiki_claim(
        self,
        *,
        page_id: str,
        page_revision: int,
        claim: WikiClaim,
        active_recipient_count: int = 0,
        force_private: bool = False,
    ) -> WikiProjectionReceipt:
        """Project an active Wiki claim into PKM following `wiki_claim_projection_v1` invariants."""
        if claim.status != "active" or not claim.sources:
            raise MemoryRefused("WIKI_PROJECTION_INELIGIBLE", claim.claim_id)
        if not claim.target_domain or not claim.target_item_path:
            raise MemoryRefused("WIKI_PROJECTION_MISSING_TARGET", claim.claim_id)

        domain = validate_domain(claim.target_domain, allow_internal=False)
        item_path = validate_item_path(claim.target_item_path)
        receipt_id = mint_prefixed_id("wpr", f"{page_id}:{claim.claim_id}:{domain}:{item_path}".encode("utf-8"))

        existing = self.get_document_optional(domain, item_path)
        proposed_val = claim.structured_value if claim.structured_value is not None else claim.statement

        # Invariant 1: Never overwrite authoritative `specialist` records; mark projection conflicted.
        if existing is not None and existing.writer_authority == "specialist" and existing.value != proposed_val:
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
        is_new_leaf = existing is None
        if force_private or (is_new_leaf and active_recipient_count > 0):
            state: Literal["materialized", "private_candidate"] = "private_candidate"
            eligible = False
        else:
            state = "materialized"
            eligible = True

        proj_source = WikiSourceRef(
            source_id=mint_prefixed_id("wsr", f"proj:{claim.claim_id}".encode("utf-8")),
            kind="pkm_record",
            ref_id=claim.claim_id,
            observed_at=claim.observed_at,
            excerpt=claim.statement[:160],
        )
        self.put_document(
            domain=domain,
            item_path=item_path,
            value=proposed_val,
            source_refs=(*claim.sources, proj_source),
            writer_authority="wiki_projection",
            projection_state=state,
            exposure_eligibility=eligible,
            updated_at=claim.observed_at,
        )
        receipt = WikiProjectionReceipt(
            receipt_id=receipt_id,
            claim_id=claim.claim_id,
            page_id=page_id,
            page_revision=page_revision,
            domain=domain,
            item_path=item_path,
            state=state,
            exposure_eligibility=eligible,
        )
        self._projection_receipts[receipt_id] = receipt
        self._claim_to_key[claim.claim_id] = (receipt_id, domain, item_path)
        return receipt

    def confirm_private_candidate(self, receipt_id: str) -> WikiProjectionReceipt:
        """Explicit owner confirmation promoting a `private_candidate` leaf to `materialized`."""
        receipt = self._projection_receipts.get(receipt_id)
        if receipt is None or receipt.state != "private_candidate":
            raise MemoryRefused("PKM_CANDIDATE_NOT_FOUND", receipt_id)
        doc = self.get_document_optional(receipt.domain, receipt.item_path)
        if doc is None:
            raise MemoryRefused("PKM_DOCUMENT_NOT_FOUND", f"{receipt.domain}.{receipt.item_path}")
        self._save_raw_doc(
            doc.model_copy(
                update={
                    "revision": doc.revision + 1,
                    "projection_state": "materialized",
                    "exposure_eligibility": True,
                    "updated_at": _utc_now_iso(),
                }
            )
        )
        updated = receipt.model_copy(update={"state": "materialized", "exposure_eligibility": True})
        self._projection_receipts[receipt_id] = updated
        return updated

    def projection_receipts(self) -> list[WikiProjectionReceipt]:
        return list(self._projection_receipts.values())
