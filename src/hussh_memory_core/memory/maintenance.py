# SPDX-License-Identifier: Apache-2.0
"""Continuous Wiki & Memory Maintenance Runner: deduplication, 5-outcome forget propagation, and lint."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict

from .blobs import EncryptedBlobStore
from .cas import CasObjectStore
from .contracts import WIKI_HOT_MAX_CHARS
from .pkm import EncryptedPkmStore
from .wiki import EncryptedWikiLibrary

ForgetOutcomeCode = Literal[
    "shredded_blob",
    "tombstoned_claim",
    "stale_pkm_projection",
    "grant_pinned_protected",
    "not_found",
]


def normalize_statement_fingerprint(statement: str) -> str:
    """Normalize punctuation and spacing to detect duplicate active Wiki claims."""
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9\s]+", " ", statement.lower())).strip()


class ForgetPropagationResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    target_id: str
    outcomes: tuple[ForgetOutcomeCode, ...]
    shredded_key_slots: int = 0
    invalidated_pkm_docs: int = 0
    grant_pinned: bool = False


class MaintenanceReport(BaseModel):
    model_config = ConfigDict(frozen=True)

    healthy: bool
    encrypted_objects_checked: int
    all_objects_hce1: bool
    hot_digest_chars: int
    hot_digest_within_cap: bool
    duplicate_claims_found: int
    active_claims_count: int
    pkm_documents_count: int
    stale_pkm_documents_count: int
    private_candidate_pkm_count: int
    issues: tuple[str, ...] = ()


class WikiMaintenanceRunner:
    """Maintains encrypted memory hygiene: lint, deduplication checks, and 5-outcome forget propagation."""

    def __init__(
        self,
        *,
        store: CasObjectStore,
        blobs: EncryptedBlobStore,
        wiki: EncryptedWikiLibrary,
        pkm: EncryptedPkmStore,
    ) -> None:
        self.store = store
        self.blobs = blobs
        self.wiki = wiki
        self.pkm = pkm

    def run_maintenance_lint(self) -> MaintenanceReport:
        """Audit ciphertext integrity, `hot.md` budget, duplicate active claims, and PKM states."""
        keys = self.store.list_keys()
        non_hce1 = [k for k in keys if not (self.store.raw_bytes_for_audit(k) or b"").startswith(b"HCE1")]
        hot = self.wiki.hot_digest()
        hot_ok = len(hot) <= WIKI_HOT_MAX_CHARS

        seen_fps: dict[str, str] = {}
        duplicates = 0
        active_claims = 0
        for page in self.wiki.list_pages():
            for claim in page.claims:
                if claim.status != "active":
                    continue
                active_claims += 1
                fp = normalize_statement_fingerprint(claim.statement)
                if fp in seen_fps:
                    duplicates += 1
                else:
                    seen_fps[fp] = claim.claim_id

        docs = self.pkm.list_documents()
        stale_docs = sum(1 for d in docs if d.projection_state == "stale")
        private_docs = sum(1 for d in docs if d.projection_state == "private_candidate")

        issues: list[str] = []
        if non_hce1:
            issues.append(f"non_hce1_objects:{len(non_hce1)}")
        if not hot_ok:
            issues.append(f"hot_digest_exceeds_cap:{len(hot)}>{WIKI_HOT_MAX_CHARS}")
        if duplicates > 0:
            issues.append(f"duplicate_active_claims:{duplicates}")

        return MaintenanceReport(
            healthy=len(issues) == 0,
            encrypted_objects_checked=len(keys),
            all_objects_hce1=len(non_hce1) == 0,
            hot_digest_chars=len(hot),
            hot_digest_within_cap=hot_ok,
            duplicate_claims_found=duplicates,
            active_claims_count=active_claims,
            pkm_documents_count=len(docs),
            stale_pkm_documents_count=stale_docs,
            private_candidate_pkm_count=private_docs,
            issues=tuple(issues),
        )

    def propagate_forget(
        self,
        *,
        blob_id: str | None = None,
        page_id: str | None = None,
        claim_id: str | None = None,
        pinned_domains: frozenset[str] = frozenset(),
        force_unpin: bool = False,
    ) -> ForgetPropagationResult:
        """Execute 5-outcome cryptographic forget propagation respecting active grant pinning."""
        outcomes: list[ForgetOutcomeCode] = []
        shredded = 0
        invalidated = 0
        target = claim_id or blob_id or page_id or ""

        if blob_id:
            existing_blobs = {b.blob_id for b in self.blobs.list_blobs()}
            if blob_id in existing_blobs:
                tb = self.blobs.forget_blob(blob_id)
                shredded += tb.shredded_key_slots
                outcomes.append("shredded_blob")

        if page_id and claim_id:
            page = self.wiki.get_page(page_id)
            matching = [c for c in page.claims if c.claim_id == claim_id]
            if matching:
                claim = matching[0]
                dom = (claim.target_domain or "").strip().lower()
                if dom and dom in pinned_domains and not force_unpin:
                    outcomes.append("grant_pinned_protected")
                    return ForgetPropagationResult(
                        target_id=target,
                        outcomes=tuple(outcomes),
                        shredded_key_slots=shredded,
                        invalidated_pkm_docs=0,
                        grant_pinned=True,
                    )
                before_stale = sum(1 for d in self.pkm.list_documents() if d.projection_state == "stale")
                self.wiki.retract_claim(page_id=page_id, claim_id=claim_id)
                outcomes.append("tombstoned_claim")
                after_stale = sum(1 for d in self.pkm.list_documents() if d.projection_state == "stale")
                if after_stale > before_stale:
                    invalidated = after_stale - before_stale
                    outcomes.append("stale_pkm_projection")

        if not outcomes:
            outcomes.append("not_found")

        return ForgetPropagationResult(
            target_id=target,
            outcomes=tuple(outcomes),
            shredded_key_slots=shredded,
            invalidated_pkm_docs=invalidated,
            grant_pinned=False,
        )
