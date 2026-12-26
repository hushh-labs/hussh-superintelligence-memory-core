# SPDX-License-Identifier: Apache-2.0
"""Encrypted Personal Wiki Library and Autowriter compiling cited claims into Wiki Blobs."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict

from ..pchp.scope_registry import MEMORY_WRITER, ReservedBranchRegistry
from ..custody import CustodyRefused, OwnerKeyCustody
from .blobs import EncryptedBlobStore
from .cas import ABSENT, CasObjectStore
from .contracts import (
    MAX_CLAIM_CHARS,
    WIKI_HOT_MAX_CHARS,
    WIKI_RETRIEVED_MAX_CHARS,
    MemoryRefused,
    WikiClaim,
    WikiSourceRef,
    WikiTombstone,
    mint_prefixed_id,
    require_clean_value,
    strip_secret_spans,
    validate_claim_id,
    validate_domain,
    validate_item_path,
    validate_page_id,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _tokenize(text: str) -> set[str]:
    tokens = {tok for tok in re.findall(r"[a-z0-9]{2,}", text.lower())}
    tokens.update(tok for tok in re.findall(r"[a-z0-9_]{2,}", text.lower()))
    return tokens


def describe_value(value: Any) -> str:
    """Write a saved record as plain text, using only what the record holds."""
    if isinstance(value, dict):
        return ", ".join(f"{str(key).replace('_', ' ')}: {describe_value(item)}" for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return "; ".join(describe_value(item) for item in value)
    return str(value)


def _restate(claim: WikiClaim) -> WikiClaim:
    """Describe a fact from its own record once a neighbour is forgotten.

    The owner's sentence was written while the forgotten item still existed, so it can
    count it, rank against it or name it. The original stays readable through its source.
    """
    if claim.structured_value in (None, "", {}, []):
        return claim
    statement = describe_value(claim.structured_value)
    if not statement.strip() or len(statement) > MAX_CLAIM_CHARS:
        return claim
    sources = tuple(source.model_copy(update={"excerpt": ""}) for source in claim.sources)
    return claim.model_copy(update={"statement": statement, "sources": sources})


class WikiPageRevision(BaseModel):
    """Immutable versioned Personal Wiki page whose rendered Markdown also lives in `EncryptedBlobStore`."""

    model_config = ConfigDict(frozen=True)

    page_id: str
    title: str
    folder: str
    revision: int
    tldr: str
    claims: tuple[WikiClaim, ...]
    compiled_blob_id: str
    updated_at: str


def render_wiki_page_markdown(
    *,
    page_id: str,
    title: str,
    folder: str,
    revision: int,
    tldr: str,
    claims: tuple[WikiClaim, ...],
) -> str:
    """Compile a canonical Personal Wiki `.md` page for unified storage inside the Blob Object Store."""
    lines = [
        f"# {title}",
        "",
        f"- Page ID: `{page_id}`",
        f"- Folder: `{folder}`",
        f"- Revision: `{revision}`",
        "",
        "## TL;DR",
        tldr.strip(),
        "",
        "## Claims",
    ]
    for claim in claims:
        if claim.status == "retracted":
            continue
        badge = claim.status.upper()
        sup = f" (superseded by `{claim.superseded_by}`)" if claim.superseded_by else ""
        src_ids = ", ".join(s.source_id for s in claim.sources)
        lines.append(f"- [{badge}] `{claim.claim_id}` ({claim.topic_key}): {claim.statement}{sup} [sources: {src_ids}]")
    return "\n".join(lines) + "\n"


class EncryptedWikiLibrary:
    """Encrypted Personal Wiki with CAS page heads, supersession lineage, tombstones, and `hot.md` digest."""

    def __init__(
        self,
        *,
        custody: OwnerKeyCustody,
        store: CasObjectStore,
        blob_store: EncryptedBlobStore,
        registry: ReservedBranchRegistry | None = None,
    ) -> None:
        self.custody = custody
        self.store = store
        self.blob_store = blob_store
        self.registry = registry or ReservedBranchRegistry()
        self._tombstones: dict[str, WikiTombstone] = {}
        for path in store.list_keys("wiki/tombstones/"):
            target = path.removeprefix("wiki/tombstones/").removesuffix(".hce")
            raw, _ = store.get_with_generation(path)
            opened = custody.open(namespace="wiki_tombstone", item_id=f"tombstone:{target}",
                                  object_path=path, blob=raw)
            marker = WikiTombstone.model_validate_json(opened)
            if marker.target_id != target:
                raise MemoryRefused("WIKI_TOMBSTONE_MISMATCH")
            self._tombstones[target] = marker
        self._on_claim_invalidated: list[Any] = []

    def _record_tombstone(self, marker: WikiTombstone) -> None:
        target = marker.target_id
        path = f"wiki/tombstones/{target}.hce"
        sealed = self.custody.seal(namespace="wiki_tombstone", item_id=f"tombstone:{target}",
                                   object_path=path, plaintext=marker.model_dump_json().encode())
        if self.store.put_if_generation(path, sealed, ABSENT) is None:
            raise MemoryRefused("WIKI_TOMBSTONE_CONFLICT")
        self._tombstones[target] = marker

    def register_invalidation_hook(self, callback: Any) -> None:
        """Allow PKM Projection Engine to mark projections `stale` immediately on supersession/forget."""
        self._on_claim_invalidated.append(callback)

    def _head_path(self, page_id: str) -> str:
        return f"wiki/heads/{page_id}.hce"

    def _compiled_blob_id(self, page_id: str) -> str:
        return mint_prefixed_id("blb", f"wiki-page-blob:{page_id}".encode("utf-8"))

    def upsert_claim(
        self,
        *,
        folder: str,
        title: str,
        topic_key: str,
        statement: str,
        sources: list[WikiSourceRef] | tuple[WikiSourceRef, ...],
        structured_value: Any = None,
        target_domain: str | None = None,
        target_item_path: str | None = None,
        observed_at: str | None = None,
    ) -> tuple[WikiPageRevision, WikiClaim, list[str]]:
        """Autowriter entry: create page or supersede active claims sharing a PKM target or an unbound topic with full provenance."""
        if not sources:
            raise MemoryRefused("WIKI_SOURCE_REQUIRED", "Every wiki claim requires at least one WikiSourceRef")
        clean_stmt, secret_hits = strip_secret_spans(statement.strip())
        if secret_hits > 0 or not clean_stmt:
            raise MemoryRefused("WIKI_SECRET_REJECTED", "Raw secret or credential detected in claim statement")

        if target_domain is not None:
            target_domain = validate_domain(target_domain, allow_internal=False)
        if target_item_path is not None:
            target_item_path = validate_item_path(target_item_path)
        if target_domain and target_item_path:
            self.registry.require_write(target_domain, target_item_path, MEMORY_WRITER)
        require_clean_value(structured_value)
        require_clean_value([s.model_dump(mode="json") for s in sources])

        ts = observed_at or _utc_now_iso()
        slug = re.sub(r"[^a-z0-9_]+", "_", f"{folder}_{title}".lower()).strip("_")
        page_id = mint_prefixed_id("wpg", f"page:{slug}".encode("utf-8"))
        if page_id in self._tombstones:
            raise MemoryRefused("WIKI_PAGE_TOMBSTONED", page_id)

        existing = self.get_page_optional(page_id)
        next_rev = 1 if existing is None else existing.revision + 1

        new_claim_id = mint_prefixed_id(
            "wcl", f"{page_id}:r{next_rev}:{topic_key}:{clean_stmt}".encode("utf-8")
        )
        new_claim = WikiClaim(
            claim_id=new_claim_id,
            topic_key=topic_key.strip().lower(),
            statement=clean_stmt,
            structured_value=structured_value,
            target_domain=target_domain,
            target_item_path=target_item_path,
            status="active",
            superseded_by=None,
            observed_at=ts,
            sources=tuple(sources),
        )

        superseded_ids: list[str] = []

        def replaces(prior: WikiClaim) -> bool:
            # A bound PKM identity survives changes to display keys, including
            # pre-upgrade truncated slugs. Untargeted topics stay independent.
            if prior.status != "active":
                return False
            if new_claim.target_domain and new_claim.target_item_path:
                return (prior.target_domain, prior.target_item_path) == (target_domain, target_item_path)
            return not prior.target_domain and not prior.target_item_path and prior.topic_key == new_claim.topic_key

        for sibling_page in self.list_pages():
            if sibling_page.page_id == page_id:
                continue
            sibling_changed = False
            sibling_claims: list[WikiClaim] = []
            for prior in sibling_page.claims:
                if replaces(prior):
                    superseded_ids.append(prior.claim_id)
                    sibling_changed = True
                    sibling_claims.append(
                        prior.model_copy(update={"status": "superseded", "superseded_by": new_claim_id})
                    )
                else:
                    sibling_claims.append(prior)
            if sibling_changed:
                sib_rev = sibling_page.revision + 1
                sib_active = [c.statement for c in sibling_claims if c.status == "active"]
                sib_tldr = " ".join(sib_active)[:580] or sibling_page.title
                sib_md = render_wiki_page_markdown(
                    page_id=sibling_page.page_id,
                    title=sibling_page.title,
                    folder=sibling_page.folder,
                    revision=sib_rev,
                    tldr=sib_tldr,
                    claims=tuple(sibling_claims),
                )
                self.blob_store.put_blob(
                    origin="wiki",
                    filename=f"{sibling_page.folder}/{sibling_page.page_id}.md",
                    payload=sib_md,
                    media_type="text/markdown",
                    observed_at=ts,
                    tags=("personal_wiki", sibling_page.folder),
                    blob_id_override=sibling_page.compiled_blob_id,
                )
                self._save_head(
                    sibling_page.model_copy(
                        update={
                            "revision": sib_rev,
                            "tldr": sib_tldr,
                            "claims": tuple(sibling_claims),
                            "updated_at": ts,
                        }
                    )
                )
                for old_c in sibling_page.claims:
                    if replaces(old_c):
                        for hook in self._on_claim_invalidated:
                            hook(
                                page_id=sibling_page.page_id,
                                claim_id=old_c.claim_id,
                                page_revision=sib_rev,
                                reason="superseded",
                            )

        updated_claims: list[WikiClaim] = []
        if existing is not None:
            for prior in existing.claims:
                if replaces(prior):
                    superseded_ids.append(prior.claim_id)
                    updated_claims.append(
                        prior.model_copy(update={"status": "superseded", "superseded_by": new_claim_id})
                    )
                else:
                    updated_claims.append(prior)
        updated_claims.append(new_claim)

        active_statements = [c.statement for c in updated_claims if c.status == "active"]
        tldr = " ".join(active_statements)[:580] or title
        compiled_blob_id = self._compiled_blob_id(page_id)
        md = render_wiki_page_markdown(
            page_id=page_id,
            title=title,
            folder=folder,
            revision=next_rev,
            tldr=tldr,
            claims=tuple(updated_claims),
        )
        self.blob_store.put_blob(
            origin="wiki",
            filename=f"{folder}/{slug}.md",
            payload=md,
            media_type="text/markdown",
            observed_at=ts,
            tags=("personal_wiki", folder),
            blob_id_override=compiled_blob_id,
        )

        revision = WikiPageRevision(
            page_id=page_id,
            title=title,
            folder=folder,
            revision=next_rev,
            tldr=tldr,
            claims=tuple(updated_claims),
            compiled_blob_id=compiled_blob_id,
            updated_at=ts,
        )
        self._save_head(revision)

        for old_id in superseded_ids:
            for hook in self._on_claim_invalidated:
                hook(page_id=page_id, claim_id=old_id, page_revision=next_rev, reason="superseded")

        return revision, new_claim, superseded_ids

    def _save_head(self, revision: WikiPageRevision) -> None:
        path = self._head_path(revision.page_id)
        _, ver = self.store.get_with_generation(path)
        payload = revision.model_dump_json().encode("utf-8")
        sealed = self.custody.seal(
            namespace="wiki",
            item_id=revision.page_id,
            object_path=path,
            plaintext=payload,
        )
        expected = ABSENT if ver.is_absent else ver
        if self.store.put_if_generation(path, sealed, expected) is None:
            raise MemoryRefused("WIKI_CAS_CONFLICT", revision.page_id)

    def get_page_optional(self, page_id: str) -> WikiPageRevision | None:
        validate_page_id(page_id)
        if page_id in self._tombstones:
            return None
        path = self._head_path(page_id)
        sealed, ver = self.store.get_with_generation(path)
        if sealed is None or ver.is_absent:
            return None
        try:
            opened = self.custody.open(
                namespace="wiki",
                item_id=page_id,
                object_path=path,
                blob=sealed,
            )
        except CustodyRefused as exc:
            raise MemoryRefused(exc.code, str(exc)) from exc
        return WikiPageRevision.model_validate_json(opened)

    def get_page(self, page_id: str) -> WikiPageRevision:
        page = self.get_page_optional(page_id)
        if page is None:
            raise MemoryRefused("WIKI_PAGE_NOT_FOUND", page_id)
        return page

    def list_pages(self) -> list[WikiPageRevision]:
        pages: list[WikiPageRevision] = []
        for key in self.store.list_keys("wiki/heads/"):
            page_id = key.removeprefix("wiki/heads/").removesuffix(".hce")
            page = self.get_page_optional(page_id)
            if page is not None:
                pages.append(page)
        return sorted(pages, key=lambda p: (p.folder, p.title))

    def forget_page(self, page_id: str, *, erased_at: str | None = None) -> WikiTombstone:
        """Cryptographically shred both the Wiki page key and its compiled Wiki blob key."""
        validate_page_id(page_id)
        if page_id in self._tombstones:
            return self._tombstones[page_id]
        existing = self.get_page_optional(page_id)
        ts = erased_at or _utc_now_iso()
        if existing is not None:
            for claim in existing.claims:
                for hook in self._on_claim_invalidated:
                    hook(
                        page_id=page_id,
                        claim_id=claim.claim_id,
                        page_revision=existing.revision + 1,
                        reason="owner_forget",
                    )
        shredded = self.custody.destroy_item_key(page_id)
        self.store.delete(self._head_path(page_id))

        compiled_blob_id = self._compiled_blob_id(page_id)
        try:
            blob_tb = self.blob_store.forget_blob(compiled_blob_id, erased_at=ts)
            shredded += blob_tb.shredded_key_slots
        except MemoryRefused:
            pass

        tombstone = WikiTombstone(
            tombstone_id=mint_prefixed_id("wtb", f"page:{page_id}:{ts}".encode("utf-8")),
            target_kind="page",
            target_id=page_id,
            reason="owner_forget",
            erased_at=ts,
            shredded_key_slots=shredded,
        )
        self._record_tombstone(tombstone)

        return tombstone

    def retract_claim(self, page_id: str, claim_id: str, *, erased_at: str | None = None) -> WikiTombstone:
        """Retract a specific claim on a page and mark downstream projections stale."""
        validate_page_id(page_id)
        validate_claim_id(claim_id)
        page = self.get_page(page_id)
        ts = erased_at or _utc_now_iso()
        found = False
        new_claims: list[WikiClaim] = []
        target = next((c.target_item_path for c in page.claims if c.claim_id == claim_id), None)
        collection = target.rpartition(".")[0] if target else ""
        for c in page.claims:
            if c.claim_id == claim_id:
                if c.status == "retracted":
                    if claim_id in self._tombstones:
                        return self._tombstones[claim_id]
                    # Legacy heads predate persisted markers. Do not edit the page again.
                    marker = WikiTombstone(
                        tombstone_id=mint_prefixed_id("wtb", f"claim:{claim_id}:{page.updated_at}".encode()),
                        target_kind="claim", target_id=claim_id, reason="retracted", erased_at=page.updated_at,
                    )
                    self._record_tombstone(marker)
                    return marker
                found = True
                # Retain lineage, never the forgotten projection or its excerpts.
                new_claims.append(c.model_copy(update={
                    "status": "retracted", "statement": "[retracted]", "structured_value": None,
                    "sources": tuple(s.model_copy(update={"excerpt": ""}) for s in c.sources),
                }))
            elif (
                collection and c.status == "active" and c.target_item_path
                and c.target_item_path.rpartition(".")[0] == collection
            ):
                new_claims.append(_restate(c))
            else:
                new_claims.append(c)
        if not found:
            raise MemoryRefused("WIKI_CLAIM_NOT_FOUND", claim_id)

        next_rev = page.revision + 1
        for hook in self._on_claim_invalidated:
            hook(page_id=page_id, claim_id=claim_id, page_revision=next_rev, reason="retracted")
        active_statements = [c.statement for c in new_claims if c.status == "active"]
        tldr = " ".join(active_statements)[:580] or page.title
        md = render_wiki_page_markdown(
            page_id=page_id,
            title=page.title,
            folder=page.folder,
            revision=next_rev,
            tldr=tldr,
            claims=tuple(new_claims),
        )
        self.blob_store.put_blob(
            origin="wiki",
            filename=f"{page.folder}/{page_id}.md",
            payload=md,
            media_type="text/markdown",
            observed_at=ts,
            tags=("personal_wiki", page.folder),
            blob_id_override=page.compiled_blob_id,
        )
        updated = page.model_copy(
            update={
                "revision": next_rev,
                "tldr": tldr,
                "claims": tuple(new_claims),
                "updated_at": ts,
            }
        )
        self._save_head(updated)
        tombstone = WikiTombstone(
            tombstone_id=mint_prefixed_id("wtb", f"claim:{claim_id}:{ts}".encode("utf-8")),
            target_kind="claim",
            target_id=claim_id,
            reason="retracted",
            erased_at=ts,
            shredded_key_slots=0,
        )
        self._record_tombstone(tombstone)
        return tombstone

    def hot_digest(self) -> str:
        """Bounded `<= 8,000` char active summary of current Personal Wiki knowledge."""
        chunks: list[str] = []
        total = 0
        for page in self.list_pages():
            active = [c for c in page.claims if c.status == "active"]
            if not active:
                continue
            block = f"## {page.title} ({page.folder})\n" + "\n".join(
                f"- {c.topic_key}: {c.statement} [{c.claim_id}]" for c in active
            )
            if total + len(block) + 2 > WIKI_HOT_MAX_CHARS:
                break
            chunks.append(block)
            total += len(block) + 2
        return "\n\n".join(chunks)

    def restated_messages(self) -> dict[str, str]:
        """Map each owner message whose facts were restated to what those facts say now."""
        active = [c for page in self.list_pages() for c in page.claims if c.status == "active"]
        restated = {
            source.ref_id for c in active for source in c.sources
            if source.kind == "blob_object" and not source.excerpt and c.statement == describe_value(c.structured_value)
        }
        return {
            self.blob_store.get_blob(ref).text: "\n".join(
                c.statement for c in active if any(source.ref_id == ref for source in c.sources)
            )
            for ref in sorted(restated)
        }

    def recall(self, query: str, *, include_historical: bool = False) -> list[dict[str, Any]]:
        """Rank active (or historical) claims + unified non-wiki blobs matching `query`."""
        q_tokens = _tokenize(query)
        results: list[tuple[int, dict[str, Any]]] = []
        budget = 0

        for page in self.list_pages():
            for claim in page.claims:
                if claim.status == "retracted" or claim.claim_id in self._tombstones:
                    continue
                if not include_historical and claim.status != "active":
                    continue
                haystack = _tokenize(f"{page.title} {page.folder} {claim.topic_key} {claim.statement}")
                # The latest source sentence may mention only the change. Search the
                # same projection we return, subject to the claim visibility checks above.
                if claim.structured_value is not None:
                    haystack.update(_tokenize(json.dumps(claim.structured_value, ensure_ascii=False)))
                overlap = len(q_tokens & haystack) if q_tokens else 1
                if overlap == 0 and q_tokens:
                    continue
                entry = {
                    "kind": "wiki_claim",
                    "page_id": page.page_id,
                    "compiled_blob_id": page.compiled_blob_id,
                    "claim_id": claim.claim_id,
                    "topic_key": claim.topic_key,
                    "statement": claim.statement,
                    "structured_value": claim.structured_value,
                    "status": claim.status,
                    "superseded_by": claim.superseded_by,
                    "sources": [s.model_dump(mode="json") for s in claim.sources],
                }
                serialized_len = len(json.dumps(entry))
                if budget + serialized_len <= WIKI_RETRIEVED_MAX_CHARS:
                    results.append((overlap, entry))
                    budget += serialized_len

        for desc in self.blob_store.list_blobs():
            if desc.origin == "wiki" or "private_turn_source" in desc.tags:
                continue
            view = self.blob_store.get_blob(desc.blob_id)
            haystack = _tokenize(f"{desc.filename} {' '.join(desc.tags)} {view.text}")
            overlap = len(q_tokens & haystack) if q_tokens else 1
            if overlap == 0 and q_tokens:
                continue
            entry = {
                "kind": "blob_object",
                "blob_id": desc.blob_id,
                "origin": desc.origin,
                "filename": desc.filename,
                "excerpt": view.text[:600],
                "structured_rows": list(view.structured_rows[:10]),
            }
            serialized_len = len(json.dumps(entry))
            if budget + serialized_len <= WIKI_RETRIEVED_MAX_CHARS:
                results.append((overlap, entry))
                budget += serialized_len

        results.sort(key=lambda pair: pair[0], reverse=True)
        return [item for _, item in results]

    def tombstones(self) -> list[WikiTombstone]:
        return list(self._tombstones.values())
