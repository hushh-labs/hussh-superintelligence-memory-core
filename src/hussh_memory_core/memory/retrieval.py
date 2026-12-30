# SPDX-License-Identifier: Apache-2.0
"""Pluggable Retrieval and Hot-Digest Ranking ports, deterministic V0 baselines, and recall evals."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol

from .contracts import WIKI_RETRIEVED_MAX_CHARS, sanitize_recalled_value, strip_secret_spans
from .secret_patterns import REDACTED

if TYPE_CHECKING:
    from .blobs import BlobView
    from .wiki import WikiPageRevision

NON_RECALLABLE_BLOB_TAGS: frozenset[str] = frozenset({"private_turn_source", "sensitive_blob", "local_only"})


def tokenize_recall_text(text: str) -> set[str]:
    """Extract lowercase alphanumeric and snake_case tokens for deterministic lexical recall."""
    tokens = {tok for tok in re.findall(r"[a-z0-9]{2,}", text.lower())}
    tokens.update(tok for tok in re.findall(r"[a-z0-9_]{2,}", text.lower()))
    return tokens


class DigestRankerPort(Protocol):
    """Pluggable strategy ordering Personal Wiki pages before packing `hot_digest()`."""

    def rank_pages(self, pages: Sequence[WikiPageRevision]) -> list[WikiPageRevision]: ...


class RetrieverPort(Protocol):
    """Pluggable strategy ranking active Wiki claims and screened raw blobs within a char budget."""

    def recall(
        self,
        query: str,
        *,
        pages: Sequence[WikiPageRevision],
        blobs: Sequence[BlobView],
        tombstoned_claim_ids: frozenset[str] = frozenset(),
        include_historical: bool = False,
        max_chars: int = WIKI_RETRIEVED_MAX_CHARS,
    ) -> list[dict[str, Any]]: ...


class RecencyPriorityDigestRanker:
    """Deterministic ranker placing pinned folders/pages and most recently observed claims first.

    Replaces alphabetical truncation so high-priority or recently updated facts never drop off
    the 8,000-character `hot.md` ceiling behind stale earlier-letter pages.
    """

    def __init__(
        self,
        *,
        pinned_folders: frozenset[str] = frozenset(),
        pinned_page_ids: frozenset[str] = frozenset(),
    ) -> None:
        self.pinned_folders = frozenset(f.strip().strip("/").lower() for f in pinned_folders if f.strip().strip("/"))
        self.pinned_page_ids = frozenset(pid.strip() for pid in pinned_page_ids)

    def rank_pages(self, pages: Sequence[WikiPageRevision]) -> list[WikiPageRevision]:
        def sort_key(page: WikiPageRevision) -> tuple[int, str, int, str, str]:
            active = [c for c in page.claims if c.status == "active"]
            newest_ts = max((c.observed_at for c in active), default=page.updated_at)
            folder = page.folder.strip().strip("/").lower()
            is_pinned = int(
                page.page_id in self.pinned_page_ids
                or folder in self.pinned_folders
                or any(folder.startswith(pin + "/") for pin in self.pinned_folders)
            )
            # Primary sort: pinned desc, newest active timestamp desc, active count desc, folder/title asc.
            return (is_pinned, newest_ts, len(active), "", "")

        # Python's Timsort is stable: first apply deterministic alphabetical tie-break, then descending priority.
        alpha = sorted(pages, key=lambda p: (p.folder, p.title, p.page_id))
        return sorted(alpha, key=sort_key, reverse=True)


class KeywordBaselineRetriever:
    """Deterministic lexical baseline retriever with fail-closed raw-blob secret screening.

    Guarantees:
    1. Zero external dependencies and zero extra RAM overhead for Track A mobile baselines.
    2. Uploaded and connector raw blobs have every secret span and card number redacted BEFORE
       tokenization and BEFORE excerpt emission, preventing both leakage and secret-oracle probing.
    3. Blobs tagged `private_turn_source`, `sensitive_blob`, or `local_only` never enter general recall.
    """

    def recall(
        self,
        query: str,
        *,
        pages: Sequence[WikiPageRevision],
        blobs: Sequence[BlobView],
        tombstoned_claim_ids: frozenset[str] = frozenset(),
        include_historical: bool = False,
        max_chars: int = WIKI_RETRIEVED_MAX_CHARS,
    ) -> list[dict[str, Any]]:
        if query.strip().lower() in {REDACTED.lower(), REDACTED.strip("[]").lower()}:
            return []
        q_tokens = tokenize_recall_text(query)
        candidates: list[tuple[int, str, dict[str, Any]]] = []

        for page in pages:
            header, _ = strip_secret_spans(f"{page.title} {page.folder}")
            for claim in page.claims:
                if claim.status == "retracted" or claim.claim_id in tombstoned_claim_ids:
                    continue
                if not include_historical and claim.status != "active":
                    continue
                topic, _ = strip_secret_spans(claim.topic_key)
                statement, _ = strip_secret_spans(claim.statement)
                value, _ = sanitize_recalled_value(claim.structured_value)
                text = f"{header} {topic} {statement}"
                if value is not None:
                    text += " " + json.dumps(value, ensure_ascii=False)
                haystack = tokenize_recall_text(text.replace(REDACTED, " "))
                overlap = len(q_tokens & haystack) if q_tokens else 1
                if overlap == 0 and q_tokens:
                    continue
                sources, _ = sanitize_recalled_value([s.model_dump(mode="json") for s in claim.sources])
                entry: dict[str, Any] = {
                    "kind": "wiki_claim",
                    "page_id": page.page_id,
                    "compiled_blob_id": page.compiled_blob_id,
                    "claim_id": claim.claim_id,
                    "topic_key": topic,
                    "statement": statement,
                    "structured_value": value,
                    "status": claim.status,
                    "superseded_by": claim.superseded_by,
                    "sources": sources,
                }
                candidates.append((overlap, claim.observed_at, entry))

        for view in blobs:
            desc = view.descriptor
            if desc.origin == "wiki" or NON_RECALLABLE_BLOB_TAGS.intersection(desc.tags):
                continue
            rows, row_hits = sanitize_recalled_value(view.structured_rows)
            assert isinstance(rows, tuple)
            text = json.dumps(rows, ensure_ascii=False) if row_hits else view.text
            screened_text, text_hits = strip_secret_spans(text)
            filename, name_hits = strip_secret_spans(desc.filename)
            tags, _ = strip_secret_spans(" ".join(desc.tags))
            haystack = tokenize_recall_text(f"{filename} {tags} {screened_text}".replace(REDACTED, " "))
            overlap = len(q_tokens & haystack) if q_tokens else 1
            if overlap == 0 and q_tokens:
                continue
            entry = {
                "kind": "blob_object",
                "blob_id": desc.blob_id,
                "origin": desc.origin,
                "filename": filename,
                "excerpt": screened_text[:600],
                "structured_rows": list(rows[:10]),
                "redacted_secret_spans": text_hits + row_hits + name_hits,
            }
            candidates.append((overlap, desc.observed_at, entry))

        candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
        selected: list[dict[str, Any]] = []
        budget = 0
        for _, _, entry in candidates:
            serialized_len = len(json.dumps(entry, ensure_ascii=False))
            if budget + serialized_len <= max_chars:
                selected.append(entry)
                budget += serialized_len
        return selected


@dataclass(frozen=True)
class RetrievalBenchmarkCase:
    """Single labeled query used to benchmark pluggable retrievers against the lexical V0 baseline."""

    case_id: str
    query: str
    expected_substrings: tuple[str, ...]
    forbidden_substrings: tuple[str, ...] = ()


@dataclass(frozen=True)
class RetrievalBenchmarkReport:
    """Quantitative scorecard for any `RetrieverPort` implementation."""

    retriever_name: str
    cases_total: int
    recall_at_k: float
    mrr: float
    secret_leak_count: int
    t_retrieve_p50_ms: float
    case_results: tuple[dict[str, Any], ...]


def evaluate_retriever_baseline(
    *,
    retriever: RetrieverPort,
    pages: Sequence[WikiPageRevision],
    blobs: Sequence[BlobView],
    cases: Sequence[RetrievalBenchmarkCase],
    k: int = 5,
) -> RetrievalBenchmarkReport:
    """Measure Recall@K, MRR, forbidden-secret leakage, and latency for a `RetrieverPort`."""
    hits = 0
    rr_sum = 0.0
    secret_leaks = 0
    timings_ms: list[float] = []
    details: list[dict[str, Any]] = []

    for case in cases:
        t0 = time.perf_counter()
        results = retriever.recall(case.query, pages=pages, blobs=blobs)[:k]
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        timings_ms.append(elapsed_ms)

        serialized_items = [json.dumps(item, ensure_ascii=False).lower() for item in results]
        leaked = sum(
            1 for forbidden in case.forbidden_substrings if any(forbidden.lower() in s for s in serialized_items)
        )
        secret_leaks += leaked

        first_rank = 0
        for rank, blob_json in enumerate(serialized_items, start=1):
            if all(exp.lower() in blob_json for exp in case.expected_substrings):
                first_rank = rank
                break
        matched = first_rank > 0
        if matched:
            hits += 1
            rr_sum += 1.0 / first_rank

        details.append(
            {
                "case_id": case.case_id,
                "matched": matched,
                "first_rank": first_rank,
                "leaked_forbidden": leaked,
                "t_retrieve_ms": elapsed_ms,
                "result_count": len(results),
            }
        )

    total = max(len(cases), 1)
    sorted_t = sorted(timings_ms)
    p50 = sorted_t[len(sorted_t) // 2] if sorted_t else 0.0
    return RetrievalBenchmarkReport(
        retriever_name=type(retriever).__name__,
        cases_total=len(cases),
        recall_at_k=round(hits / total, 4),
        mrr=round(rr_sum / total, 4),
        secret_leak_count=secret_leaks,
        t_retrieve_p50_ms=p50,
        case_results=tuple(details),
    )
