# SPDX-License-Identifier: Apache-2.0
"""RYOW write barrier, durable hash-only deletion fence, transactional memory review, and empty/long-paste contracts."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections import deque
from collections.abc import Iterable, Iterator
from contextlib import AbstractContextManager, nullcontext
from dataclasses import dataclass, field, replace
from itertools import chain
from typing import Any, Callable, Literal

from ..custody import CustodyRefused, OwnerKeyCustody
from .cas import CasObjectStore, ObjectVersion
from .contracts import MemoryRefused

# Bounded single chat message ceiling matching production long-paste support.
CHAT_MESSAGE_MAX_CHARS = 64_000
MEMORY_FACT_MAX_CHARS = 300
MEMORY_REVIEW_MAX_OPS = 5
# Retain the newest 128 fingerprints, evicting the oldest first, even within one epoch.
MAX_DELETION_FENCE_ENTRIES = 128

NOTHING_TO_SAVE = "NOTHING_TO_SAVE"
PKM_MEMORY_PROPOSAL_TYPE = "pkm_memory_proposal"
_DOMAIN_MAX_CHARS = 64

_MARKER_LINE_RE = re.compile(r"^\s*<!--\s*PAGE:.*?-->\s*$")
_HEADING_LINE_RE = re.compile(r"^\s*#{1,6}\s+")
_FENCE_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "that",
        "this",
        "from",
        "with",
        "about",
        "into",
        "onto",
        "over",
        "under",
        "your",
        "have",
        "has",
        "had",
        "was",
        "were",
        "are",
        "not",
        "but",
        "all",
        "any",
        "can",
        "will",
        "just",
        "now",
        "very",
        "also",
        "more",
        "most",
        "some",
        "only",
        "than",
        "then",
        "when",
        "where",
        "what",
        "which",
        "while",
        "been",
        "they",
        "them",
        "their",
        "there",
        "here",
        "like",
        "likes",
        "prefer",
        "prefers",
        "preferred",
        "live",
        "lives",
        "work",
        "works",
        "user",
        "owner",
        "note",
        "notes",
        "fact",
        "facts",
        "memory",
        "detail",
        "details",
        "favorite",
        "favourite",
        "name",
        "color",
        "colour",
        "city",
        "address",
        "location",
        "status",
        "hidden",
        # Hindi, Bengali and Telugu function words and common preference templates.
        *"मैं मुझे मेरा मेरी मेरे हम हमें हमारा हमारी हमारे तुम आप आपका आपकी आपके यह वह ये वे और भी".split(),
        *"है हैं हूँ था थी थे हो में को से पर का की के ने लिए एक रहता रहती रहते पसंद पसंदीदा".split(),
        *"আমি আমাকে আমার আমরা আমাদের তুমি তোমার আপনি আপনার সে তার এই ওই এবং আর ও".split(),
        *"আছে হয় ছিল হয়েছি থেকে জন্য সঙ্গে মধ্যে এর কে তে করি করে থাকি থাকে পছন্দ প্রিয়".split(),
        *"నేను నాకు నా మేము మన మా నువ్వు మీరు మీ అతను ఆమె ఇది అది మరియు కూడా".split(),
        *"లో కు కి తో మీద నుండి కోసం ఉంది ఉన్నాను ఉన్నారు ఉంటారు ఉండే అంటే ఇష్టం ఇష్టమైన".split(),
    }
)


# ---------------------------------------------------------------------------
# Empty-memory honesty & long-paste admission
# ---------------------------------------------------------------------------


def is_paged_memory(markdown: str) -> bool:
    """Read document structure only, independent of the new conversation."""
    return any(_MARKER_LINE_RE.fullmatch(line) for line in markdown.splitlines())


def _content_lines(markdown: str | None) -> list[str]:
    """Extract non-marker, non-heading fact lines from single-document or paged `memory.md`."""
    if not markdown:
        return []
    lines: list[str] = []
    for raw in markdown.replace("\r\n", "\n").splitlines():
        stripped = raw.strip()
        if not stripped or _MARKER_LINE_RE.match(stripped) or _HEADING_LINE_RE.match(stripped):
            continue
        cleaned = re.sub(r"^[-*+]\s+", "", stripped).strip()
        if cleaned:
            lines.append(cleaned)
    return lines


def is_memory_markdown_empty(markdown: str | None) -> bool:
    """Return True when `memory.md` contains zero stored facts (blank or template headings/markers only)."""
    return len(_content_lines(markdown)) == 0


def admit_chat_message(text: str, *, max_chars: int = CHAT_MESSAGE_MAX_CHARS) -> str:
    """Validate an owner chat utterance or long-pasted document against the `CHAT_MESSAGE_MAX_CHARS` ceiling."""
    if not isinstance(text, str) or not text.strip():
        raise MemoryRefused("MEMORY_MESSAGE_EMPTY", "Owner message must be non-empty text")
    if "\x00" in text:
        raise MemoryRefused("MEMORY_MESSAGE_INVALID", "Owner message cannot contain NUL bytes")
    if len(text) > max_chars:
        raise MemoryRefused(
            "MEMORY_MESSAGE_TOO_LONG",
            f"Message length {len(text)} exceeds {max_chars} character ceiling",
        )
    return text


# ---------------------------------------------------------------------------
# Durable hash-only deletion fence (zero plaintext persisted)
# ---------------------------------------------------------------------------


def _tokens(text: str) -> Iterator[str]:
    """Keep letters, combining marks and numbers together across writing systems."""
    normalized = unicodedata.normalize("NFC", text.lower())
    start = 0
    for index, char in enumerate(normalized):
        if unicodedata.category(char)[0] not in {"L", "M", "N"}:
            if start < index:
                yield normalized[start:index]
            start = index + 1
    if start < len(normalized):
        yield normalized[start:]


def _extract_all_tokens(text: str) -> set[str]:
    return {tok for tok in _tokens(text) if len(tok) >= 2 or tok.isdigit()}


def _specific_enough(token: str, min_length: int) -> bool:
    # Short non-ASCII words can carry the entire value, e.g. Bengali আম.
    return (
        len(token) >= (min_length if token.isascii() else 2)
        or any(ch.isdigit() for ch in token)
    )


def _meaningful_tokens(text: str) -> list[str]:
    return list(dict.fromkeys(
        tok for tok in _tokens(text) if tok not in _FENCE_STOPWORDS and _specific_enough(tok, 3)
    ))


def _hash_token(owner_id: str, token: str) -> str:
    return hashlib.sha256(f"{owner_id}:{token}".encode("utf-8")).hexdigest()[:16]


def _whole_text(text: str) -> str:
    """One token for a complete message. The spaces keep it apart from any single word."""
    return f" {' '.join(_tokens(text))} "


def _hash_tokens(owner_id: str, tokens: set[str] | list[str]) -> set[str]:
    return {_hash_token(owner_id, tok) for tok in tokens}


@dataclass(frozen=True)
class DeletionFenceEntry:
    """Hash-only fingerprint of a fact removed from `memory.md` (zero plaintext stored)."""

    epoch: int
    token_hashes: tuple[str, ...]
    value_hashes: tuple[str, ...] = ()

    def to_record(self) -> dict[str, Any]:
        record: dict[str, Any] = {
            "epoch": self.epoch,
            "tokens": list(self.token_hashes),
        }
        if self.value_hashes:
            record["values"] = list(self.value_hashes)
        return record

    @classmethod
    def from_record(cls, raw: object) -> DeletionFenceEntry | None:
        if not isinstance(raw, dict):
            return None
        epoch = raw.get("epoch")
        tokens = raw.get("tokens")
        values = raw.get("values") or []
        if (
            isinstance(epoch, bool)
            or not isinstance(epoch, int)
            or epoch <= 0
            or not isinstance(tokens, list)
            or not all(isinstance(t, str) and t for t in tokens)
            or not isinstance(values, list)
            or not all(isinstance(v, str) and v for v in values)
        ):
            return None
        if not tokens and not values:
            return None
        return cls(epoch=epoch, token_hashes=tuple(tokens), value_hashes=tuple(values))


@dataclass(frozen=True)
class MemoryDeletionFence:
    """Owner-scoped deletion epoch and hashed removed-fact fingerprints that survive restarts."""

    owner_id: str
    epoch: int = 0
    entries: tuple[DeletionFenceEntry, ...] = ()
    # Exact source tombstones must outlive both the active Wiki rewrite and
    # the rolling window of approximate Markdown fingerprints.
    retired_sources: frozenset[str] = frozenset()

    def matches_text(self, text: str) -> bool:
        """Return True when `text` carries a deleted fact suppressed by this fence."""
        if self.retired_sources and _hash_token(self.owner_id, text) in self.retired_sources:
            return True
        if not text or not self.entries:
            return False
        text_hashes = _hash_tokens(self.owner_id, _extract_all_tokens(text))
        if not text_hashes:
            return False
        text_hashes.add(_hash_token(self.owner_id, _whole_text(text)))
        for entry in self.entries:
            # A shared label cannot substitute for its deleted value.
            if entry.value_hashes:
                if all(h in text_hashes for h in entry.value_hashes):
                    return True
                continue
            # Require all of a short fingerprint, or over 75% of a longer one.
            matched = sum(1 for h in entry.token_hashes if h in text_hashes)
            if 4 * matched > 3 * len(entry.token_hashes):
                return True
        return False

    def filter_recalled_statements(self, statements: list[str] | tuple[str, ...]) -> list[str]:
        """Drop any recalled candidate text suppressed by the durable deletion fence."""
        return [stmt for stmt in statements if not self.matches_text(stmt)]

    def to_record(self) -> dict[str, Any]:
        return {
            "owner_id": self.owner_id,
            "deletion_epoch": self.epoch,
            "deletion_fence": [entry.to_record() for entry in self.entries],
            "retired_sources": sorted(self.retired_sources),
        }

    @classmethod
    def from_record(cls, raw: dict[str, Any], *, owner_id: str) -> MemoryDeletionFence:
        if raw.get("owner_id") != owner_id:
            raise MemoryRefused("MEMORY_FENCE_OWNER_MISMATCH", "Deletion fence bound to another owner")
        retired = raw.get("retired_sources", [])
        if not isinstance(retired, list) or not all(
            isinstance(item, str) and re.fullmatch(r"[0-9a-f]{16}", item) for item in retired
        ):
            raise MemoryRefused("MEMORY_FENCE_INVALID")
        raw_epoch = raw.get("deletion_epoch")
        epoch = (
            raw_epoch
            if isinstance(raw_epoch, int) and not isinstance(raw_epoch, bool) and raw_epoch >= 0
            else 0
        )
        entries: list[DeletionFenceEntry] = []
        raw_entries = raw.get("deletion_fence")
        if isinstance(raw_entries, list):
            for item in raw_entries:
                parsed = DeletionFenceEntry.from_record(item)
                if parsed is not None:
                    entries.append(parsed)
        return cls(
            owner_id=owner_id,
            epoch=epoch,
            retired_sources=frozenset(retired),
            entries=tuple(entries[-MAX_DELETION_FENCE_ENTRIES:]),
        )


def compute_next_deletion_fence(
    *,
    owner_id: str,
    previous_fence: MemoryDeletionFence | None,
    previous_markdown: str | None,
    next_markdown: str | None,
) -> MemoryDeletionFence:
    """Advance the hash-only deletion fence when facts are removed, and prune entries explicitly re-added."""
    prev_fence = previous_fence or MemoryDeletionFence(owner_id=owner_id)
    prev_lines = _content_lines(previous_markdown)
    next_lines = _content_lines(next_markdown)
    next_norm_set = {" ".join(line.lower().split()) for line in next_lines}
    next_line_token_sets = [set(_meaningful_tokens(line)) for line in next_lines]
    next_all_tokens = _extract_all_tokens("\n".join(next_lines))
    next_all_hashes = _hash_tokens(owner_id, next_all_tokens)

    # Prune prior fence entries whose fact has been explicitly re-added by the owner.
    retained: list[DeletionFenceEntry] = []
    for entry in prev_fence.entries:
        readded_by_value = bool(entry.value_hashes) and all(
            h in next_all_hashes for h in entry.value_hashes
        )
        readded_by_tokens = bool(entry.token_hashes) and all(
            h in next_all_hashes for h in entry.token_hashes
        )
        if not (readded_by_value or readded_by_tokens):
            retained.append(entry)

    removed_lines: list[str] = []
    if prev_lines:
        if next_markdown is None:
            removed_lines = prev_lines
        else:
            for line in prev_lines:
                norm = " ".join(line.lower().split())
                if norm in next_norm_set:
                    continue
                line_tokens = _meaningful_tokens(line)
                # Even one removed token can be the entire value under a long label.
                if line_tokens and all(t in next_all_tokens for t in line_tokens):
                    continue
                # A near-identical line is an edit, not a deletion, unless its value changed.
                value_tokens = _meaningful_tokens(line.partition(":")[2])
                value_changed = any(t not in next_all_tokens for t in value_tokens)
                if line_tokens and not value_changed and any(
                    4 * sum(t in other for t in line_tokens) >= 3 * len(line_tokens)
                    for other in next_line_token_sets
                ):
                    continue
                removed_lines.append(line)

    cleared_non_empty = next_markdown is None and bool(prev_lines)
    if not removed_lines and not cleared_non_empty:
        return replace(
            prev_fence,
            entries=tuple(retained[-MAX_DELETION_FENCE_ENTRIES:]),
        )

    next_epoch = prev_fence.epoch + 1
    new_entries: list[DeletionFenceEntry] = list(retained)
    for line in removed_lines:
        line_tokens = _meaningful_tokens(line)
        distinctive = [t for t in line_tokens if t not in next_all_tokens]
        value_distinctive: list[str] = []
        if ":" in line:
            _, _, value_part = line.partition(":")
            raw_val = [t for t in _meaningful_tokens(value_part) if t not in next_all_tokens]
            if len(raw_val) >= 2 or (len(raw_val) == 1 and _specific_enough(raw_val[0], 4)):
                value_distinctive = raw_val[:8]
        token_list: list[str] = []
        if len(distinctive) >= 2:
            token_list = distinctive[:12]
        elif len(distinctive) == 1 and _specific_enough(distinctive[0], 4):
            token_list = distinctive
        if not token_list and not value_distinctive:
            continue
        new_entries.append(
            DeletionFenceEntry(
                epoch=next_epoch,
                token_hashes=tuple(_hash_token(owner_id, t) for t in token_list),
                value_hashes=tuple(_hash_token(owner_id, t) for t in value_distinctive),
            )
        )

    return replace(
        prev_fence,
        epoch=next_epoch,
        entries=tuple(new_entries[-MAX_DELETION_FENCE_ENTRIES:]),
    )


class EncryptedDeletionFenceStore:
    """Persists and hydrates `MemoryDeletionFence` under `HCE1` custody so deletions survive restarts."""

    FENCE_OBJECT_PATH = "memory/deletion-fence.hce"
    FENCE_ITEM_ID = "memory:deletion-fence"

    def __init__(self, *, custody: OwnerKeyCustody, store: CasObjectStore) -> None:
        self.custody = custody
        self.store = store
        self._cached: MemoryDeletionFence | None = None

    def clear_cache(self) -> None:
        """Simulate a pod restart by clearing in-memory cache without touching encrypted CAS state."""
        self._cached = None

    def hydrate(self, *, force: bool = False) -> MemoryDeletionFence:
        """Load and cache the owner's durable encrypted deletion fence from CAS storage."""
        if not force and self._cached is not None:
            return self._cached
        self._cached, _ = self._read_versioned()
        return self._cached

    def _read_versioned(self) -> tuple[MemoryDeletionFence, ObjectVersion]:
        raw, ver = self.store.get_with_generation(self.FENCE_OBJECT_PATH)
        if raw is None or ver.is_absent:
            return MemoryDeletionFence(owner_id=self.custody.owner_id), ver
        try:
            opened = self.custody.open(
                namespace="memory",
                item_id=self.FENCE_ITEM_ID,
                object_path=self.FENCE_OBJECT_PATH,
                blob=raw,
            )
        except CustodyRefused as exc:
            raise MemoryRefused(exc.code, str(exc)) from exc
        fence = MemoryDeletionFence.from_record(
            json.loads(opened.decode("utf-8")),
            owner_id=self.custody.owner_id,
        )
        return fence, ver

    def record_request(
        self, *messages: str, retired_sources: Iterable[str] = (),
    ) -> MemoryDeletionFence:
        """Keep a completed forget request out of replay. It names what was forgotten."""
        current, expected = self._read_versioned()
        added = tuple(
            DeletionFenceEntry(
                epoch=current.epoch + 1, token_hashes=(),
                value_hashes=(_hash_token(self.custody.owner_id, _whole_text(message)),),
            )
            for message in dict.fromkeys(messages)
        )
        entries = (*current.entries, *added)[-MAX_DELETION_FENCE_ENTRIES:]
        retired = current.retired_sources.union(
            _hash_token(current.owner_id, text) for text in chain(messages, retired_sources) if text
        )
        return self._persist(
            replace(current, epoch=current.epoch + 1, entries=entries, retired_sources=retired), expected
        )

    def record_transition(
        self,
        *,
        previous_markdown: str | None,
        next_markdown: str | None,
    ) -> MemoryDeletionFence:
        """Compute and atomically persist the next hash-only deletion fence via CAS."""
        current, expected = self._read_versioned()
        updated = compute_next_deletion_fence(
            owner_id=self.custody.owner_id,
            previous_fence=current,
            previous_markdown=previous_markdown,
            next_markdown=next_markdown,
        )
        return self._persist(updated, expected)

    def _persist(self, updated: MemoryDeletionFence, expected: ObjectVersion) -> MemoryDeletionFence:
        sealed = self.custody.seal(
            namespace="memory",
            item_id=self.FENCE_ITEM_ID,
            object_path=self.FENCE_OBJECT_PATH,
            plaintext=json.dumps(updated.to_record(), sort_keys=True, separators=(",", ":")).encode("utf-8"),
        )
        if self.store.put_if_generation(self.FENCE_OBJECT_PATH, sealed, expected) is None:
            self.clear_cache()
            raise MemoryRefused("MEMORY_FENCE_CAS_CONFLICT", self.FENCE_OBJECT_PATH)
        self._cached = updated
        return updated


# ---------------------------------------------------------------------------
# Read-Your-Own-Writes (RYOW) barrier
# ---------------------------------------------------------------------------


@dataclass
class MemoryWriteBarrier:
    """Enforces Read-Your-Own-Writes (RYOW) settlement before Turn N+1 reads memory.

    Pending deferred commits registered via `schedule_pending` are flushed synchronously when
    `await_settled()` runs before the next read, guaranteeing monotonic visibility of committed
    saves and deletions.
    """

    committed_seq: int = 0
    _pending_callbacks: deque[Callable[[], None]] = field(default_factory=deque, repr=False)
    _settling: bool = field(default=False, init=False, repr=False)

    @property
    def has_pending_writes(self) -> bool:
        return bool(self._pending_callbacks)

    def schedule_pending(self, commit_fn: Callable[[], None]) -> None:
        """Queue an in-flight or idle memory write that must settle before the next turn reads."""
        self._pending_callbacks.append(commit_fn)

    def record_direct_commit(self) -> int:
        """Advance the committed sequence counter after a synchronous memory mutation."""
        # A queued callback owns one sequence number, including any inline mutations.
        if not self._settling:
            self.committed_seq += 1
        return self.committed_seq

    def await_settled(self) -> int:
        """Drain in order. A nested write joins the active callback without draining again."""
        if self._settling:
            return self.committed_seq
        self._settling = True
        try:
            while self._pending_callbacks:
                # A failure keeps the head and blocks later writes until retry.
                self._pending_callbacks[0]()
                self._pending_callbacks.popleft()
                self.committed_seq += 1
        finally:
            self._settling = False
        return self.committed_seq

    def await_readable(self) -> None:
        """A callback may write inline, but a read cannot observe a partial commit."""
        if self._settling:
            raise MemoryRefused("MEMORY_WRITE_IN_PROGRESS", "Wait for the pending write to finish")
        self.await_settled()


# ---------------------------------------------------------------------------
# Transactional Memory Review (`MemoryReviewSink` & `AdditiveOnlyReviewSink`)
# ---------------------------------------------------------------------------

ReviewReason = Literal["close", "catch_up"]
ReviewOutcome = Literal[
    "applied",
    "nothing_to_save",
    "nothing_to_review",
    "refused_authority",
    "timeout",
    "failed",
    "disabled",
]

_SINK_PROPOSAL_LISTS: tuple[str, ...] = ("remembers", "supersedes", "forgets", "pkm_proposals")


@dataclass(frozen=True)
class MemoryReviewPolicy:
    """Default-deny retirement authority decision supplied by the calling door."""

    may_retire: bool = False
    authority: str = "unstated"


@dataclass
class MemoryReviewSink:
    """Validated proposals from one memory review pass, applied transactionally afterwards."""

    known_ids: frozenset[str]
    remembers: list[str] = field(default_factory=list)
    supersedes: list[tuple[str, str]] = field(default_factory=list)
    forgets: list[str] = field(default_factory=list)
    pkm_proposals: list[dict[str, str]] = field(default_factory=list)
    refused: int = 0

    @property
    def op_count(self) -> int:
        return len(self.remembers) + len(self.supersedes) + len(self.forgets) + len(self.pkm_proposals)

    def counts(self) -> dict[str, int]:
        return {
            "remember": len(self.remembers),
            "supersede": len(self.supersedes),
            "forget": len(self.forgets),
            "pkm_proposals": len(self.pkm_proposals),
            "refused": self.refused,
        }

    def _refuse(self, reason: str) -> dict[str, Any]:
        self.refused += 1
        return {"status": "refused", "reason": reason}

    def _cap_reached(self) -> bool:
        return self.op_count >= MEMORY_REVIEW_MAX_OPS

    @staticmethod
    def _clean_fact(fact: Any) -> str:
        return " ".join(str(fact or "").split()).strip()

    def remember(self, fact: str) -> dict[str, Any]:
        text = self._clean_fact(fact)
        if not text:
            return self._refuse("empty_fact")
        if len(text) > MEMORY_FACT_MAX_CHARS:
            return self._refuse("fact_too_long")
        if self._cap_reached():
            return self._refuse("op_cap_reached")
        self.remembers.append(text)
        return {"status": "queued", "op": "remember"}

    def supersede(self, memory_id: str, fact: str) -> dict[str, Any]:
        old = str(memory_id or "").strip()
        text = self._clean_fact(fact)
        if old not in self.known_ids:
            return self._refuse("unknown_memory_id")
        if not text:
            return self._refuse("empty_fact")
        if len(text) > MEMORY_FACT_MAX_CHARS:
            return self._refuse("fact_too_long")
        if self._cap_reached():
            return self._refuse("op_cap_reached")
        if any(old == existing for existing, _ in self.supersedes) or old in self.forgets:
            return self._refuse("memory_id_already_handled")
        self.supersedes.append((old, text))
        return {"status": "queued", "op": "supersede"}

    def forget(self, memory_id: str) -> dict[str, Any]:
        old = str(memory_id or "").strip()
        if old not in self.known_ids:
            return self._refuse("unknown_memory_id")
        if self._cap_reached():
            return self._refuse("op_cap_reached")
        if old in self.forgets or any(old == existing for existing, _ in self.supersedes):
            return self._refuse("memory_id_already_handled")
        self.forgets.append(old)
        return {"status": "queued", "op": "forget"}

    def propose_pkm_fact(self, domain: str, fact: str) -> dict[str, Any]:
        text = self._clean_fact(fact)
        name = "".join(ch for ch in str(domain or "").strip().lower() if ch.isalnum() or ch in "_-")
        if not name or len(name) > _DOMAIN_MAX_CHARS:
            return self._refuse("invalid_domain")
        if not text:
            return self._refuse("empty_fact")
        if len(text) > MEMORY_FACT_MAX_CHARS:
            return self._refuse("fact_too_long")
        if self._cap_reached():
            return self._refuse("op_cap_reached")
        self.pkm_proposals.append({"domain": name, "fact": text})
        return {"status": "proposed", "op": "propose_pkm_fact"}


@dataclass
class AdditiveOnlyReviewSink(MemoryReviewSink):
    """Review sink for a caller without retirement authority.

    Both `forget` and `supersede` end at a tombstone, so both are refused whole when well-formed,
    leaving zero queued retirements and incrementing `authority_refusals`. Malformed retirements
    (unknown id, empty fact, length cap, op cap) remain ordinary shape refusals so they never
    trigger an authority abort.
    """

    authority_refusals: int = 0

    def counts(self) -> dict[str, int]:
        return {**super().counts(), "authority_refused": self.authority_refusals}

    def _queued_proposals(self) -> dict[str, list[Any]]:
        return {name: list(getattr(self, name)) for name in _SINK_PROPOSAL_LISTS}

    def _deny_what_the_base_would_have_queued(
        self,
        outcome: dict[str, Any],
        before: dict[str, list[Any]],
        reason: str,
    ) -> dict[str, Any]:
        if str(outcome.get("status") or "") != "queued":
            return outcome
        for name, items in before.items():
            getattr(self, name)[:] = items
        self.authority_refusals += 1
        return self._refuse(reason)

    def forget(self, memory_id: str) -> dict[str, Any]:
        before = self._queued_proposals()
        return self._deny_what_the_base_would_have_queued(
            super().forget(memory_id), before, "forget_not_permitted"
        )

    def supersede(self, memory_id: str, fact: str) -> dict[str, Any]:
        before = self._queued_proposals()
        return self._deny_what_the_base_would_have_queued(
            super().supersede(memory_id, fact), before, "supersede_not_permitted"
        )


@dataclass(frozen=True)
class MemoryReviewResult:
    """Auditable outcome of one transactional memory review pass (counts and words only)."""

    outcome: ReviewOutcome
    reason: ReviewReason
    through_seq: int
    records: int
    ops: dict[str, int] = field(default_factory=dict)
    checkpoint_seq: int | None = None
    pkm_proposals: tuple[dict[str, str], ...] = ()

    @property
    def written(self) -> int:
        if self.outcome == "refused_authority":
            return 0
        return int(self.ops.get("remember", 0)) + int(self.ops.get("supersede", 0))


def build_review_sink(*, known_ids: frozenset[str], policy: MemoryReviewPolicy | None = None) -> MemoryReviewSink:
    """Return `MemoryReviewSink` when retirement is authorized, else `AdditiveOnlyReviewSink`."""
    effective = policy if policy is not None else MemoryReviewPolicy()
    sink_cls = MemoryReviewSink if effective.may_retire else AdditiveOnlyReviewSink
    return sink_cls(known_ids=known_ids)


def apply_transactional_memory_review(
    *,
    sink: MemoryReviewSink,
    policy: MemoryReviewPolicy | None,
    through_seq: int,
    records_count: int,
    reason: ReviewReason = "close",
    transaction: AbstractContextManager[object] | None = None,
    on_remember: Callable[[str], None] | None = None,
    on_supersede: Callable[[str, str], None] | None = None,
    on_forget: Callable[[str], None] | None = None,
) -> MemoryReviewResult:
    """Apply a review sink under strict retire-or-abort transactional semantics.

    If a narrowed review denied any well-formed retirement (`authority_refused > 0`), the entire
    pass aborts: zero operations are written (including additive `remember` and `propose_pkm_fact`
    items from the same pass) and `checkpoint_seq` remains `None` so an authorized door can still
    process those unreviewed records without losing the correction.

    Multiple writes require a transaction enclosing every callback on the same backend.
    It must roll back on failure and commit on successful exit. A standalone callback
    must itself be atomic. Callback and commit failures propagate without a checkpoint.
    """
    effective = policy if policy is not None else MemoryReviewPolicy()
    ops = sink.counts()
    denials = int(ops.get("authority_refused", 0) or 0)
    if denials > 0:
        return MemoryReviewResult(
            outcome="refused_authority",
            reason=reason,
            through_seq=through_seq,
            records=records_count,
            ops=ops,
            checkpoint_seq=None,
            pkm_proposals=(),
        )
    if sink.op_count == 0:
        return MemoryReviewResult(
            outcome="nothing_to_save",
            reason=reason,
            through_seq=through_seq,
            records=records_count,
            ops=ops,
            checkpoint_seq=through_seq,
            pkm_proposals=(),
        )

    # Belt-and-braces: even if a caller passes a base sink with `may_retire=False`, refuse whole.
    if not effective.may_retire and (sink.supersedes or sink.forgets):
        ops_with_denial = {**ops, "authority_refused": len(sink.supersedes) + len(sink.forgets)}
        return MemoryReviewResult(
            outcome="refused_authority",
            reason=reason,
            through_seq=through_seq,
            records=records_count,
            ops=ops_with_denial,
            checkpoint_seq=None,
            pkm_proposals=(),
        )

    # Snapshot the approved operations before invoking caller code.
    supersedes = tuple(sink.supersedes)
    forgets = tuple(sink.forgets)
    remembers = tuple(sink.remembers)
    proposals = tuple(dict(p) for p in sink.pkm_proposals)
    if (
        (supersedes and on_supersede is None)
        or (forgets and on_forget is None)
        or (remembers and on_remember is None)
    ):
        raise MemoryRefused("MEMORY_REVIEW_HANDLER_REQUIRED", "Missing mutation callback")
    if len(supersedes) + len(forgets) + len(remembers) > 1 and transaction is None:
        raise MemoryRefused("MEMORY_REVIEW_TRANSACTION_REQUIRED", "Multiple writes need one transaction")

    completed = False
    with transaction if transaction is not None else nullcontext():
        if on_supersede is not None:
            for old_id, corrected_text in supersedes:
                on_supersede(old_id, corrected_text)
        if on_forget is not None:
            for old_id in forgets:
                on_forget(old_id)
        if on_remember is not None:
            for text in remembers:
                on_remember(text)
        completed = True
    if not completed:
        raise MemoryRefused("MEMORY_REVIEW_ABORTED", "Transaction suppressed a write failure")

    return MemoryReviewResult(
        outcome="applied",
        reason=reason,
        through_seq=through_seq,
        records=records_count,
        ops=ops,
        checkpoint_seq=through_seq,
        pkm_proposals=proposals,
    )
