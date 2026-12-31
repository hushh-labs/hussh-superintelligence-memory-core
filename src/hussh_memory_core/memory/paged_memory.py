# SPDX-License-Identifier: Apache-2.0
"""Delta-paged memory consolidation, strict pre-branch privacy gating, and overflow Bloom fencing.

Mirrors the hardened production invariants of Private Agent One in an Apache-2.0, host-agnostic
core module:
- O(Delta) model-boundary page edits with deterministic host reconstruction and byte-exact
  preservation of untouched pages (CRLF, indentation, and page order).
- Strict destructive-change authority enforcement across owner and non-owner pages.
- Pre-branch private page gating (neutral category labels only, strict "standard" allowlist,
  private-wins across slug/wpg_ aliases and Turn/Pod sources, Unicode code-point boundaries).
- Legacy turn filtering with overview/excerpt sentinel neutralization.
- Constant-size 8 KB Bloom fence for >4,000 tombstones and pre-write Undo fence rejection.
"""

from __future__ import annotations

import base64
import difflib
import hashlib
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_serializer

from .contracts import MemoryRefused
from .review import MemoryDeletionFence

CORE_PAGES: tuple[str, ...] = ("memory", "identity", "soul", "style")
PRIVATE_DEFAULT_FOLDERS: frozenset[str] = frozenset(
    {"health", "financial", "relationships", "career", "identity", "notes"}
)
WHOLE_MEMORY_MAX_CHARS = 16_000
MAX_MEMORY_CHARS = 96_000
MAX_MEMORY_PAGES = 31

LEGACY_OVERVIEW_SENTINEL = "Pages not shown in full:"
LEGACY_EXCERPT_SENTINEL = "(Pages not supplied in full here:"

_PAGE_MARKER_RE = re.compile(
    r"(?m)^<!--[ \t]*PAGE:[ \t]*([^\n]*?)[ \t]*-->[ \t]*\r?$",
)
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_VALID_FOLDERS: frozenset[str] = frozenset(
    {
        "career",
        "education",
        "financial",
        "health",
        "identity",
        "lifestyle",
        "notes",
        "preferences",
        "projects",
        "relationships",
        "travel",
    }
)
_NEUTRAL_CATEGORY_BY_FOLDER: dict[str, str] = {
    "health": "Health record",
    "financial": "Financial record",
    "relationships": "Family & relationships record",
    "career": "Career record",
    "identity": "Identity record",
    "notes": "Private note",
    "projects": "Private project record",
    "preferences": "Private preference record",
    "lifestyle": "Private lifestyle record",
    "travel": "Private travel record",
}

_SENSITIVE_LINE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Health record",
        re.compile(
            r"\b(?:diagnosis|diagnosed|prescription|medication|dosage|blood\s+pressure|cholesterol|"
            r"cardiolog\w*|oncolog\w*|therap\w*|psychiatr\w*|surgery|hospital\w*|insulin|diabetes|"
            r"asthma|chemotherapy|biopsy|osteoarthritis|stent|bypass|blood\s+thinner|aspirin|allergic\s+to)\b",
            re.I,
        ),
    ),
    (
        "Financial record",
        re.compile(
            r"(?:\$\s?\d[\d,]*(?:\.\d{1,2})?(?:\s*[kmb])?|\b(?:salary|compensation|equity\s+grant|equity|"
            r"vesting|net\s+worth|tax\s+return|mortgage|security\s+deposit|rent\s+deposit|"
            r"bank\s+account|brokerage|annual\s+income|monthly\s+rent|billing\s+spend)\b)",
            re.I,
        ),
    ),
    (
        "Career record",
        re.compile(
            r"\b(?:visa\s+status|work\s+authorization|green\s+card|e-?verify|sevp|stem\s+opt|i-?983|"
            r"biometrics|unemployment\s+days|passport\s+number|citizenship\s+status|immigration)\b",
            re.I,
        ),
    ),
    (
        "Identity record",
        re.compile(
            r"(?:\b(?:unit|apt|apartment|suite)\s*#?\s*[a-z0-9-]*\d+[a-z0-9-]*\b|"
            r"\b\d{1,5}\s+[a-z0-9.'-]+\s+(?:lane|ln|street|st|avenue|ave|road|rd|boulevard|blvd|drive|dr)\b|"
            r"\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b)",
            re.I,
        ),
    ),
)

_DELETE_INTENT_RE = re.compile(
    r"\b(?:forget|remove|delete|erase|wipe|purge|reset|stop\s+remembering|"
    r"(?:do\s+not|don(?:'|\s)?t)\s+(?:remember|keep|retain|preserve)|"
    r"(?:no\s+longer|don(?:'|\s)?t|do\s+not)\s+need\s+to\s+keep|take\s+off|"
    r"drop(?:\s+[\w'-]+){0,3}\s+(?:fact|facts|note|notes|memory|memories|preference|preferences|page|pages|detail|details)|"
    r"clear(?:\s+[\w'-]+){0,4}\s+(?:memory|memories|page|pages|fact|facts|note|notes|preference|preferences|profile|history|detail|details|everything|from\s+(?:my\s+|your\s+)?(?:memory|memories|profile|wiki|notes)))\b",
    re.I,
)
_NEGATED_DELETE_RE = re.compile(
    r"\b(?:do\s+not|don(?:'|\s)?t|never|not\s+to)\s+(?:ever\s+)?"
    r"(?:delete|remove|forget|erase|wipe|purge|drop|clear)\b",
    re.I,
)
_NEGATED_KEEP_RE = re.compile(
    r"\b(?:do\s+not|don(?:'|\s)?t|never|no\s+longer\s+need(?:s)?\s+to|"
    r"don(?:'|\s)?t\s+need\s+to|do\s+not\s+need\s+to)\s+(?:ever\s+)?(?:keep|retain|preserve)\b",
    re.I,
)
_KEEP_ONLY_RE = re.compile(
    r"^\s*(?:please\s+)?(?:keep|preserve|retain|don(?:'|\s)?t\s+touch|do\s+not\s+touch)\b",
    re.I,
)
_KEEP_CLAUSE_RE = re.compile(
    r"\b(?:keep|preserve|retain|leave\s+alone|"
    r"(?:do\s+not|don(?:'|\s)?t|never|not\s+to)\s+(?:ever\s+)?(?:delete|remove|forget|erase|wipe|purge|drop|clear|touch|change|edit))\s+"
    r"(?:all\s+|my\s+|the\s+)?([a-z0-9][a-z0-9\s-]{1,40})",
    re.I,
)
_AFFIRMATIVE_DELETE_CLAUSE_RE = re.compile(
    r"(?<!\bnot\s)(?<!\bnever\s)\b(?:forget|remove|delete|erase|wipe|purge|clear|drop|stop\s+remembering|"
    r"(?:do\s+not|don(?:'|\s)?t)\s+(?:remember|keep|retain|preserve)|"
    r"(?:no\s+longer|don(?:'|\s)?t|do\s+not)\s+need\s+to\s+keep)\s+"
    r"(?:anything\s+about\s+)?(?:all\s+|my\s+|the\s+)?([a-z0-9][a-z0-9\s-]{1,40})",
    re.I,
)
_GLOBAL_CLEAR_ALL_RE = re.compile(
    r"\b(?:forget|delete|remove|erase|clear|wipe)\s+"
    r"(?:everything(?=$|[.!?,;]|\s+(?:about\s+me|(?:in|from)\s+(?:my|your)\s+memory|you\s+know\s+about\s+me)\b)|"
    r"my\s+(?:entire|whole|full)\s+memory|"
    r"all\s+(?:of\s+)?(?:my\s+|the\s+)?(?:saved\s+)?(?:memory|memories|profile|wiki)|"
    r"all\s+(?:facts|notes|pages|details|data|information)\s+"
    r"(?:about\s+me|(?:in|from)\s+(?:my\s+|your\s+)?memory))\b",
    re.I,
)
_QUOTE_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "that",
        "this",
        "with",
        "from",
        "have",
        "what",
        "when",
        "where",
        "please",
        "keep",
        "save",
        "all",
        "my",
        "your",
        "about",
        "into",
        "only",
        "delete",
        "remove",
        "forget",
        "erase",
        "clear",
        "wipe",
        "purge",
        "drop",
        "memory",
        "memories",
        "page",
        "pages",
        "note",
        "notes",
        "fact",
        "facts",
    }
)


_PURE_ADDITION_RE = re.compile(
    r"^\s*(?:please\s+)?(?:add|save|remember|note|record|put|include|append)\b",
    re.I,
)
_EXPLICIT_REPLACEMENT_IN_ADD_RE = re.compile(
    r"\b(?:instead\s+of|rather\s+than|replace|not\s+(?:anymore|longer)|no\s+longer|forget|delete|remove|drop|erase)\b",
    re.I,
)
_REMOVAL_STOP_PHRASE_RE = re.compile(
    r"\b(?:no\s+longer|not\s+anymore|anymore|not\s+[a-z0-9]+|stop\s+remembering|don(?:'|\s)?t\s+[a-z]+\b.*?\banymore)\b",
    re.I,
)


def _norm_apostrophes(text: str) -> str:
    return (
        text.replace("\u2019", "'")
        .replace("\u2018", "'")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u2013", " ")
        .replace("\u2014", " ")
        .replace("\u2026", " ")
    )


def _is_pure_addition_request(quote: str) -> bool:
    norm = _norm_apostrophes(quote).strip()
    return bool(_PURE_ADDITION_RE.search(norm)) and not bool(_EXPLICIT_REPLACEMENT_IN_ADD_RE.search(norm))


def _stem_word(tok: str) -> str:
    if len(tok) <= 3:
        return tok
    if tok.endswith("ies") and len(tok) > 4:
        return tok[:-3] + "y"
    if tok.endswith("es") and len(tok) > 4 and re.search(r"(?:s|x|z|ch|sh)es$", tok):
        return tok[:-2]
    if tok.endswith("s") and not tok.endswith("ss"):
        return tok[:-1]
    return tok


def _meaningful_words(text: str) -> set[str]:
    return {_stem_word(tok) for tok in re.findall(r"[a-z0-9]{3,}", text.lower()) if tok not in _QUOTE_STOPWORDS}


def _is_word_ch(ch: str) -> bool:
    return bool(ch) and unicodedata.category(ch)[0] in "LMN"


def _sign_ch(ch: str, before: str, after: str, only_star: bool) -> str:
    """Bit-for-bit parity with `memory-v3.ts:factKeyOf` and `memory_page_tools.py:_sign`."""
    category = unicodedata.category(ch)
    if category == "Pd" or ch == "\u2212":
        signed = after.isdecimal() if not _is_word_ch(before) else not _is_word_ch(after)
        return "-" if signed else " "
    if ch in "%\u2030" or (category in {"Sc", "Sm", "So"} and ch not in "|~"):
        return ch
    if ch == "#" and (_is_word_ch(before) or _is_word_ch(after)):
        return ch
    if ch == "*" and only_star and _is_word_ch(before):
        return ch
    if ch in ".,:/'" and before.isdecimal() and after.isdecimal():
        return ch
    return " "


def fact_key_of(statement: str, *, signs: bool = True) -> str:
    """Canonical claim key matching `memory-v3.ts:factKeyOf` and `memory_page_tools.py:_fact_key`."""
    raw = re.sub(r"^\s*[-*+]\s+", "", statement.strip()).strip()
    folded = unicodedata.normalize("NFKC", raw).lower()
    plain = " ".join("".join(ch if _is_word_ch(ch) else " " for ch in folded).split())
    if not signs or not plain:
        return plain
    only_star = folded.count("*") == 1
    around = f" {folded} "
    signed = [
        ch if _is_word_ch(ch) else _sign_ch(ch, around[at], around[at + 2], only_star) for at, ch in enumerate(folded)
    ]
    kept = (ch if _is_word_ch(ch) or ch in ".,:/'" else f" {ch} " for ch in signed)
    return " ".join("".join(kept).split())


def memory_page_id(slug: str) -> str:
    """Stable `wpg_<16 hex>` page identifier matching host apps and Private Agent One."""
    digest = hashlib.sha256(f"memory_page|{slug.strip().lower()}".encode("utf-8")).hexdigest()[:16]
    return f"wpg_{digest}"


def memory_claim_id(statement: str) -> str:
    """Stable `wcl_<16 hex>` normalized claim identifier bit-for-bit identical to `memory-v3.ts`."""
    digest = hashlib.sha256(f"memory_claim|{fact_key_of(statement)}".encode("utf-8")).hexdigest()[:16]
    return f"wcl_{digest}"


# ---------------------------------------------------------------------------
# Delta-Paged Wiki Contracts & Deterministic Reconstruction
# ---------------------------------------------------------------------------


class DeltaReconstructionError(MemoryRefused):
    """Raised when a model delta cannot be reconstructed safely onto the exact base document."""

    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code.split(":", 1)[0]
        super().__init__(f"DELTA_RECONSTRUCTION_FAILED:{self.reason_code}", reason_code)


class UnauthorizedDeltaOperationError(DeltaReconstructionError):
    """Raised when a destructive delta lacks verified owner authority (never falls back)."""


class MemoryOwnerRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    page: str = Field(min_length=1, max_length=64)
    action: Literal["correct", "remove"]
    quote: str = Field(min_length=1, max_length=2_000)
    # Cap in validator rather than JSON Schema maxItems for Vertex constrained-decoding compatibility.
    targets: list[str] = Field(default_factory=list)

    @field_validator("targets")
    @classmethod
    def _cap_targets(cls, value: list[str]) -> list[str]:
        if len(value) > 32:
            raise ValueError("Memory owner request targets exceed limit")
        return value

    @model_serializer(mode="wrap")
    def _serialize(self, handler):
        data = handler(self)
        if not data.get("targets"):
            data.pop("targets", None)
        return data


class MemoryLineReplacement(BaseModel):
    model_config = ConfigDict(extra="forbid")

    old: str = Field(min_length=1, max_length=2_000)
    new: str = Field(min_length=1, max_length=2_000)


class MemoryPageDeltaOp(BaseModel):
    model_config = ConfigDict(extra="forbid")

    op: Literal["patch", "upsert", "remove", "move"]
    slug: str = Field(min_length=1, max_length=64)
    target_slug: str = Field(default="", max_length=64)
    folder: str = Field(default="", max_length=32)
    body: str = Field(default="", max_length=MAX_MEMORY_CHARS)
    add_lines: list[str] = Field(default_factory=list, max_length=64)
    replace_lines: list[MemoryLineReplacement] = Field(default_factory=list, max_length=32)
    remove_lines: list[str] = Field(default_factory=list, max_length=32)
    section_heading: str = Field(default="", max_length=120)


class DeltaPagedMemoryOutput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    page_ops: list[MemoryPageDeltaOp] = Field(default_factory=list, max_length=32)
    owner_requests: list[MemoryOwnerRequest] = Field(default_factory=list, max_length=60)


CHAT_MEMORY_DELTA_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "page_ops": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "op": {"type": "string", "enum": ["patch", "upsert", "remove", "move"]},
                    "slug": {"type": "string"},
                    "target_slug": {"type": "string"},
                    "folder": {"type": "string"},
                    "body": {"type": "string"},
                    "add_lines": {"type": "array", "items": {"type": "string"}},
                    "replace_lines": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {"old": {"type": "string"}, "new": {"type": "string"}},
                            "required": ["old", "new"],
                            "additionalProperties": False,
                        },
                    },
                    "remove_lines": {"type": "array", "items": {"type": "string"}},
                    "section_heading": {"type": "string"},
                },
                "required": ["op", "slug"],
                "additionalProperties": False,
            },
        },
        "owner_requests": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "page": {"type": "string"},
                    "action": {"type": "string", "enum": ["correct", "remove"]},
                    "quote": {"type": "string"},
                    "targets": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["page", "action", "quote"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["page_ops", "owner_requests"],
    "additionalProperties": False,
}


@dataclass
class PagedV2Section:
    slug: str
    folder: str | None
    updated: str | None
    owner: bool
    body: str
    raw_section: str | None = None
    dirty: bool = False


def parse_paged_v2_document(markdown: str) -> list[PagedV2Section]:
    """Parse a paged `<!-- PAGE: ... -->` document while retaining raw slices for byte-exact preservation."""
    matches = list(_PAGE_MARKER_RE.finditer(markdown))
    if not matches:
        return []
    pages: list[PagedV2Section] = []
    seen: set[str] = set()
    for idx, match in enumerate(matches):
        parts = [part.strip() for part in match.group(1).split("|") if part.strip()]
        if not parts:
            return []
        slug = parts[0].lower()
        if not _SLUG_RE.fullmatch(slug) or slug in seen:
            return []
        seen.add(slug)
        folder: str | None = None
        updated: str | None = None
        owner = False
        seen_keys: set[str] = set()
        for token in parts[1:]:
            lowered = token.lower()
            if lowered == "owner":
                if "owner" in seen_keys:
                    return []
                seen_keys.add("owner")
                owner = True
            elif lowered.startswith("folder:"):
                if slug in CORE_PAGES or "folder" in seen_keys:
                    return []
                seen_keys.add("folder")
                cand = token.split(":", 1)[1].strip().lower()
                if not re.fullmatch(r"[a-z]+", cand):
                    return []
                folder = cand if cand in _VALID_FOLDERS else "notes"
            elif lowered.startswith("updated:"):
                val = token.split(":", 1)[1].strip()
                if "updated" in seen_keys or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", val):
                    return []
                seen_keys.add("updated")
                updated = val
            else:
                return []
        if slug not in CORE_PAGES and folder is None:
            folder = "notes"
        end_offset = matches[idx + 1].start() if idx + 1 < len(matches) else len(markdown)
        raw_section = markdown[match.start() : end_offset]
        body = markdown[match.end() : end_offset].replace("\r\n", "\n").strip()
        pages.append(
            PagedV2Section(
                slug=slug,
                folder=folder,
                updated=updated,
                owner=owner,
                body=body,
                raw_section=raw_section,
                dirty=False,
            )
        )
    return pages


def is_valid_paged_v2_document(markdown: str) -> bool:
    pages = parse_paged_v2_document(markdown)
    return bool(pages) and set(CORE_PAGES).issubset({p.slug for p in pages})


def _clean_body(body: str) -> str:
    lines = [
        line
        for line in body.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        if not re.match(r"^<!--\s*PAGE:", line)
    ]
    return "\n".join(lines).strip()


def _format_dirty_section(page: PagedV2Section, eol: str) -> str:
    parts = [page.slug]
    if page.slug not in CORE_PAGES:
        parts.append(f"folder: {page.folder or 'notes'}")
    if page.updated:
        parts.append(f"updated: {page.updated}")
    if page.owner:
        parts.append("owner")
    marker = f"<!-- PAGE: {' | '.join(parts)} -->"
    body = _clean_body(page.body).replace("\n", eol)
    return f"{marker}{eol}{body}"


def serialize_paged_v2_pages(pages: list[PagedV2Section], *, base_markdown: str = "") -> str:
    """Serialize dirty/new pages while preserving untouched pages byte-for-byte."""
    eol = "\r\n" if "\r\n" in base_markdown else "\n"
    sep = eol + eol
    chunks: list[str] = []
    for idx, page in enumerate(pages):
        is_last = idx == len(pages) - 1
        if not page.dirty and page.raw_section is not None:
            raw = page.raw_section
            chunks.append(raw + sep if (not is_last and not raw.endswith(("\n", "\r"))) else raw)
        else:
            chunks.append(_format_dirty_section(page, eol) + (eol if is_last else sep))
    return "".join(chunks)


def _norm_bullet(line: str) -> str:
    return re.sub(r"^\s*[-*+]\s+", "", line.strip()).strip().lower()


def _format_bullet(line: str) -> str:
    stripped = line.strip()
    if not stripped:
        return ""
    if stripped.startswith(("#", "- ", "* ", "+ ")):
        return stripped
    return f"- {stripped}"


_STANDALONE_WIKI_LINK_RE = re.compile(r"^\[\[[^\[\]\r\n]+\]\]$")


def _body_statement_norms(body: str) -> set[str]:
    norms: set[str] = set()
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "<!--", "```", "~~~")):
            continue
        inner = re.sub(r"^\s*[-*+]\s+", "", stripped).strip()
        if not inner or _STANDALONE_WIKI_LINK_RE.match(inner):
            continue
        norms.add(_norm_bullet(stripped))
    return norms


def _has_affirmative_delete_intent(text: str) -> bool:
    if not text:
        return False
    cleaned = _NEGATED_DELETE_RE.sub(" ", _norm_apostrophes(text))
    return bool(_DELETE_INTENT_RE.search(cleaned))


def _quote_is_negated_in_message(quote_norm: str, msg_norm: str) -> bool:
    start = 0
    found = False
    while True:
        idx = msg_norm.find(quote_norm, start)
        if idx < 0:
            break
        found = True
        prefix = msg_norm[max(0, idx - 24) : idx]
        if not _NEGATED_DELETE_RE.search(prefix + quote_norm):
            return False
        start = idx + 1
    return found


def _word_set_protected_by_keep_clause(messages: list[str], target_words: set[str]) -> bool:
    if not target_words:
        return False
    protected = False
    affirmed = False
    for raw in messages:
        msg = " ".join(_norm_apostrophes(raw).lower().split())
        for_keep = _NEGATED_KEEP_RE.sub(" ", msg)
        for match in _KEEP_CLAUSE_RE.finditer(for_keep):
            clause = re.split(r"[,;.]|\b(?:and|but)\b", match.group(1), maxsplit=1)[0]
            if _meaningful_words(clause) & target_words:
                protected = True
        stripped = _NEGATED_DELETE_RE.sub(" ", msg)
        for match in _AFFIRMATIVE_DELETE_CLAUSE_RE.finditer(stripped):
            clause = re.split(r"[,;.]|\b(?:keep|preserve|retain|but)\b", match.group(1), maxsplit=1)[0]
            if _meaningful_words(clause) & target_words:
                affirmed = True
    return protected and not affirmed


def _target_protected_by_keep_clause(messages: list[str] | None, slug: str, page_body: str = "") -> bool:
    if not messages:
        return False
    for line in page_body.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            if _word_set_protected_by_keep_clause(messages, _meaningful_words(stripped)):
                return True
    slug_words = _meaningful_words(slug.replace("-", " "))
    if _word_set_protected_by_keep_clause(messages, slug_words):
        return True
    return _word_set_protected_by_keep_clause(messages, slug_words | _meaningful_words(page_body))


def _page_scoped_as_locator(messages: list[str], slug: str) -> bool:
    raw_words = {
        tok for tok in re.findall(r"[a-z0-9]{3,}", slug.replace("-", " ").lower()) if tok not in _QUOTE_STOPWORDS
    }
    raw_words |= _meaningful_words(slug.replace("-", " "))
    if not raw_words:
        return False
    joined = "|".join(re.escape(w) for w in sorted(raw_words))
    pat = re.compile(
        rf"\b(?:forget|delete|remove|erase|drop|clear)\s+"
        rf"(?!all\b|everything\b|my\s+(?:entire|whole|full)\b)"
        rf"[^,.;?!]{{1,60}}?\s+(?:from|on|in|under|inside)\s+(?:my\s+|the\s+)?(?:{joined})\b",
        re.I,
    )
    return any(pat.search(_norm_apostrophes(m)) for m in messages)


@dataclass
class _VerifiedOwnerRequests:
    actions: dict[str, set[str]]
    targets: dict[str, set[str]]
    has_explicit_targets: set[str]
    quotes: dict[str, list[str]]

    def get(self, slug: str, default: set[str] | None = None) -> set[str]:
        return self.actions.get(slug, set() if default is None else default)

    def __contains__(self, slug: str) -> bool:
        return slug in self.actions


def _has_non_latin_letters(text: str) -> bool:
    """True only for actual non-Latin alphabetic letters (never emoji or curly punctuation like `🙂` / `’`)."""
    return any(ord(ch) > 0x024F and unicodedata.category(ch).startswith("L") for ch in text)


def _verified_owner_requests(
    owner_requests: list[MemoryOwnerRequest],
    owner_messages: list[str] | None,
    mode: Literal["chat", "edit", "import"],
    by_slug: dict[str, PagedV2Section],
) -> _VerifiedOwnerRequests:
    actions: dict[str, set[str]] = {}
    targets: dict[str, set[str]] = {}
    has_explicit_targets: set[str] = set()
    quotes: dict[str, list[str]] = {}
    if mode == "import" or not owner_requests:
        return _VerifiedOwnerRequests(actions, targets, has_explicit_targets, quotes)
    normalized_msgs = [
        " ".join(_norm_apostrophes(msg).lower().split()) for msg in (owner_messages or []) if msg.strip()
    ]
    for req in owner_requests:
        quote_norm = " ".join(_norm_apostrophes(req.quote).lower().split())
        has_non_latin = _has_non_latin_letters(quote_norm)
        explicit = [
            fact_key_of(_norm_apostrophes(t))
            for t in (req.targets or [])
            if t.strip() and fact_key_of(_norm_apostrophes(t))
        ]
        exact_full_msg = bool(owner_messages) and any(msg == quote_norm for msg in normalized_msgs)
        short_exact_correct = req.action == "correct" and bool(explicit) and exact_full_msg and len(quote_norm) >= 2
        if not short_exact_correct and (
            len(quote_norm) < 4 or (not _meaningful_words(quote_norm) and not has_non_latin)
        ):
            continue
        if _KEEP_ONLY_RE.match(quote_norm) and not _has_affirmative_delete_intent(quote_norm):
            continue
        if _NEGATED_DELETE_RE.search(quote_norm) and not _has_affirmative_delete_intent(quote_norm):
            continue
        if _is_pure_addition_request(quote_norm):
            continue
        if req.action == "remove" and not (
            _has_affirmative_delete_intent(quote_norm) or _REMOVAL_STOP_PHRASE_RE.search(quote_norm)
        ):
            continue
        slug = req.page.strip().lower()
        if owner_messages is not None:
            matching_msgs = [msg for msg in normalized_msgs if quote_norm in msg]
            if not matching_msgs:
                continue
            if all(_quote_is_negated_in_message(quote_norm, msg) for msg in matching_msgs):
                continue
            if all(_is_pure_addition_request(msg) for msg in matching_msgs):
                continue
            if not explicit and _word_set_protected_by_keep_clause(
                owner_messages, _meaningful_words(slug.replace("-", " "))
            ):
                continue
            if req.action == "correct" and all(
                (_KEEP_ONLY_RE.match(msg) or _NEGATED_DELETE_RE.search(msg) or _is_pure_addition_request(msg))
                and not _has_affirmative_delete_intent(msg)
                for msg in matching_msgs
            ):
                continue
        if slug in by_slug and owner_messages is not None and slug != "memory":
            target_words = _meaningful_words(slug.replace("-", " ")) | _meaningful_words(by_slug[slug].body)
            quote_and_msgs = quote_norm + " " + " ".join(normalized_msgs)
            clear_all = bool(_GLOBAL_CLEAR_ALL_RE.search(_NEGATED_DELETE_RE.sub(" ", quote_and_msgs)))
            quote_words = _meaningful_words(quote_norm)
            if (
                not clear_all
                and quote_words
                and not (quote_words & target_words)
                and not (_facets_of(quote_norm) & _facets_of(by_slug[slug].body))
            ):
                other_page_words: set[str] = set()
                for other_slug, other_page in by_slug.items():
                    if other_slug != slug and other_slug not in CORE_PAGES:
                        other_page_words |= _meaningful_words(other_slug.replace("-", " "))
                        other_page_words |= _meaningful_words(other_page.body)
                if quote_words & other_page_words and (
                    req.action == "remove" or _has_affirmative_delete_intent(quote_norm)
                ):
                    continue
        actions.setdefault(slug, set()).add(req.action)
        quotes.setdefault(slug, []).append(req.quote)
        if explicit:
            has_explicit_targets.add(slug)
            tset = targets.setdefault(slug, set())
            for item in explicit:
                if owner_messages is None or not _word_set_protected_by_keep_clause(
                    owner_messages, _meaningful_words(item)
                ):
                    tset.add(item)
    return _VerifiedOwnerRequests(actions, targets, has_explicit_targets, quotes)


def _owner_mentions_target(
    owner_messages: list[str] | None,
    slug: str,
    removed_lines: list[str],
    *,
    added_lines: list[str] | None = None,
    allow_edit_without_delete_verb: bool = False,
) -> bool:
    if not owner_messages:
        return False
    if _target_protected_by_keep_clause(owner_messages, slug, "\n".join(removed_lines)):
        return False
    combined = " ".join(_norm_apostrophes(m) for m in owner_messages).lower()
    cleaned_clauses = _KEEP_CLAUSE_RE.sub(
        " ",
        _NEGATED_KEEP_RE.sub(" forget ", _NEGATED_DELETE_RE.sub(" ", combined)),
    )
    if _GLOBAL_CLEAR_ALL_RE.search(cleaned_clauses):
        return True
    has_correction = bool(
        re.search(
            r"\b(?:instead|actually|changed|moved|now|not|anymore|no\s+longer|update|correct|replace|change|edit|fix|rename|switch|swap|rewrite|shorten|trim)\b",
            cleaned_clauses,
            re.I,
        )
    )
    if removed_lines and not _has_affirmative_delete_intent(combined) and not has_correction:
        return False
    owner_words = _meaningful_words(cleaned_clauses)
    if not owner_words:
        return False
    if not removed_lines:
        added_words: set[str] = set()
        for line in added_lines or []:
            added_words |= _meaningful_words(line)
        return bool(owner_words & added_words)
    clauses = _destructive_clauses_of(owner_messages)
    active_text = " ".join(clauses) if clauses else cleaned_clauses
    slug_words = _meaningful_words(slug.replace("-", " "))
    locator_scoped = _page_scoped_as_locator(owner_messages, slug)
    scoped_words = _meaningful_words(active_text) - (slug_words if locator_scoped else set())
    non_empty_removed = [line for line in removed_lines if line.strip() and not line.lstrip().startswith("#")]
    if non_empty_removed and all(
        (not _meaningful_words(line)) or bool(_meaningful_words(line) & scoped_words) for line in non_empty_removed
    ):
        return True
    return _is_whole_page_removal_authorized(owner_messages, slug)


_HYPERNYM_ALLOWLIST = frozenset(
    {
        "job",
        "work",
        "employer",
        "career",
        "role",
        "flower",
        "address",
        "city",
        "home",
        "location",
        "game",
        "hobby",
        "sport",
        "food",
        "meat",
        "diet",
        "gym",
        "pet",
        "car",
        "age",
        "birthday",
        "name",
    }
)
_DISJOINT_TOPIC_WORDS = frozenset(
    {
        "trip",
        "travel",
        "flight",
        "vacation",
        "recipe",
        "cooking",
        "gardening",
        "podcast",
        "book",
        "movie",
        "music",
        "finance",
        "health",
        "medical",
        "project",
        "shopping",
    }
)
_GENERIC_PAIR_VERBS = frozenset(
    {
        "speak",
        "play",
        "like",
        "love",
        "enjoy",
        "use",
        "own",
        "has",
        "have",
        "make",
        "take",
        "see",
        "go",
        "read",
        "watch",
        "buy",
        "sell",
        "want",
        "need",
        "know",
        "think",
        "feel",
        "keep",
        "hold",
        "drive",
        "train",
    }
)
_STATE_TRANSITION_PAIRS: tuple[tuple[re.Pattern[str], re.Pattern[str]], ...] = (
    (
        re.compile(r"\b(?:broke\s+up|split\s+up|divorced|separated)\b", re.I),
        re.compile(r"\b(?:single|unmarried|divorced|separated|no\s+longer\s+dating)\b", re.I),
    ),
)
# Strictly single-valued direct slots ONLY (no birthplace/born, no speculative car-sale/diet/relationship).
_UPDATE_FACET_GROUPS: tuple[frozenset[str], ...] = (
    frozenset(
        {
            "live",
            "living",
            "moved",
            "moving",
            "resident",
            "residence",
            "city",
            "town",
            "apartment",
            "home",
            "address",
            "relocation",
            "relocated",
        }
    ),
    frozenset({"work", "working", "job", "employer", "company", "role", "title", "employed", "career"}),
    frozenset({"age", "aged", "year", "turned"}),
)
# Pending-only conflict slots: NEVER auto-replace, ONLY detect contradictory side-by-side appends.
_PENDING_CONFLICT_ONLY_GROUPS: tuple[frozenset[str], ...] = (
    frozenset({"vegetarian", "vegan", "pescatarian", "chicken", "meat", "beef", "pork", "carnivore", "diet"}),
    frozenset({"dating", "single", "married", "divorced", "spouse", "partner", "boyfriend", "girlfriend"}),
)


class MemoryPendingConflict(BaseModel):
    """Unconfirmed replacement or same-slot conflict staged for explicit owner confirmation."""

    model_config = ConfigDict(extra="forbid")
    id: str = Field(min_length=1, max_length=128)
    page: str = Field(min_length=1, max_length=64)
    existing: str = Field(min_length=1, max_length=2_000)
    proposed: str = Field(min_length=1, max_length=2_000)
    base_revision_hash: str = Field(min_length=1, max_length=64)
    base_updated: str | None = None
    question: str = Field(min_length=1, max_length=2_400)


class PendingClarificationRequired(Exception):
    """Raised when an unconfirmed replacement/conflict needs owner confirmation and caller supplied no pending collector."""

    def __init__(self, conflicts: list[MemoryPendingConflict], safe_markdown: str) -> None:
        self.conflicts = conflicts
        self.safe_markdown = safe_markdown
        super().__init__(f"pending_clarification:{conflicts[0].page if conflicts else 'memory'}")


def _fnv1a64_hex(text: str) -> str:
    """Canonical cross-language 64-bit FNV-1a over UTF-8 bytes (matches TypeScript & HR backend)."""
    h = 0xCBF29CE484222325
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"


def _statement_revision_hash(slug: str, statement: str) -> str:
    """Canonical statement revision hash bound to (page slug, exact trimmed statement line)."""
    payload = slug.strip().lower() + "\n" + statement.strip()
    return f"s1:{_fnv1a64_hex(payload)}"


def _page_content_hash(body: str) -> str:
    return _fnv1a64_hex(_clean_body(body).replace("\r\n", "\n").strip())


def _canonical_statement_key(line: str) -> str:
    """Symbol-preserving canonical statement key (exact parity with `fact_key_of`, so `Uses C` != `Uses C++`)."""
    raw = re.sub(r"^\s*(?:[-*+]|\d+\.)\s+", "", _norm_apostrophes(line.strip()))
    return fact_key_of(raw)


def _body_canonical_map(body: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "<!--", "```", "~~~")):
            continue
        inner = re.sub(r"^\s*[-*+]\s+", "", stripped).strip()
        if not inner or _STANDALONE_WIKI_LINK_RE.match(inner):
            continue
        k = _canonical_statement_key(stripped)
        if k and k not in out:
            out[k] = stripped
    return out


def _body_canonical_counts(body: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "<!--", "```", "~~~")):
            continue
        inner = re.sub(r"^\s*[-*+]\s+", "", stripped).strip()
        if not inner or _STANDALONE_WIKI_LINK_RE.match(inner):
            continue
        k = _canonical_statement_key(stripped)
        if k:
            counts[k] = counts.get(k, 0) + 1
    return counts


def _body_canonical_keys(body: str) -> set[str]:
    return set(_body_canonical_map(body).keys())


_NUMBER_WORD_VALUES: dict[str, str] = {
    # English cardinals & ordinals
    "zero": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
    "ten": "10",
    "eleven": "11",
    "twelve": "12",
    "thirteen": "13",
    "fourteen": "14",
    "fifteen": "15",
    "sixteen": "16",
    "seventeen": "17",
    "eighteen": "18",
    "nineteen": "19",
    "twenty": "20",
    "thirty": "30",
    "forty": "40",
    "fifty": "50",
    "sixty": "60",
    "seventy": "70",
    "eighty": "80",
    "ninety": "90",
    "hundred": "100",
    "first": "1",
    "second": "2",
    "third": "3",
    "fourth": "4",
    "fifth": "5",
    "sixth": "6",
    "seventh": "7",
    "eighth": "8",
    "ninth": "9",
    "tenth": "10",
    # Spanish (exclude indefinite articles un/una and English collision "once")
    "cero": "0",
    "uno": "1",
    "dos": "2",
    "tres": "3",
    "cuatro": "4",
    "cinco": "5",
    "seis": "6",
    "siete": "7",
    "ocho": "8",
    "nueve": "9",
    "diez": "10",
    "doce": "12",
    "trece": "13",
    "catorce": "14",
    "quince": "15",
    "veinte": "20",
    "veintiuno": "21",
    "veintidós": "22",
    "veintidos": "22",
    "veintitrés": "23",
    "veintitres": "23",
    "veinticuatro": "24",
    "veinticinco": "25",
    "veintiséis": "26",
    "veintiseis": "26",
    "veintisiete": "27",
    "veintiocho": "28",
    "veintinueve": "29",
    "treinta": "30",
    "cuarenta": "40",
    "cincuenta": "50",
    "primero": "1",
    "primera": "1",
    "segundo": "2",
    "segunda": "2",
    "tercero": "3",
    "tercera": "3",
    # French (exclude un/une)
    "zéro": "0",
    "deux": "2",
    "trois": "3",
    "quatre": "4",
    "cinq": "5",
    "sept": "7",
    "huit": "8",
    "neuf": "9",
    "dix": "10",
    "onze": "11",
    "douze": "12",
    "treize": "13",
    "quatorze": "14",
    "quinze": "15",
    "vingt": "20",
    "trente": "30",
    "quarante": "40",
    "cinquante": "50",
    "premier": "1",
    "première": "1",
    "premiere": "1",
    "deuxième": "2",
    "deuxieme": "2",
    "troisième": "3",
    "troisieme": "3",
    # German (exclude ein/eine/einen and English collision "elf")
    "null": "0",
    "eins": "1",
    "zwei": "2",
    "drei": "3",
    "vier": "4",
    "fünf": "5",
    "funf": "5",
    "sechs": "6",
    "sieben": "7",
    "acht": "8",
    "neun": "9",
    "zehn": "10",
    "zwölf": "12",
    "zwolf": "12",
    "zwanzig": "20",
    "dreißig": "30",
    "dreissig": "30",
    "erste": "1",
    "zweite": "2",
    "dritte": "3",
    # Hindi (Devanagari)
    "शून्य": "0",
    "एक": "1",
    "दो": "2",
    "तीन": "3",
    "चार": "4",
    "पांच": "5",
    "पाँच": "5",
    "छह": "6",
    "सात": "7",
    "आठ": "8",
    "नौ": "9",
    "दस": "10",
    "ग्यारह": "11",
    "बारह": "12",
    "बीस": "20",
    "इक्कीस": "21",
    "पच्चीस": "25",
    "तीस": "30",
    "इकतीस": "31",
    "चालीस": "40",
    "पचास": "50",
    "पहला": "1",
    "पहली": "1",
    "दूसरा": "2",
    "दूसरी": "2",
    "तीसरा": "3",
    "तीसरी": "3",
    # Arabic
    "صفر": "0",
    "واحد": "1",
    "واحدة": "1",
    "اثنان": "2",
    "اثنين": "2",
    "ثلاثة": "3",
    "ثلاث": "3",
    "أربعة": "4",
    "اربعة": "4",
    "أربع": "4",
    "اربع": "4",
    "خمسة": "5",
    "خمس": "5",
    "ستة": "6",
    "ست": "6",
    "سبعة": "7",
    "سبع": "7",
    "ثمانية": "8",
    "ثمان": "8",
    "تسعة": "9",
    "تسع": "9",
    "عشرة": "10",
    "عشر": "10",
    "عشرون": "20",
    "عشرين": "20",
    "ثلاثون": "30",
    "ثلاثين": "30",
    "أول": "1",
    "اول": "1",
    "ثاني": "2",
    "ثالث": "3",
}
_TENS_VALUES: frozenset[str] = frozenset({"20", "30", "40", "50", "60", "70", "80", "90"})
_ONES_VALUES: frozenset[str] = frozenset({"1", "2", "3", "4", "5", "6", "7", "8", "9"})
_CJK_DIGIT_VALUES: dict[str, int] = {
    "零": 0,
    "〇": 0,
    "一": 1,
    "二": 2,
    "両": 2,
    "两": 2,
    "三": 3,
    "四": 4,
    "五": 5,
    "六": 6,
    "七": 7,
    "八": 8,
    "九": 9,
}
_CJK_NUM_RE = re.compile(r"[一二三四五六七八九]?十[一二三四五六七八九]?|[零〇一二両两三四五六七八九]")
_NUM_TOKEN_RE = re.compile(
    r"(?<!\S)-\d+(?:,\d{3})*(?:\.\d+)?(?:([kmb])(?![a-z0-9]))?|"
    r"\d+(?:,\d{3})*(?:\.\d+)?(?:([kmb])(?![a-z0-9]))?",
    re.I,
)


def _normalize_unicode_digits(text: str) -> str:
    nfkc = unicodedata.normalize("NFKC", text)
    return "".join(str(unicodedata.digit(ch)) if ch.isdecimal() else ch for ch in nfkc)


def _fold_diacritics(text: str) -> str:
    return "".join(ch for ch in unicodedata.normalize("NFD", text.lower()) if unicodedata.category(ch) != "Mn")


def _is_question_sentence(sentence: str) -> bool:
    trimmed = sentence.strip()
    if not trimmed:
        return False
    if trimmed.startswith("\u00bf"):
        return True
    idx = len(trimmed) - 1
    while idx >= 0:
        ch = trimmed[idx]
        cat = unicodedata.category(ch)
        if ch in " \t\r\n\"')]}….\u201d\u2019\u3002" or cat[0] in ("Z", "S") or cat == "Cf":
            idx -= 1
            continue
        return ch in ("?", "\uff1f", "\u061f")
    return False


def _extract_declarative_messages(scope_msgs: list[str]) -> list[str]:
    """Return non-question declarative sentences with real letter/digit content from `scope_msgs`."""
    out: list[str] = []
    for raw in scope_msgs:
        if not raw or not raw.strip():
            continue
        parts = [p.strip() for p in re.split(r"(?<=[.!?؟？])\s+|\n+", raw.strip()) if p.strip()]
        kept = [
            p
            for p in parts
            if not _is_question_sentence(p) and any(unicodedata.category(ch)[0] in ("L", "N") for ch in p)
        ]
        if kept:
            out.append(" ".join(kept))
    return out


def _parse_cjk_number(token: str) -> str | None:
    if "十" in token:
        left, _, right = token.partition("十")
        tens = _CJK_DIGIT_VALUES.get(left, 1) if left else 1
        ones = _CJK_DIGIT_VALUES.get(right, 0) if right else 0
        return str(tens * 10 + ones)
    val = _CJK_DIGIT_VALUES.get(token)
    return str(val) if val is not None else None


def _extract_number_items(text: str) -> list[frozenset[str]]:
    """Extract numeric values (ASCII/Unicode digits, comma/k/m/b forms, multilingual number words,
    and CJK numerals) as equivalence-class frozensets."""
    norm = _normalize_unicode_digits(_norm_apostrophes(text))
    items: list[frozenset[str]] = []
    for match in _NUM_TOKEN_RE.finditer(norm):
        raw = match.group(0).lower()
        suffix = (match.group(1) or match.group(2) or "").lower()
        base = raw[:-1] if suffix else raw
        clean = base.replace(",", "")
        if not clean:
            continue
        equiv = {clean}
        if suffix in ("k", "m", "b"):
            mult = {"k": 1_000, "m": 1_000_000, "b": 1_000_000_000}[suffix]
            try:
                scaled = float(clean) * mult
                equiv.add(str(int(scaled)) if scaled.is_integer() else str(scaled))
            except ValueError:
                pass
        items.append(frozenset(equiv))

    # Whitespace/punctuation split preserves Devanagari/Arabic combining marks while splitting hyphens.
    words = [w.lower() for w in re.findall(r"[^\s.,!?;:\-()\"'«»“”‘’؟？।。、]+", norm) if w]
    idx = 0
    while idx < len(words):
        w = words[idx]
        val = _NUMBER_WORD_VALUES.get(w)
        # Compound English/French ("thirty one", "vingt deux")
        if val in _TENS_VALUES and idx + 1 < len(words):
            nxt = _NUMBER_WORD_VALUES.get(words[idx + 1])
            if nxt in _ONES_VALUES:
                items.append(frozenset({str(int(val) + int(nxt))}))
                idx += 2
                continue
        # Compound Spanish ("treinta y uno")
        if val in _TENS_VALUES and idx + 2 < len(words) and words[idx + 1] == "y":
            nxt = _NUMBER_WORD_VALUES.get(words[idx + 2])
            if nxt in _ONES_VALUES:
                items.append(frozenset({str(int(val) + int(nxt))}))
                idx += 3
                continue
        # Compound Arabic ("واحد وثلاثون")
        if val in _ONES_VALUES and idx + 1 < len(words) and words[idx + 1].startswith("و"):
            tens = _NUMBER_WORD_VALUES.get(words[idx + 1][1:])
            if tens in _TENS_VALUES:
                items.append(frozenset({str(int(tens) + int(val))}))
                idx += 2
                continue
        if val is not None:
            items.append(frozenset({val}))
        idx += 1

    for match in _CJK_NUM_RE.finditer(norm):
        parsed = _parse_cjk_number(match.group(0))
        if parsed is not None:
            items.append(frozenset({parsed}))

    return items


def _extract_number_haystack(text: str) -> set[str]:
    out: set[str] = set()
    for item in _extract_number_items(text):
        out |= item
    return out


def _extract_proper_names(text: str) -> set[str]:
    """Extract cased proper names / entity values (non-initial capitalized words plus camelCase/acronyms)."""
    body = re.sub(r"^\s*(?:[-*+]|\d+\.)\s+", "", _norm_apostrophes(text).strip())
    toks = re.findall(r"[^\W_]+(?:['.:+-][^\W_]+)*[+#]*", body, re.UNICODE)
    out: set[str] = set()
    for idx, tok in enumerate(toks):
        clean = tok.rstrip(".:")
        if not clean or clean == "I":
            continue
        if idx > 0 and any(ch.isupper() for ch in clean):
            out.add(_fold_diacritics(clean))
        elif idx == 0 and any(ch.isupper() for ch in clean[1:]):
            out.add(_fold_diacritics(clean))
    return out


def _extract_folded_words(text: str) -> set[str]:
    norm = _norm_apostrophes(text)
    toks = re.findall(r"[^\W_]+(?:['.:+-][^\W_]+)*[+#]*", norm, re.UNICODE)
    out: set[str] = set()
    for tok in toks:
        clean = tok.rstrip(".:")
        if not clean:
            continue
        folded = _fold_diacritics(clean)
        out.add(folded)
        out.add(_stem_word(folded))
        if folded.endswith("'s"):
            base = folded[:-2]
            out.add(base)
            out.add(_stem_word(base))
        for part in re.split(r"['.:-]", folded):
            if part:
                out.add(part)
                out.add(_stem_word(part))
    return out


def _is_cjk_or_hangul(ch: str) -> bool:
    cp = ord(ch)
    return (
        0x3040 <= cp <= 0x30FF
        or 0x3400 <= cp <= 0x4DBF
        or 0x4E00 <= cp <= 0x9FFF
        or 0xAC00 <= cp <= 0xD7AF
        or 0xF900 <= cp <= 0xFAFF
    )


def _is_numeric_caseless_token(token: str, decl_nums: set[str]) -> bool:
    num_items = _extract_number_items(token)
    if not num_items or not all(item & decl_nums for item in num_items):
        return False
    stripped_cjk = _CJK_NUM_RE.sub("", token)
    rem_words = [
        w
        for w in re.findall(r"[^\s.,!?;:\-()\"'«»“”‘’؟？।。、]+", stripped_cjk)
        if w not in _NUMBER_WORD_VALUES and any(unicodedata.category(ch) == "Lo" for ch in w)
    ]
    return not rem_words


def _caseless_new_spans_grounded(
    old_raw: str,
    new_raw: str,
    decl_text: str,
    decl_nums: set[str],
) -> bool:
    """In caseless scripts (`Lo`: CJK, Arabic, Devanagari, Hangul, etc.), every newly introduced
    script word/span in `new_raw` relative to `old_raw` must appear in `decl_text` (or match `decl_nums`).

    Uses whole-word diffing for spaced caseless scripts (Arabic, Devanagari, Hebrew, etc.) so shared
    letters across different words never split a word apart, and character-level diffing inside
    unspaced/agglutinative CJK/Hangul tokens (e.g. `東京支社` -> `大阪支社`).
    """
    old_body = unicodedata.normalize("NFKC", re.sub(r"^\s*(?:[-*+]|\d+\.)\s+", "", old_raw.strip()))
    new_body = unicodedata.normalize("NFKC", re.sub(r"^\s*(?:[-*+]|\d+\.)\s+", "", new_raw.strip()))
    if not any(unicodedata.category(ch) == "Lo" for ch in new_body):
        return True
    decl_nfkc = unicodedata.normalize("NFKC", decl_text)
    word_re = re.compile(r"[^\s.,!?;:\-()\"'«»“”‘’؟？।。、]+")
    old_lo_words = {w for w in word_re.findall(old_body) if any(unicodedata.category(ch) == "Lo" for ch in w)}
    new_lo_words = [w for w in word_re.findall(new_body) if any(unicodedata.category(ch) == "Lo" for ch in w)]
    for word in new_lo_words:
        if word in old_lo_words or word in decl_nfkc:
            continue
        if _is_numeric_caseless_token(word, decl_nums):
            continue
        if any(_is_cjk_or_hangul(ch) for ch in word):
            matched_spans = False
            for tag, _i1, _i2, j1, j2 in difflib.SequenceMatcher(None, old_body, word, autojunk=False).get_opcodes():
                if tag not in ("replace", "insert"):
                    continue
                span = word[j1:j2].strip(" \t\r\n.,!?;:-()\"'«»“”‘’؟？।。、")
                if not span or not any(unicodedata.category(ch) == "Lo" for ch in span):
                    continue
                matched_spans = True
                if span in decl_nfkc or _is_numeric_caseless_token(span, decl_nums):
                    continue
                return False
            if matched_spans:
                continue
        return False
    return True


def _replacement_values_grounded(
    old_raw: str,
    new_raw: str,
    decl_msgs: list[str],
) -> bool:
    """True only if `decl_msgs` is non-empty and every new number, new proper name/entity value,
    or new caseless-script span introduced in `new_raw` (relative to `old_raw`) appears in `decl_msgs`."""
    if not decl_msgs:
        return False
    decl_text = " ".join(decl_msgs)
    old_nums = _extract_number_haystack(old_raw)
    decl_nums = _extract_number_haystack(decl_text)
    for num_item in _extract_number_items(new_raw):
        if num_item & old_nums:
            continue
        if not (num_item & decl_nums):
            return False

    old_words = _extract_folded_words(old_raw)
    decl_words = _extract_folded_words(decl_text)
    for name in _extract_proper_names(new_raw):
        if name in old_words or _stem_word(name) in old_words:
            continue
        if name not in decl_words and _stem_word(name) not in decl_words:
            return False

    return _caseless_new_spans_grounded(old_raw, new_raw, decl_text, decl_nums)


def _grounding_tokens(text: str) -> set[str]:
    norm_digits = _normalize_unicode_digits(text)
    out = _meaningful_words(norm_digits)
    out |= set(re.findall(r"\b\d+\b", norm_digits))
    for tok in re.findall(r"[^\W\d_]{3,}", norm_digits.lower(), re.UNICODE):
        if tok not in _QUOTE_STOPWORDS:
            out.add(_stem_word(tok))
            folded = _fold_diacritics(tok)
            if folded and folded not in _QUOTE_STOPWORDS:
                out.add(_stem_word(folded))
    return out


def _facets_of(text: str) -> set[int]:
    toks = _grounding_tokens(text)
    return {i for i, grp in enumerate(_UPDATE_FACET_GROUPS) if toks & grp}


def _append_conflict_facets_of(text: str) -> set[int]:
    toks = _grounding_tokens(text)
    out = _facets_of(text)
    for i, grp in enumerate(_PENDING_CONFLICT_ONLY_GROUPS):
        if toks & grp:
            out.add(len(_UPDATE_FACET_GROUPS) + i)
    return out


def _grounded_distinct_additions(scope_msgs: list[str], added_lines: list[str]) -> list[str]:
    """Script NEVER counts as evidence: a new line is grounded ONLY by shared words/numbers
    after normalizing curly quotes, dashes, ellipsis, and emoji away (or explicit state transition)."""
    combined_owner = " ".join(_norm_apostrophes(m) for m in scope_msgs)
    cleaned_owner = _KEEP_CLAUSE_RE.sub(
        " ", _NEGATED_KEEP_RE.sub(" forget ", _NEGATED_DELETE_RE.sub(" ", combined_owner))
    )
    owner_toks = _grounding_tokens(cleaned_owner)
    seen: set[str] = set()
    out: list[str] = []
    for added in added_lines:
        key = _canonical_statement_key(added)
        if not key or key in seen:
            continue
        seen.add(key)
        is_grounded = bool(_grounding_tokens(_norm_apostrophes(added)) & owner_toks) or any(
            o_re.search(combined_owner) and a_re.search(added) for o_re, a_re in _STATE_TRANSITION_PAIRS
        )
        if is_grounded:
            out.append(added)
    return out


def _is_compatible_replacement(
    removed_line: str,
    added_line: str,
) -> bool:
    rem_words = _meaningful_words(removed_line) - _GENERIC_PAIR_VERBS
    add_words = _meaningful_words(added_line) - _GENERIC_PAIR_VERBS
    if rem_words & add_words:
        return True
    rem_facets = _facets_of(removed_line)
    if rem_facets and (rem_facets & _facets_of(added_line)):
        return True
    return False


def _match_grounded_replacements_with_pairs(
    scope_msgs: list[str],
    added_lines: list[str],
    removed_list: list[str],
    explicit_targets: set[str] | None,
    before_raw_map: dict[str, str] | None = None,
) -> tuple[list[str], list[str], set[str], dict[str, str]]:
    decl_msgs = _extract_declarative_messages(scope_msgs)
    if not decl_msgs:
        return list(removed_list), [], set(), {}
    grounded_added = _grounded_distinct_additions(decl_msgs, added_lines)

    explicit_canon = {_canonical_statement_key(t) for t in explicit_targets} if explicit_targets is not None else None
    used_added: set[int] = set()
    matched_keys: set[str] = set()
    matched_pairs: dict[str, str] = {}
    unpaired: list[str] = []
    for rem in removed_list:
        rem_key = _canonical_statement_key(rem)
        rem_raw = before_raw_map.get(rem_key, rem) if before_raw_map is not None else rem
        if (
            explicit_canon is not None and rem_key not in explicit_canon and fact_key_of(rem) not in explicit_targets
        ) or _word_set_protected_by_keep_clause(scope_msgs, _meaningful_words(rem)):
            unpaired.append(rem)
            continue
        matched_idx = -1
        for idx, cand in enumerate(grounded_added):
            if idx in used_added:
                continue
            if _is_compatible_replacement(rem_raw, cand) and _replacement_values_grounded(rem_raw, cand, decl_msgs):
                matched_idx = idx
                break
        if matched_idx >= 0:
            used_added.add(matched_idx)
            matched_cand = grounded_added[matched_idx]
            matched_keys.add(_canonical_statement_key(matched_cand))
            matched_pairs[rem_key] = matched_cand
        else:
            unpaired.append(rem)
    unused_added = [cand for idx, cand in enumerate(grounded_added) if idx not in used_added]
    return unpaired, unused_added, matched_keys, matched_pairs


def _match_grounded_replacements(
    scope_msgs: list[str],
    added_lines: list[str],
    removed_list: list[str],
    explicit_targets: set[str] | None,
    before_raw_map: dict[str, str] | None = None,
) -> tuple[list[str], list[str], set[str]]:
    unpaired, unused_added, matched_keys, _ = _match_grounded_replacements_with_pairs(
        scope_msgs, added_lines, removed_list, explicit_targets, before_raw_map=before_raw_map
    )
    return unpaired, unused_added, matched_keys


def _unpaired_grounded_replacements(
    scope_msgs: list[str],
    added_lines: list[str],
    removed_list: list[str],
    explicit_targets: set[str] | None,
    before_raw_map: dict[str, str] | None = None,
) -> list[str]:
    return _match_grounded_replacements(
        scope_msgs, added_lines, removed_list, explicit_targets, before_raw_map=before_raw_map
    )[0]


def _destructive_clauses_of(messages: list[str]) -> list[str]:
    clauses: list[str] = []
    for raw in messages:
        cleaned = _KEEP_CLAUSE_RE.sub(
            " ", _NEGATED_KEEP_RE.sub(" forget ", _NEGATED_DELETE_RE.sub(" ", _norm_apostrophes(raw)))
        )
        for sent in re.split(r"[.!?;]+", cleaned):
            s = sent.strip()
            if not s:
                continue
            parts = [p.strip() for p in re.split(r"(?:,|\b(?:and|but)\b)", s, flags=re.I) if p.strip()]
            if len(parts) > 1 and any(_has_affirmative_delete_intent(p) for p in parts):
                for p in parts:
                    if _has_affirmative_delete_intent(p) or _REMOVAL_STOP_PHRASE_RE.search(p):
                        clauses.append(p)
            elif (
                _has_affirmative_delete_intent(s)
                or _REMOVAL_STOP_PHRASE_RE.search(s)
                or re.search(
                    r"\b(?:instead|actually|changed|moved|now|not|anymore|no\s+longer|update|correct|replace|change|edit|fix|rename|switch|swap|rewrite|shorten|trim)\b",
                    s,
                    re.I,
                )
            ):
                clauses.append(s)
    return clauses


def _is_whole_page_removal_authorized(owner_messages: list[str], slug: str) -> bool:
    combined = " ".join(_norm_apostrophes(m) for m in owner_messages).lower()
    cleaned = _KEEP_CLAUSE_RE.sub(" ", _NEGATED_KEEP_RE.sub(" forget ", _NEGATED_DELETE_RE.sub(" ", combined)))
    if _GLOBAL_CLEAR_ALL_RE.search(cleaned):
        return True
    if slug == "memory":
        return False
    slug_words = _meaningful_words(slug.replace("-", " "))
    raw_slug_words = (
        {tok for tok in re.findall(r"[a-z0-9]{3,}", slug.replace("-", " ").lower()) if tok not in _QUOTE_STOPWORDS}
        | slug_words
        | {slug.lower(), slug.replace("-", " ").lower()}
    )
    if not raw_slug_words:
        return False
    if _word_set_protected_by_keep_clause(owner_messages, slug_words):
        return False
    if _page_scoped_as_locator(owner_messages, slug):
        return False
    joined = "|".join(re.escape(w) for w in sorted(raw_slug_words, key=len, reverse=True))
    whole_re = re.compile(
        rf"\b(?:forget|delete|remove|erase|clear|wipe|drop|reset)\s+"
        rf"(?:(?:everything|anything)\s+(?:about|in|on)\s+|all\s+(?:of\s+)?(?:my\s+|the\s+)?)?"
        rf"(?:my\s+|the\s+)?(?:entire\s+|whole\s+|full\s+)?(?:saved\s+)?"
        rf"(?:{joined})(?:\s+(?:page|notes?|section|list|facts?|items?|entries))?"
        rf"(?=\s*(?:$|[,.;?!]|\b(?:from|in|of|now|please|too|completely|forever|entirely|altogether|but|and)\b))",
        re.I,
    )
    return any(
        whole_re.search(
            _KEEP_CLAUSE_RE.sub(
                " ", _NEGATED_KEEP_RE.sub(" forget ", _NEGATED_DELETE_RE.sub(" ", _norm_apostrophes(m)))
            )
        )
        for m in owner_messages
    )


def _unverified_removed_statements(
    existing: PagedV2Section,
    removed_list: list[str],
    *,
    owner_messages: list[str] | None,
    verified: _VerifiedOwnerRequests,
    by_slug: dict[str, PagedV2Section] | None = None,
    added_lines: list[str] | None = None,
    is_pure_remove: bool = False,
) -> list[str]:
    """Return any removed statement NOT authorized by owner scope (targets narrow, never grant)."""
    slug = existing.slug
    if not removed_list or slug == "feed" or owner_messages is None:
        return []
    scope_msgs = owner_messages if owner_messages else (verified.quotes.get(slug) or [])
    if scope_msgs and all(_is_pure_addition_request(m) for m in scope_msgs):
        return list(removed_list)
    page_actions = verified.get(slug, set())
    is_correct_only = "correct" in page_actions and "remove" not in page_actions
    has_delete_or_stop = any(
        _has_affirmative_delete_intent(m) or bool(_REMOVAL_STOP_PHRASE_RE.search(_norm_apostrophes(m)))
        for m in scope_msgs
    )
    before_raw_map = _body_canonical_map(existing.body)
    if (is_correct_only and not is_pure_remove and bool(added_lines or [])) or (
        (is_correct_only or not has_delete_or_stop) and not any(_has_affirmative_delete_intent(m) for m in scope_msgs)
    ):
        explicit_set = verified.targets.get(slug, set()) if slug in verified.has_explicit_targets else None
        if not is_pure_remove and (added_lines or []):
            unpaired = _unpaired_grounded_replacements(
                scope_msgs,
                added_lines or [],
                removed_list,
                explicit_set,
                before_raw_map=before_raw_map,
            )
            if not unpaired:
                return []
            if is_correct_only or not has_delete_or_stop:
                return unpaired
        elif not has_delete_or_stop:
            return list(removed_list)

    if not is_pure_remove and bool(added_lines or []):
        decl_msgs = _extract_declarative_messages(scope_msgs)
        if not decl_msgs:
            return list(removed_list)
        ungrounded_vals = [
            rem
            for rem in removed_list
            if not any(
                _replacement_values_grounded(before_raw_map.get(_canonical_statement_key(rem), rem), cand, decl_msgs)
                for cand in (added_lines or [])
            )
        ]
        if ungrounded_vals:
            return ungrounded_vals

    combined = " ".join(_norm_apostrophes(m) for m in scope_msgs).lower()
    cleaned = _KEEP_CLAUSE_RE.sub(" ", _NEGATED_KEEP_RE.sub(" forget ", _NEGATED_DELETE_RE.sub(" ", combined)))
    has_intent = (
        _has_affirmative_delete_intent(combined)
        or bool(_REMOVAL_STOP_PHRASE_RE.search(combined))
        or bool(
            re.search(
                r"\b(?:instead|actually|changed|moved|now|not|anymore|no\s+longer|update|correct|replace|change|edit|fix|rename|switch|swap|rewrite|shorten|trim)\b",
                cleaned,
                re.I,
            )
        )
    )
    if not has_intent:
        return list(removed_list)
    if not (added_lines or []) and not has_delete_or_stop:
        return list(removed_list)

    whole_page = _is_whole_page_removal_authorized(scope_msgs, slug)
    has_explicit = slug in verified.has_explicit_targets
    explicit_allowed = verified.targets.get(slug, set())
    slug_words = _meaningful_words(slug.replace("-", " "))
    clauses = _destructive_clauses_of(scope_msgs)
    active_text = " ".join(clauses) if clauses else cleaned
    locator_scoped = _page_scoped_as_locator(scope_msgs, slug)
    owner_words = _meaningful_words(active_text) - (slug_words if locator_scoped else set())

    existing_lines = [
        line.strip() for line in existing.body.splitlines() if line.strip() and not line.lstrip().startswith("#")
    ]
    match_owner_words = owner_words if has_delete_or_stop else (owner_words - _GENERIC_PAIR_VERBS)
    direct_matches = {
        fact_key_of(line)
        for line in existing_lines
        if fact_key_of(line)
        and (
            (_meaningful_words(line) if has_delete_or_stop else (_meaningful_words(line) - _GENERIC_PAIR_VERBS))
            & match_owner_words
        )
    }

    if whole_page and not has_explicit:
        return [
            line for line in removed_list if _word_set_protected_by_keep_clause(scope_msgs, _meaningful_words(line))
        ]
    if whole_page and has_explicit:
        return [
            line
            for line in removed_list
            if fact_key_of(line) not in explicit_allowed
            or _word_set_protected_by_keep_clause(scope_msgs, _meaningful_words(line))
        ]
    if direct_matches:
        allowed = (explicit_allowed & direct_matches) if has_explicit else direct_matches
        return [
            line
            for line in removed_list
            if fact_key_of(line) not in allowed
            or _word_set_protected_by_keep_clause(scope_msgs, _meaningful_words(line))
        ]
    if is_correct_only and not (added_lines or []) and not direct_matches:
        return list(removed_list)
    if owner_words:
        if by_slug is not None:
            other_words: set[str] = set()
            for other_slug, other_page in by_slug.items():
                if other_slug != slug and other_slug not in CORE_PAGES:
                    other_words |= _meaningful_words(other_slug.replace("-", " "))
                    other_words |= _meaningful_words(other_page.body)
            if owner_words & other_words:
                return list(removed_list)
        before_words = slug_words | _meaningful_words(existing.body)
        if any(tok in _DISJOINT_TOPIC_WORDS and tok not in before_words for tok in owner_words):
            return list(removed_list)
        has_hypernym = bool(owner_words & _HYPERNYM_ALLOWLIST)
        if (len(owner_words) == 1 and not (owner_words & (before_words | _HYPERNYM_ALLOWLIST))) or not has_hypernym:
            return list(removed_list)
    if has_explicit:
        if is_correct_only and not (added_lines or []):
            return list(removed_list)
        if not has_delete_or_stop and not (added_lines or []):
            return list(removed_list)
        return [
            line
            for line in removed_list
            if fact_key_of(_norm_apostrophes(line)) not in explicit_allowed
            or _word_set_protected_by_keep_clause(scope_msgs, _meaningful_words(line))
        ]
    return list(removed_list)


def _rebuild_body_from_original(
    original_body: str,
    *,
    removed_keys: set[str],
    unverified_keys: set[str],
    matched_pairs: dict[str, str],
    added_lines_raw: list[str],
    blocked_added_keys: set[str],
    owner_messages: list[str],
) -> str:
    """Build output body strictly from ORIGINAL `original_body` applying ONLY approved edits."""
    grounded_add_keys = {
        _canonical_statement_key(line) for line in _grounded_distinct_additions(owner_messages, added_lines_raw)
    }
    matched_add_keys = {_canonical_statement_key(v) for v in matched_pairs.values()}
    handled_removed: set[str] = set()
    out_lines: list[str] = []
    for orig_line in original_body.splitlines():
        k = _canonical_statement_key(orig_line)
        if k and k in removed_keys and k not in unverified_keys:
            if k not in handled_removed:
                handled_removed.add(k)
                replacement = matched_pairs.get(k)
                if replacement:
                    out_lines.append(_format_bullet(replacement))
            continue
        out_lines.append(orig_line)

    surviving_keys: set[str] = set()
    surviving_facets: set[int] = set()
    for line in out_lines:
        k = _canonical_statement_key(line)
        if k:
            surviving_keys.add(k)
            surviving_facets |= _append_conflict_facets_of(line)

    approved_adds: list[str] = []
    for raw_add in added_lines_raw:
        k = _canonical_statement_key(raw_add)
        if (
            not k
            or k in surviving_keys
            or k in matched_add_keys
            or k in blocked_added_keys
            or k not in grounded_add_keys
        ):
            continue
        if _append_conflict_facets_of(raw_add) & surviving_facets:
            continue
        surviving_keys.add(k)
        approved_adds.append(_format_bullet(raw_add))

    if approved_adds:
        out_lines.extend(approved_adds)
    return _clean_body("\n".join(out_lines))


def _check_op_authority(
    op: MemoryPageDeltaOp,
    existing: PagedV2Section | None,
    *,
    mode: Literal["chat", "edit", "import"],
    verified: _VerifiedOwnerRequests,
    owner_messages: list[str] | None,
    by_slug: dict[str, PagedV2Section] | None = None,
    staged_conflicts_out: list[MemoryPendingConflict] | None = None,
    partial_op_out: list[MemoryPageDeltaOp] | None = None,
    pending_overflow_out: list[int] | None = None,
) -> str | None:
    slug = op.slug.strip().lower()
    if existing is not None:
        affected_lines = existing.body
        removed_list: list[str] = []
        added_list: list[str] = []
        before_map = _body_canonical_map(existing.body)
        before_counts = _body_canonical_counts(existing.body)
        after_map: dict[str, str] = dict(before_map)
        after_counts: dict[str, int] = dict(before_counts)
        before_order = list(before_map.keys())
        after_order: list[str] = list(before_order)
        is_pure_remove = False
        actual_after_body = existing.body
        if op.op == "patch" and (op.remove_lines or op.replace_lines or op.add_lines):
            # Validate the ACTUAL final post-patch body (matching execution sequentially!).
            try:
                actual_after_body = _apply_patch_to_body(existing.body, op)
                after_map = _body_canonical_map(actual_after_body)
                after_counts = _body_canonical_counts(actual_after_body)
            except DeltaReconstructionError:
                sim_map = dict(before_map)
                sim_counts = dict(before_counts)
                for line in op.remove_lines or []:
                    rk = _canonical_statement_key(line)
                    sim_map.pop(rk, None)
                    sim_counts.pop(rk, None)
                for rep in op.replace_lines or []:
                    old_k = _canonical_statement_key(rep.old)
                    if old_k in sim_map:
                        sim_map.pop(old_k, None)
                        sim_counts.pop(old_k, None)
                        new_s = rep.new.strip()
                        if new_s and not new_s.startswith(("#", "<!--", "```", "~~~")):
                            new_k = _canonical_statement_key(new_s)
                            if new_k:
                                sim_map[new_k] = new_s
                                sim_counts[new_k] = sim_counts.get(new_k, 0) + 1
                for a in op.add_lines or []:
                    a_s = a.strip()
                    if a_s and not a_s.startswith(("#", "<!--", "```", "~~~")):
                        ak = _canonical_statement_key(a_s)
                        if ak and ak not in sim_map:
                            sim_map[ak] = a_s
                            sim_counts[ak] = 1
                after_map = sim_map
                after_counts = sim_counts
            after_order = list(after_map.keys())
            before_canon = set(before_map.keys())
            removed_list = [k for k in before_order if after_counts.get(k, 0) < before_counts.get(k, 0)]
            added_list = [k for k in after_order if k not in before_canon]
            is_pure_remove = not added_list
            affected_lines = "\n".join(removed_list)
        elif op.op in ("upsert", "move") and op.body and op.body.strip():
            actual_after_body = _clean_body(op.body)
            after_map = _body_canonical_map(actual_after_body)
            after_counts = _body_canonical_counts(actual_after_body)
            after_order = list(after_map.keys())
            before_canon = set(before_map.keys())
            removed_list = [k for k in before_order if after_counts.get(k, 0) < before_counts.get(k, 0)]
            added_list = [k for k in after_order if k not in before_canon]
            is_pure_remove = not added_list
            affected_lines = "\n".join(removed_list)
        elif op.op == "remove":
            removed_list = [
                line for line in existing.body.splitlines() if line.strip() and not line.lstrip().startswith("#")
            ]
            after_map = {}
            after_counts = {}
            after_order = []
            is_pure_remove = True
        if _target_protected_by_keep_clause(owner_messages, slug, affected_lines):
            if op.op in ("remove", "move") or removed_list:
                return f"protected_by_keep_clause:{slug}"

        removed_set_early = set(removed_list)
        kept_keys = [k for k in before_order if k not in removed_set_early and after_counts.get(k, 0) > 0]
        before_pos = {k: idx for idx, k in enumerate(before_order)}
        after_pos = {k: idx for idx, k in enumerate(after_order)}
        explicit_replace_pair: dict[str, str] = {}
        if op.op == "patch" and op.replace_lines:
            for repl in op.replace_lines:
                old_k = _canonical_statement_key(repl.old)
                new_k = _canonical_statement_key(repl.new)
                if old_k and new_k and new_k in after_map:
                    explicit_replace_pair[old_k] = new_k

        def _make_conflict(existing_raw: str, cand_raw: str) -> MemoryPendingConflict:
            rev_hash = _statement_revision_hash(slug, existing_raw)
            cid = f"{slug}:{rev_hash[3:15]}:{_fnv1a64_hex(f'{existing_raw}->{cand_raw}')[:8]}"
            return MemoryPendingConflict(
                id=cid,
                page=slug,
                existing=existing_raw,
                proposed=cand_raw,
                base_revision_hash=rev_hash,
                base_updated=existing.updated,
                question=f'Replace "{existing_raw.lstrip("-*+ ")}" with "{cand_raw.lstrip("-*+ ")}" on {slug}?',
            )

        def _emit_safe_partial_op(
            staged_old_keys: set[str],
            staged_new_keys: set[str],
            matched_pairs: dict[str, str],
        ) -> None:
            if partial_op_out is None:
                return
            if op.op == "patch":
                kept_replaces = [
                    repl
                    for repl in (op.replace_lines or [])
                    if _canonical_statement_key(repl.old) not in staged_old_keys
                    and _canonical_statement_key(repl.new) not in staged_new_keys
                ]
                kept_adds = [
                    line for line in (op.add_lines or []) if _canonical_statement_key(line) not in staged_new_keys
                ]
                kept_removes = [
                    line for line in (op.remove_lines or []) if _canonical_statement_key(line) not in staged_old_keys
                ]
                if kept_replaces or kept_adds or kept_removes:
                    partial_op_out.append(
                        MemoryPageDeltaOp(
                            op="patch",
                            slug=op.slug,
                            folder=op.folder,
                            add_lines=kept_adds,
                            replace_lines=kept_replaces,
                            remove_lines=kept_removes,
                            section_heading=op.section_heading,
                        )
                    )
            elif op.op == "upsert" and op.body and op.body.strip():
                safe_body = _rebuild_body_from_original(
                    existing.body,
                    removed_keys=set(removed_list),
                    unverified_keys=staged_old_keys,
                    matched_pairs=matched_pairs,
                    added_lines_raw=[after_map[k] for k in added_list if k in after_map],
                    blocked_added_keys=staged_new_keys,
                    owner_messages=owner_messages or [],
                )
                if safe_body != _clean_body(existing.body):
                    partial_op_out.append(
                        MemoryPageDeltaOp(
                            op="upsert",
                            slug=op.slug,
                            folder=op.folder,
                            body=safe_body,
                        )
                    )

        explicit_set_early = verified.targets.get(slug, set()) if slug in verified.has_explicit_targets else None
        pre_matched_added_keys: set[str] = set()
        pre_matched_pairs: dict[str, str] = {}
        if removed_list and added_list and slug != "feed" and mode != "import" and owner_messages is not None:
            _, _, pre_matched_added_keys, pre_matched_pairs = _match_grounded_replacements_with_pairs(
                owner_messages,
                [after_map.get(k, k) for k in added_list],
                removed_list,
                explicit_set_early,
                before_raw_map=before_map,
            )

        existing_staged_count = len(staged_conflicts_out) if staged_conflicts_out is not None else 0
        append_staged_new_keys: set[str] = set()
        append_conflicts: list[MemoryPendingConflict] = []
        append_overflow = 0
        seen_append_targets: set[str] = set()
        if added_list and kept_keys and slug != "feed" and mode != "import" and owner_messages is not None:
            for cand_k in added_list:
                if cand_k in pre_matched_added_keys:
                    continue
                cand_raw = after_map.get(cand_k, cand_k)
                cand_facets = _append_conflict_facets_of(cand_raw)
                if not cand_facets:
                    continue
                for kept_k in kept_keys:
                    kept_raw = before_map[kept_k]
                    if cand_facets & _append_conflict_facets_of(kept_raw):
                        append_staged_new_keys.add(cand_k)
                        if kept_k not in seen_append_targets:
                            seen_append_targets.add(kept_k)
                            if existing_staged_count + len(append_conflicts) < 24:
                                append_conflicts.append(_make_conflict(kept_raw, cand_raw))
                            else:
                                append_overflow += 1
                        break

        if removed_list and slug != "feed" and mode != "import" and owner_messages is not None:
            unverified = _unverified_removed_statements(
                existing,
                removed_list,
                owner_messages=owner_messages,
                verified=verified,
                by_slug=by_slug,
                added_lines=[after_map.get(k, k) for k in added_list],
                is_pure_remove=is_pure_remove,
            )
            if unverified:
                page_actions = verified.get(slug, set())
                is_correct_only = "correct" in page_actions and "remove" not in page_actions
                all_pure_add = bool(owner_messages) and all(_is_pure_addition_request(m) for m in owner_messages)
                if is_correct_only and not is_pure_remove and not all_pure_add:
                    explicit_set = verified.targets.get(slug, set()) if slug in verified.has_explicit_targets else None
                    _, _, matched_added_keys, matched_pairs = _match_grounded_replacements_with_pairs(
                        owner_messages,
                        [after_map.get(k, k) for k in added_list],
                        removed_list,
                        explicit_set,
                        before_raw_map=before_map,
                    )
                    kept_facet_union: set[int] = set()
                    for kk in kept_keys:
                        kept_facet_union |= _facets_of(before_map[kk])
                    eligible_grounded = [
                        after_map[k]
                        for k in added_list
                        if k not in matched_added_keys
                        and k not in append_staged_new_keys
                        and k not in before_map
                        and not (_facets_of(after_map[k]) & kept_facet_union)
                    ]
                    explicit_canon = (
                        {_canonical_statement_key(t) for t in explicit_set} if explicit_set is not None else None
                    )
                    pairable = [
                        r
                        for r in unverified
                        if (explicit_canon is None or _canonical_statement_key(r) in explicit_canon)
                        and not _word_set_protected_by_keep_clause(owner_messages, _meaningful_words(r))
                    ]
                    if pairable and len(pairable) == len(unverified) and len(eligible_grounded) >= len(pairable):
                        used_elig: set[int] = set()
                        staged_old_keys: set[str] = set()
                        staged_new_keys: set[str] = set(append_staged_new_keys)
                        seen_pending_targets: set[str] = {
                            _canonical_statement_key(c.existing) for c in append_conflicts
                        }
                        paired_conflicts: list[MemoryPendingConflict] = list(append_conflicts)
                        page_overflow = append_overflow
                        for rem_k in pairable:
                            canon_rem = _canonical_statement_key(rem_k)
                            if canon_rem in seen_pending_targets:
                                continue
                            existing_raw = before_map.get(canon_rem, rem_k)
                            chosen_idx = -1
                            mapped_new_k = explicit_replace_pair.get(canon_rem)
                            if mapped_new_k:
                                for idx, cand in enumerate(eligible_grounded):
                                    if idx not in used_elig and _canonical_statement_key(cand) == mapped_new_k:
                                        chosen_idx = idx
                                        break
                            if chosen_idx < 0 and canon_rem in before_pos:
                                target_pos = before_pos[canon_rem]
                                for idx, cand in enumerate(eligible_grounded):
                                    if (
                                        idx not in used_elig
                                        and after_pos.get(_canonical_statement_key(cand)) == target_pos
                                    ):
                                        chosen_idx = idx
                                        break
                            if chosen_idx < 0:
                                for idx in range(len(eligible_grounded)):
                                    if idx not in used_elig:
                                        chosen_idx = idx
                                        break
                            if chosen_idx >= 0:
                                used_elig.add(chosen_idx)
                                seen_pending_targets.add(canon_rem)
                                cand_raw = eligible_grounded[chosen_idx]
                                # ALWAYS withhold EVERY unconfirmed pair (including overflow past 24)
                                # from active memory; cap ONLY the surfaced Pending presentation list.
                                staged_old_keys.add(canon_rem)
                                staged_new_keys.add(_canonical_statement_key(cand_raw))
                                if existing_staged_count + len(paired_conflicts) < 24:
                                    paired_conflicts.append(_make_conflict(existing_raw, cand_raw))
                                else:
                                    page_overflow += 1
                        if staged_conflicts_out is not None:
                            staged_conflicts_out.extend(paired_conflicts)
                        if page_overflow > 0 and pending_overflow_out is not None:
                            pending_overflow_out.append(page_overflow)
                        _emit_safe_partial_op(staged_old_keys, staged_new_keys, matched_pairs)
                        return f"pending_clarification:{slug}"
                if op.op == "remove" and slug not in verified:
                    return f"unverified_page_remove:{slug}"
                return f"unverified_statement_removal:{slug}"

        if append_conflicts or append_overflow > 0:
            if staged_conflicts_out is not None:
                staged_conflicts_out.extend(append_conflicts)
            if append_overflow > 0 and pending_overflow_out is not None:
                pending_overflow_out.append(append_overflow)
            _emit_safe_partial_op(set(), append_staged_new_keys, pre_matched_pairs)
            return f"pending_clarification:{slug}"

        # General guard (Rule 2): an ungrounded or target-paired new line accompanying a `correct` request
        # may NEVER pass silently as a plain addition beside an untouched target; ask via Pending or withhold it.
        page_actions_late = verified.get(slug, set())
        is_correct_only_late = "correct" in page_actions_late and "remove" not in page_actions_late
        all_pure_add_late = bool(owner_messages) and all(_is_pure_addition_request(m) for m in owner_messages)
        if (
            added_list
            and not removed_list
            and slug != "feed"
            and mode != "import"
            and owner_messages is not None
            and is_correct_only_late
            and not all_pure_add_late
        ):
            grounded_late_keys = {
                _canonical_statement_key(line)
                for line in _grounded_distinct_additions(owner_messages, [after_map.get(k, k) for k in added_list])
            }
            explicit_canon_late = (
                {_canonical_statement_key(t) for t in explicit_set_early} if explicit_set_early is not None else set()
            )
            correct_staged_new: set[str] = set()
            correct_conflicts: list[MemoryPendingConflict] = []
            correct_overflow = 0
            seen_correct_targets: set[str] = set()
            for cand_k in added_list:
                cand_raw = after_map.get(cand_k, cand_k)
                is_grounded_late = cand_k in grounded_late_keys
                target_k = next(
                    (
                        bk
                        for bk in before_order
                        if bk in explicit_canon_late
                        and bk not in seen_correct_targets
                        and not _word_set_protected_by_keep_clause(owner_messages, _meaningful_words(before_map[bk]))
                        and (
                            not is_grounded_late
                            or _is_compatible_replacement(before_map[bk], cand_raw)
                            or bool(_append_conflict_facets_of(cand_raw) & _append_conflict_facets_of(before_map[bk]))
                        )
                    ),
                    None,
                )
                if is_grounded_late and target_k is None:
                    continue
                correct_staged_new.add(cand_k)
                if target_k is not None:
                    seen_correct_targets.add(target_k)
                    if existing_staged_count + len(correct_conflicts) < 24:
                        correct_conflicts.append(_make_conflict(before_map[target_k], cand_raw))
                    else:
                        correct_overflow += 1
            if correct_staged_new:
                if staged_conflicts_out is not None:
                    staged_conflicts_out.extend(correct_conflicts)
                if correct_overflow > 0 and pending_overflow_out is not None:
                    pending_overflow_out.append(correct_overflow)
                _emit_safe_partial_op(set(), correct_staged_new, pre_matched_pairs)
                return f"pending_clarification:{slug}"

        # Rule 1 duplicate retirement on approved `upsert`: retire any surviving duplicate copies of removed keys.
        if (
            op.op == "upsert"
            and removed_list
            and slug != "feed"
            and mode != "import"
            and any(after_counts.get(k, 0) > 0 for k in removed_list)
        ):
            _emit_safe_partial_op(set(), set(), pre_matched_pairs)

    if op.op == "remove":
        if existing is None:
            return None
        if mode == "import":
            return f"import_cannot_remove:{slug}"
        if slug != "feed":
            if mode != "edit":
                if "remove" not in verified.get(slug, set()):
                    return f"unverified_page_remove:{slug}"
                if owner_messages is not None and not _owner_mentions_target(
                    owner_messages, slug, existing.body.splitlines()
                ):
                    return f"unverified_page_remove:{slug}"
            elif owner_messages is not None and "remove" not in verified.get(slug, set()):
                if not _owner_mentions_target(owner_messages, slug, existing.body.splitlines()):
                    return f"unverified_page_remove:{slug}"
        return None

    if op.op == "move":
        if existing is not None and existing.owner and mode != "edit" and slug not in verified:
            return f"unverified_owner_move:{slug}"
        return None

    if op.op == "patch" and existing is not None and (op.remove_lines or op.replace_lines):
        if mode == "import":
            return f"import_cannot_remove:{slug}"
        if existing.owner and mode != "edit":
            if slug not in verified:
                return f"unverified_owner_patch:{slug}"
            if (
                op.remove_lines
                and "remove" not in verified.get(slug, set())
                and not any(_REMOVAL_STOP_PHRASE_RE.search(_norm_apostrophes(m)) for m in (owner_messages or []))
            ):
                return f"unverified_owner_patch:{slug}"
        elif slug != "feed":
            existing_norms = _body_statement_norms(existing.body)
            removed = [
                *(op.remove_lines or []),
                *(r.old for r in (op.replace_lines or []) if _norm_bullet(r.old) in existing_norms),
            ]
            added = [r.new for r in (op.replace_lines or []) if r.new.strip() and _norm_bullet(r.old) in existing_norms]
            if (
                removed
                and owner_messages is not None
                and slug not in verified
                and not _owner_mentions_target(
                    owner_messages,
                    slug,
                    removed,
                    added_lines=added,
                    allow_edit_without_delete_verb=(mode == "edit" and not op.remove_lines),
                )
            ):
                return f"unverified_fact_removal:{slug}"
        return None

    if op.op == "upsert" and existing is not None and op.body and op.body.strip():
        cleaned = _clean_body(op.body)
        dropped = _body_statement_norms(existing.body) - _body_statement_norms(cleaned)
        added = _body_statement_norms(cleaned) - _body_statement_norms(existing.body)
        if dropped:
            if mode == "import":
                return f"import_cannot_remove:{slug}"
            if existing.owner and mode != "edit" and slug not in verified:
                return f"unverified_owner_upsert:{slug}"
            if slug != "feed" and owner_messages is not None:
                if slug not in verified and not _owner_mentions_target(
                    owner_messages,
                    slug,
                    list(dropped),
                    added_lines=list(added),
                    allow_edit_without_delete_verb=(mode == "edit"),
                ):
                    return f"unverified_fact_removal:{slug}"
    return None


def _apply_patch_to_body(body: str, op: MemoryPageDeltaOp) -> str:
    for item in [
        *(op.add_lines or []),
        *(op.remove_lines or []),
        *(r.old for r in (op.replace_lines or [])),
        *(r.new for r in (op.replace_lines or [])),
        op.section_heading or "",
    ]:
        if re.search(r"<!--\s*PAGE:", item, re.I):
            raise DeltaReconstructionError(f"embedded_page_marker:{op.slug}")

    lines = body.replace("\r\n", "\n").split("\n")
    if op.remove_lines:
        targets = {
            _canonical_statement_key(item)
            for item in op.remove_lines
            if item.strip() and _canonical_statement_key(item)
        }
        if targets:
            matched: set[str] = set()
            kept: list[str] = []
            for line in lines:
                stripped = line.strip()
                canon = _canonical_statement_key(stripped) if stripped and not stripped.startswith("#") else ""
                if canon and canon in targets:
                    matched.add(canon)
                    continue
                kept.append(line)
            if len(matched) < len(targets):
                raise DeltaReconstructionError(f"remove_target_missing:{op.slug}")
            lines = kept

    if op.replace_lines:
        for repl in op.replace_lines:
            old_clean = repl.old.strip()
            old_key = _canonical_statement_key(old_clean)
            new_fmt = _format_bullet(repl.new)
            if not new_fmt or not old_key:
                continue
            canon_hits = [
                idx
                for idx, line in enumerate(lines)
                if line.strip() and not line.lstrip().startswith("#") and _canonical_statement_key(line) == old_key
            ]
            if not canon_hits:
                raise DeltaReconstructionError(f"replace_target_missing:{op.slug}")
            first_hit = canon_hits[0]
            retire_hits = set(canon_hits[1:])
            lines[first_hit] = new_fmt
            if retire_hits:
                lines = [line for idx, line in enumerate(lines) if idx not in retire_hits]

    if op.add_lines:
        existing_norms = {_norm_bullet(line) for line in lines if line.strip() and not line.lstrip().startswith("#")}
        to_add: list[str] = []
        for raw in op.add_lines:
            formatted = _format_bullet(raw)
            norm = _norm_bullet(formatted)
            if formatted and norm and norm not in existing_norms:
                existing_norms.add(norm)
                to_add.append(formatted)
        if to_add:
            heading = (op.section_heading or "").strip()
            inserted = False
            if heading:
                target_norm = heading.lstrip("# ").strip().lower()
                for idx, line in enumerate(lines):
                    if line.lstrip().startswith("#") and line.lstrip("# ").strip().lower() == target_norm:
                        insert_at = idx + 1
                        while insert_at < len(lines) and not lines[insert_at].lstrip().startswith("#"):
                            insert_at += 1
                        while insert_at > idx + 1 and not lines[insert_at - 1].strip():
                            insert_at -= 1
                        lines[insert_at:insert_at] = to_add
                        inserted = True
                        break
            if not inserted:
                if lines and lines[-1].strip():
                    lines.append("")
                if heading and heading.startswith("#"):
                    lines.append(heading)
                lines.extend(to_add)

    return _clean_body("\n".join(lines))


def _can_update_page_folder(slug: str, current_folder: str | None, requested_folder: str) -> bool:
    """Allow folder updates only on non-core pages and never move an existing page out of a private folder."""
    if slug in CORE_PAGES or not requested_folder:
        return False
    req = requested_folder.strip().lower()
    if req not in _VALID_FOLDERS:
        return False
    cur = (current_folder or "notes").strip().lower()
    if req == cur:
        return False
    if cur in PRIVATE_DEFAULT_FOLDERS or cur not in _VALID_FOLDERS:
        return False
    return True


def apply_paged_memory_deltas(
    current_markdown: str,
    delta: DeltaPagedMemoryOutput,
    *,
    mode: Literal["chat", "edit", "import"] = "chat",
    owner_messages: list[str] | None = None,
    skip_unauthorized: bool = False,
    pending_conflicts_out: list[MemoryPendingConflict] | None = None,
    pending_overflow_out: list[int] | None = None,
) -> str:
    """Deterministically reconstruct a full v2 document from `current_markdown` + model deltas."""
    base_pages = parse_paged_v2_document(current_markdown)
    if not base_pages or not set(CORE_PAGES).issubset({p.slug for p in base_pages}):
        raise DeltaReconstructionError("invalid_base_document")
    if not delta.page_ops:
        return current_markdown

    pages = [PagedV2Section(p.slug, p.folder, p.updated, p.owner, p.body, p.raw_section, False) for p in base_pages]
    by_slug = {p.slug: p for p in pages}
    verified = _verified_owner_requests(delta.owner_requests, owner_messages, mode, by_slug)

    authorized_ops: list[MemoryPageDeltaOp] = []
    refused: list[str] = []
    staged_conflicts: list[MemoryPendingConflict] = []
    staged_overflow: list[int] = []
    for op in delta.page_ops:
        slug = op.slug.strip().lower()
        partial_ops: list[MemoryPageDeltaOp] = []
        reason = _check_op_authority(
            op,
            by_slug.get(slug),
            mode=mode,
            verified=verified,
            owner_messages=owner_messages,
            by_slug=by_slug,
            staged_conflicts_out=staged_conflicts,
            partial_op_out=partial_ops,
            pending_overflow_out=staged_overflow,
        )
        if reason is not None:
            if reason.startswith("pending_clarification:"):
                if partial_ops:
                    authorized_ops.extend(partial_ops)
                continue
            refused.append(reason)
            if not skip_unauthorized:
                raise UnauthorizedDeltaOperationError(reason)
            continue
        authorized_ops.extend(partial_ops if partial_ops else [op])

    if staged_conflicts and pending_conflicts_out is not None:
        pending_conflicts_out.extend(staged_conflicts)
    if staged_overflow and pending_overflow_out is not None:
        pending_overflow_out.extend(staged_overflow)

    if not authorized_ops:
        if staged_conflicts or staged_overflow:
            if pending_conflicts_out is None:
                raise PendingClarificationRequired(staged_conflicts, current_markdown)
            return current_markdown
        if refused:
            raise UnauthorizedDeltaOperationError(refused[0])
        return current_markdown

    touched: set[str] = set()
    move_dests: set[str] = set()
    for op in authorized_ops:
        slug = op.slug.strip().lower()
        if not _SLUG_RE.fullmatch(slug):
            raise DeltaReconstructionError(f"invalid_slug:{slug}")
        if slug in touched or slug in move_dests:
            raise DeltaReconstructionError(f"duplicate_or_chained_op:{slug}")
        touched.add(slug)

        if op.op == "patch":
            existing = by_slug.get(slug)
            if existing is None:
                raise DeltaReconstructionError(f"patch_missing_page:{slug}")
            new_body = _apply_patch_to_body(existing.body, op)
            if new_body != existing.body:
                existing.body = new_body
                existing.dirty = True
            if _can_update_page_folder(slug, existing.folder, op.folder):
                existing.folder = op.folder.strip().lower()
                existing.dirty = True
        elif op.op == "upsert":
            if not op.body.strip():
                raise DeltaReconstructionError(f"upsert_empty_body:{slug}")
            if re.search(r"<!--\s*PAGE:", op.body, re.I):
                raise DeltaReconstructionError(f"embedded_page_marker:{slug}")
            cleaned = _clean_body(op.body)
            existing = by_slug.get(slug)
            if existing is not None:
                existing.body = cleaned
                if _can_update_page_folder(slug, existing.folder, op.folder):
                    existing.folder = op.folder.strip().lower()
                existing.dirty = True
            else:
                folder = op.folder.lower() if op.folder.lower() in _VALID_FOLDERS else "notes"
                created = PagedV2Section(slug=slug, folder=folder, updated=None, owner=False, body=cleaned, dirty=True)
                pages.append(created)
                by_slug[slug] = created
        elif op.op == "remove":
            existing = by_slug.get(slug)
            if existing is None:
                continue
            if slug in CORE_PAGES:
                existing.body = f"# {slug}.md"
                existing.dirty = True
            else:
                pages = [p for p in pages if p.slug != slug]
                by_slug.pop(slug, None)
        elif op.op == "move":
            if slug in CORE_PAGES:
                raise DeltaReconstructionError(f"cannot_move_core_page:{slug}")
            target = op.target_slug.strip().lower()
            if not _SLUG_RE.fullmatch(target) or target in CORE_PAGES:
                raise DeltaReconstructionError(f"invalid_move_target:{target}")
            existing = by_slug.get(slug)
            if existing is None:
                raise DeltaReconstructionError(f"move_source_missing:{slug}")
            if target != slug and (target in by_slug or target in move_dests):
                raise DeltaReconstructionError(f"move_target_collision:{target}")
            move_dests.add(target)
            by_slug.pop(slug, None)
            existing.slug = target
            if _can_update_page_folder(target, existing.folder, op.folder):
                existing.folder = op.folder.strip().lower()
            existing.dirty = True
            by_slug[target] = existing

    if len(pages) > MAX_MEMORY_PAGES:
        raise DeltaReconstructionError("too_many_pages")
    rebuilt = serialize_paged_v2_pages(pages, base_markdown=current_markdown)
    if len(rebuilt) > MAX_MEMORY_CHARS:
        raise DeltaReconstructionError("rebuilt_too_large")
    if not is_valid_paged_v2_document(rebuilt):
        raise DeltaReconstructionError("rebuilt_unparseable")
    return rebuilt


# ---------------------------------------------------------------------------
# Pre-Branch Private Memory Gating & Strict Sensitivity Policy
# ---------------------------------------------------------------------------


def merge_page_sensitivity(
    turn_policy: dict[str, str] | None,
    stored_policy: dict[str, str] | None,
) -> dict[str, Literal["private", "standard"]]:
    """Merge Turn and Pod sensitivity fail-closed: only Turn lowercase 'standard' authorizes standard
    visibility; any non-'standard', uppercase, or unknown label in Turn or Stored policy forces 'private'."""
    if not isinstance(turn_policy, dict):
        return {}
    merged: dict[str, Literal["private", "standard"]] = {}
    for key, raw_label in turn_policy.items():
        if not isinstance(key, str) or not key.strip():
            continue
        clean_key = key.strip().lower()
        norm_label = raw_label.strip().lower() if isinstance(raw_label, str) else ""
        effective: Literal["private", "standard"] = "standard" if norm_label == "standard" else "private"
        merged[clean_key] = "private" if merged.get(clean_key) == "private" or effective != "standard" else "standard"
    if isinstance(stored_policy, dict):
        for key, raw_label in stored_policy.items():
            if not isinstance(key, str) or not key.strip():
                continue
            clean_key = key.strip().lower()
            norm_label = raw_label.strip().lower() if isinstance(raw_label, str) else ""
            # Overlay ANY non-'standard' value (including uppercase 'PRIVATE' or unknown/corrupted labels) as 'private'.
            if norm_label != "standard":
                merged[clean_key] = "private"
    for key, label in list(merged.items()):
        if not key.startswith("wpg_"):
            pid = memory_page_id(key)
            if label == "private" or merged.get(pid) == "private":
                merged[key] = "private"
                if pid in merged:
                    merged[pid] = "private"
    return merged


def page_is_private(
    slug: str,
    folder: str | None,
    body: str = "",
    page_sensitivity: dict[str, str] | None = None,
) -> bool:
    """Strict allowlist: core pages are standard; non-core pages are private unless explicitly 'standard'.

    Private ALWAYS wins across slug and `wpg_` ID aliases. Unknown/ambiguous/missing policy fails closed.
    """
    clean_slug = slug.strip().lower()
    if clean_slug in CORE_PAGES:
        return False
    clean_folder = (folder or "notes").strip().lower()
    if clean_folder in PRIVATE_DEFAULT_FOLDERS or clean_folder not in _VALID_FOLDERS:
        return True
    if page_sensitivity is None:
        return True
    pid = memory_page_id(clean_slug)
    raw_labels = [
        lbl
        for k, lbl in page_sensitivity.items()
        if isinstance(k, str) and k.strip().lower() in (clean_slug, pid) and lbl is not None
    ]
    if not raw_labels or any(not isinstance(lbl, str) or lbl.strip().lower() != "standard" for lbl in raw_labels):
        return True
    if body:
        for _, pat in _SENSITIVE_LINE_PATTERNS:
            if pat.search(body):
                return True
    return False


def neutral_private_category_label(folder: str | None, body: str = "") -> str:
    """Neutral category descriptor with zero custom page title, body text, or TL;DR summary."""
    clean_folder = (folder or "notes").strip().lower()
    if clean_folder in _NEUTRAL_CATEGORY_BY_FOLDER:
        return _NEUTRAL_CATEGORY_BY_FOLDER[clean_folder]
    for label, pat in _SENSITIVE_LINE_PATTERNS:
        if pat.search(body):
            return label
    return "Private note"


def memory_for_turn(
    text: str,
    *,
    memory_end: int | None = None,
    page_sensitivity: dict[str, str] | None = None,
    only_memory: bool = False,
) -> str:
    """Pre-branch privacy filter for paged memory turns (applies even to short documents <=16k).

    Sanitizes sensitive lines on `memory` and `identity` core pages, withholds private/unknown
    topic pages behind neutral category descriptors, uses Unicode code-point `memory_end`, and
    fails closed if a paged document (containing `<!-- PAGE:` markers) is malformed (e.g. duplicate
    page markers).
    """
    if not text:
        return text
    if memory_end is not None and (memory_end < 0 or memory_end > len(text)):
        memory_end = None
    mem_text = text[:memory_end] if memory_end is not None else text
    tail_text = text[memory_end:] if memory_end is not None else ""

    first_marker = _PAGE_MARKER_RE.search(mem_text)
    if not first_marker:
        if re.search(r"(?m)^[ \t]*<!--[ \t]*page[ \t]*:", mem_text, re.I):
            withheld = "Private memory withheld because the paged document markers are malformed."
            if only_memory or not tail_text:
                return withheld
            return f"{withheld}{tail_text}" if tail_text.startswith("\n") else f"{withheld}\n\n{tail_text}"
        return text
    raw_prefix = mem_text[: first_marker.start()].strip()
    prefix_unsafe = bool(raw_prefix) and (
        bool(re.search(r"<!--\s*page\s*:", raw_prefix, re.I))
        or any(_is_sensitive_content_line(line) for line in raw_prefix.splitlines())
    )
    leading_prefix = "" if prefix_unsafe else raw_prefix
    paged_body = mem_text[first_marker.start() :]
    pages = parse_paged_v2_document(paged_body)
    if not pages:
        # Malformed paged document (e.g. repeated/invalid PAGE markers): fail closed!
        withheld = "Private memory withheld because the paged document markers are malformed."
        parts = [p for p in (leading_prefix, withheld) if p]
        body_out = "\n\n".join(parts)
        if only_memory or not tail_text:
            return body_out
        return f"{body_out}{tail_text}" if tail_text.startswith("\n") else f"{body_out}\n\n{tail_text}"

    kept_sections: list[str] = []
    private_listings: list[str] = []
    malformed_boundary_re = re.compile(r"^[ \t]*<!--[ \t]*page[ \t]*:", re.I)

    def _quarantine_boundary(section_text: str) -> str:
        lines = section_text.splitlines(keepends=True)
        for i in range(1, len(lines)):
            if malformed_boundary_re.match(lines[i]):
                return "".join(lines[:i])
        return section_text

    for page in pages:
        safe_body_lines: list[str] = []
        for bl in page.body.splitlines():
            if malformed_boundary_re.match(bl):
                break
            safe_body_lines.append(bl)
        safe_body = "\n".join(safe_body_lines).strip()
        if page_is_private(page.slug, page.folder, safe_body, page_sensitivity):
            label = neutral_private_category_label(page.folder, safe_body)
            pid = memory_page_id(page.slug)
            private_listings.append(f"- {label} (private; read on demand via page_id={pid})")
            continue
        if page.slug in CORE_PAGES:
            sanitized_body = _sanitize_core_body(safe_body, page.slug)
            if sanitized_body != page.body:
                eol = "\r\n" if "\r\n" in paged_body else "\n"
                sanitized_page = PagedV2Section(
                    page.slug, page.folder, page.updated, page.owner, sanitized_body, None, True
                )
                kept_sections.append(_format_dirty_section(sanitized_page, eol) + eol + eol)
                continue
        kept_sections.append(_quarantine_boundary(page.raw_section or _format_dirty_section(page, "\n")))

    body_out = "".join(kept_sections).rstrip()
    if leading_prefix:
        body_out = f"{leading_prefix}\n\n{body_out}" if body_out else leading_prefix
    if private_listings:
        notice = (
            "Private memory pages (omitted from default prompt; call read_wiki_page with page_id "
            "only when the owner explicitly asks about that topic):\n" + "\n".join(private_listings)
        )
        body_out = f"{body_out}\n\n{notice}" if body_out else notice
    if only_memory or not tail_text:
        return body_out
    return f"{body_out}{tail_text}" if tail_text.startswith("\n") else f"{body_out}\n\n{tail_text}"


def _extract_heading_by_key(body: str) -> dict[str, str]:
    """Map each canonical statement key in `body` to its nearest enclosing `##` section heading."""
    heading = ""
    out: dict[str, str] = {}
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("<!--", "```", "~~~")):
            continue
        if stripped.startswith("#"):
            if stripped.startswith("##"):
                heading = stripped
            continue
        inner = re.sub(r"^\s*[-*+]\s+", "", stripped).strip()
        if not inner or _STANDALONE_WIKI_LINK_RE.match(inner):
            continue
        k = _canonical_statement_key(stripped)
        if k and k not in out:
            out[k] = heading
    return out


def _diff_page_statements(
    before_body: str,
    after_body: str,
) -> tuple[list[tuple[str, str]], list[str], list[str], str]:
    """Diff deduplicated canonical statement sequences of `before_body` and `after_body`.

    Deduplicates identical canonical lines before diffing so repeated copies never emit duplicate
    `replace_lines` targets (and retire all copies on approved replacement/removal while writing
    the new line once). Any key whose copy count decreased is treated as dropped/replaced; any key
    whose copy count stayed >= before is treated as kept regardless of harmless reordering.
    """
    before_map = _body_canonical_map(before_body)
    before_counts = _body_canonical_counts(before_body)
    after_map = _body_canonical_map(after_body)
    after_counts = _body_canonical_counts(after_body)

    before_keys = list(before_map.keys())
    kept_keys = {k for k in before_keys if after_counts.get(k, 0) >= before_counts[k]}
    after_keys_effective = [k for k in after_map.keys() if k not in before_counts or k in kept_keys]

    if len(kept_keys) == len(before_keys) and len(after_keys_effective) == len(before_keys):
        return [], [], [], ""

    replace_keys: list[tuple[str, str]] = []
    add_keys: list[str] = []
    rem_keys: list[str] = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(
        None, before_keys, after_keys_effective, autojunk=False
    ).get_opcodes():
        if tag == "equal":
            continue
        old_chunk = [k for k in before_keys[i1:i2] if k not in kept_keys]
        new_chunk = [k for k in after_keys_effective[j1:j2] if k not in kept_keys]
        paired = min(len(old_chunk), len(new_chunk))
        replace_keys.extend(zip(old_chunk[:paired], new_chunk[:paired]))
        rem_keys.extend(old_chunk[paired:])
        add_keys.extend(new_chunk[paired:])

    # Pair cross-hunk compatible replacements (e.g. a rewrite moving an updated line elsewhere on
    # the page) while keeping unrelated removals and additions separate.
    if rem_keys and add_keys:
        used_adds: set[int] = set()
        remaining_rems: list[str] = []
        for rk in rem_keys:
            matched_idx = -1
            for idx, ak in enumerate(add_keys):
                if idx not in used_adds and _is_compatible_replacement(before_map[rk], after_map[ak]):
                    matched_idx = idx
                    break
            if matched_idx >= 0:
                used_adds.add(matched_idx)
                replace_keys.append((rk, add_keys[matched_idx]))
            else:
                remaining_rems.append(rk)
        rem_keys = remaining_rems
        add_keys = [ak for idx, ak in enumerate(add_keys) if idx not in used_adds]

    replacements = [(before_map[old_k], after_map[new_k]) for old_k, new_k in replace_keys]
    additions = [after_map[k] for k in add_keys]
    removals = [before_map[k] for k in rem_keys]

    section_heading = ""
    if add_keys:
        after_headings = _extract_heading_by_key(after_body)
        headings = {after_headings.get(k, "") for k in add_keys}
        if len(headings) == 1:
            candidate_heading = next(iter(headings))
            if candidate_heading and len(candidate_heading) <= 120:
                section_heading = candidate_heading

    return replacements, additions, removals, section_heading


def keep_unplaced_v2_pages(
    current_markdown: str,
    draft_markdown: str,
    placed: set[str],
    *,
    mode: Literal["chat", "edit", "import"] = "chat",
    owner_messages: list[str] | None = None,
    pending_conflicts_out: list[MemoryPendingConflict] | None = None,
    pending_overflow_out: list[int] | None = None,
) -> str:
    """Multi-page v2 (4..31 pages) full-rewrite merger unified with `apply_paged_memory_deltas`.

    Translates each placed page's draft diff (with deduplicated canonical statements) into delta
    `page_ops` and scoped `owner_requests`, preserving every unplaced page byte-exact and enforcing
    one unified set of authority, Pending conflict, overflow, and duplicate-retirement rules.
    """
    if not placed:
        return current_markdown
    before_pages = parse_paged_v2_document(current_markdown)
    draft_pages = parse_paged_v2_document(draft_markdown)
    if not before_pages or not draft_pages or not set(CORE_PAGES).issubset({p.slug for p in before_pages}):
        raise MemoryRefused("CORE_LAYOUT_INVALID", "Fallback paged document is unparseable")

    placed_norm = {slug.strip().lower() for slug in placed if slug and slug.strip()}
    if not placed_norm:
        return current_markdown

    before_by_slug = {p.slug: p for p in before_pages}
    draft_by_slug = {p.slug: p for p in draft_pages}
    clean_msgs: list[str] = []
    seen_msgs: set[str] = set()
    for raw_msg in owner_messages or []:
        trimmed = raw_msg.strip()[:2_000]
        if trimmed and trimmed not in seen_msgs:
            seen_msgs.add(trimmed)
            clean_msgs.append(trimmed)

    page_ops: list[MemoryPageDeltaOp] = []
    request_specs: list[tuple[str, Literal["correct", "remove"], list[str]]] = []

    for before in before_pages:
        if before.slug not in placed_norm:
            continue
        candidate = draft_by_slug.get(before.slug)
        if candidate is None:
            page_ops.append(MemoryPageDeltaOp(op="remove", slug=before.slug))
            request_specs.append((before.slug, "remove", []))
            continue

        replacements, additions, removals, section_heading = _diff_page_statements(before.body, candidate.body)
        folder_update = (
            candidate.folder.strip().lower()
            if candidate.folder and _can_update_page_folder(before.slug, before.folder, candidate.folder)
            else ""
        )
        if not replacements and not additions and not removals and not folder_update:
            continue

        can_patch = (
            len(replacements) <= 32
            and len(additions) <= 64
            and len(removals) <= 32
            and all(len(old) <= 2_000 and len(new) <= 2_000 for old, new in replacements)
            and all(len(line) <= 2_000 for line in additions)
            and all(len(line) <= 2_000 for line in removals)
        )
        if can_patch:
            page_ops.append(
                MemoryPageDeltaOp(
                    op="patch",
                    slug=before.slug,
                    folder=folder_update,
                    replace_lines=[MemoryLineReplacement(old=old, new=new) for old, new in replacements],
                    add_lines=additions,
                    remove_lines=removals,
                    section_heading=section_heading,
                )
            )
        else:
            before_keys_set = _body_canonical_keys(before.body)
            seen_new_keys: set[str] = set()
            deduped_lines: list[str] = []
            for raw_line in candidate.body.splitlines():
                stripped = raw_line.strip()
                k = (
                    _canonical_statement_key(stripped)
                    if stripped and not stripped.startswith(("#", "<!--", "```", "~~~"))
                    else ""
                )
                if k and k not in before_keys_set:
                    if k in seen_new_keys:
                        continue
                    seen_new_keys.add(k)
                deduped_lines.append(raw_line)
            page_ops.append(
                MemoryPageDeltaOp(
                    op="upsert",
                    slug=before.slug,
                    folder=folder_update,
                    body="\n".join(deduped_lines),
                )
            )

        targets = [old for old, _ in replacements] + removals
        if targets:
            action: Literal["correct", "remove"] = (
                "remove" if (removals and not replacements and not additions) else "correct"
            )
            request_specs.append((before.slug, action, targets))

    for candidate in draft_pages:
        if candidate.slug not in before_by_slug and candidate.slug in placed_norm:
            cleaned_new = _clean_body(candidate.body)
            if cleaned_new:
                page_ops.append(
                    MemoryPageDeltaOp(
                        op="upsert",
                        slug=candidate.slug,
                        folder=candidate.folder or "notes",
                        body=cleaned_new,
                    )
                )

    if not page_ops:
        return current_markdown
    if len(page_ops) > 32:
        raise DeltaReconstructionError("too_many_pages")

    owner_requests: list[MemoryOwnerRequest] = []
    if clean_msgs and request_specs:
        target_chunks: list[tuple[str, Literal["correct", "remove"], list[str]]] = []
        for slug, action, targets in request_specs:
            if not targets:
                target_chunks.append((slug, action, []))
            else:
                for idx in range(0, len(targets), 32):
                    target_chunks.append((slug, action, targets[idx : idx + 32]))
        max_msgs = max(1, 60 // max(1, len(target_chunks)))
        selected_msgs = clean_msgs[-max_msgs:]
        for slug, action, chunk in target_chunks:
            for quote in selected_msgs:
                if len(owner_requests) >= 60:
                    break
                owner_requests.append(MemoryOwnerRequest(page=slug, action=action, quote=quote, targets=chunk))

    delta = DeltaPagedMemoryOutput(page_ops=page_ops, owner_requests=owner_requests)
    staged_conflicts: list[MemoryPendingConflict] = []
    staged_overflow: list[int] = []
    rebuilt = apply_paged_memory_deltas(
        current_markdown,
        delta,
        mode=mode,
        owner_messages=owner_messages,
        skip_unauthorized=True,
        pending_conflicts_out=staged_conflicts,
        pending_overflow_out=staged_overflow,
    )
    if staged_overflow and pending_overflow_out is not None:
        pending_overflow_out.extend(staged_overflow)
    if staged_conflicts:
        if pending_conflicts_out is not None:
            pending_conflicts_out.extend(staged_conflicts)
        else:
            raise PendingClarificationRequired(staged_conflicts, rebuilt)
    return rebuilt


def neutralize_legacy_sentinels(text: str) -> str:
    return text.replace(LEGACY_OVERVIEW_SENTINEL, "Pages not shown in full").replace(
        LEGACY_EXCERPT_SENTINEL, "(Pages not supplied in full here"
    )


_PRIVATE_CORE_REDACTION = "- [Private detail held in memory; open with search_wiki or read_wiki_page when relevant]"


_STRUCTURAL_CORE_HEADING_RE = re.compile(
    r"^(?:#\s+(?:memory|identity|soul|style)(?:\.md)?|"
    r"##\s+(?:Facts|Preferences|Commitments|Owner Profile|Context & Work|"
    r"Current Goals|Persona|Operating Principles|Voice & Pacing|Formatting & Punctuation))$",
    re.I,
)


def _is_sensitive_content_line(line: str) -> bool:
    """True for sensitive body lines including custom headings, HTML comments, and fake page markers."""
    stripped = line.strip()
    if not stripped or _STRUCTURAL_CORE_HEADING_RE.match(stripped):
        return False
    return any(p.search(stripped) for _, p in _SENSITIVE_LINE_PATTERNS)


def _sanitize_core_body(body: str, slug: str) -> str:
    if slug not in {"memory", "identity"}:
        return body
    kept: list[str] = []
    redacted = False
    emitted = False
    for line in body.splitlines():
        if _is_sensitive_content_line(line):
            redacted = True
            if not emitted:
                kept.append(_PRIVATE_CORE_REDACTION)
                emitted = True
            continue
        kept.append(line)
    return "\n".join(kept) if redacted else body


def filter_legacy_turn_memory(
    raw_text: str,
    *,
    memory_end: int | None = None,
    page_sensitivity: dict[str, str] | None = None,
    send_single_memory: bool = True,
) -> str:
    """Produce a valid PAGE-marked packet for older runtimes lacking pre-branch privacy gating.

    Preserves leading receipts before the first `<!-- PAGE:` marker, sanitizes sensitive lines on
    core pages, strips private/unknown/sensitive-wording non-core pages, never emits an empty or
    markerless packet when `send_single_memory=True` (which would reopen stored pages in legacy Wiki
    tools), and neutralizes overview/excerpt sentinels across the entire output including appended text.
    """
    blank_shell = (
        "\n\n".join(f"<!-- PAGE: {slug} -->\n# {slug}.md" for slug in CORE_PAGES) if send_single_memory else ""
    )
    mem_slice = raw_text[:memory_end] if (memory_end is not None and 0 <= memory_end <= len(raw_text)) else raw_text
    tail_slice = raw_text[len(mem_slice) :].strip() if memory_end is not None else ""
    first_marker = _PAGE_MARKER_RE.search(mem_slice)
    raw_prefix = mem_slice[: first_marker.start()].strip() if first_marker else ""
    prefix_unsafe = bool(raw_prefix) and (
        bool(re.search(r"<!--\s*page\s*:", raw_prefix, re.I))
        or any(_is_sensitive_content_line(line) for line in raw_prefix.splitlines())
    )
    leading_receipt = "" if prefix_unsafe else raw_prefix
    paged_body = mem_slice[first_marker.start() :] if first_marker else mem_slice
    pages = parse_paged_v2_document(paged_body)
    if not pages:
        combined = "\n\n".join(part for part in (leading_receipt, blank_shell, tail_slice) if part)
        return neutralize_legacy_sentinels(combined)
    kept: list[PagedV2Section] = []
    malformed_boundary_re = re.compile(r"^[ \t]*<!--[ \t]*page[ \t]*:", re.I)
    for page in pages:
        safe_lines: list[str] = []
        truncated = False
        for bl in page.body.splitlines():
            if malformed_boundary_re.match(bl):
                truncated = True
                break
            safe_lines.append(bl)
        safe_body = "\n".join(safe_lines).strip()
        if page.slug in CORE_PAGES:
            sanitized = _sanitize_core_body(safe_body, page.slug)
            if sanitized != page.body or truncated:
                kept.append(PagedV2Section(page.slug, page.folder, page.updated, page.owner, sanitized, None, True))
            else:
                kept.append(page)
        elif not page_is_private(page.slug, page.folder, safe_body, page_sensitivity):
            if truncated:
                kept.append(PagedV2Section(page.slug, page.folder, page.updated, page.owner, safe_body, None, True))
            else:
                kept.append(page)
    rendered = serialize_paged_v2_pages(kept, base_markdown=paged_body).strip() if kept else blank_shell
    combined = "\n\n".join(part for part in (leading_receipt, rendered, tail_slice) if part)
    return neutralize_legacy_sentinels(combined)


# ---------------------------------------------------------------------------
# Constant-Size 8 KB Overflow Bloom Fence & Pre-Write Undo Guard
# ---------------------------------------------------------------------------


class OverflowBloomFence:
    """Deterministic 65,536-bit (8 KB) Bloom filter over `wcl_<16 hex>` claim IDs (4x16-bit slices)."""

    BYTES = 8_192

    def __init__(self, encoded: str | None = None) -> None:
        buf = bytearray(self.BYTES)
        if encoded:
            try:
                raw = base64.b64decode(encoded.encode("ascii"))
                buf[: min(len(raw), self.BYTES)] = raw[: self.BYTES]
            except Exception:  # noqa: BLE001
                pass
        self._buf = buf

    @staticmethod
    def _positions(claim_id: str) -> tuple[int, int, int, int]:
        hex_part = claim_id.removeprefix("wcl_")
        if len(hex_part) != 16 or not re.fullmatch(r"[0-9a-f]{16}", hex_part):
            hex_part = hashlib.sha256(claim_id.encode("utf-8")).hexdigest()[:16]
        return (
            int(hex_part[0:4], 16),
            int(hex_part[4:8], 16),
            int(hex_part[8:12], 16),
            int(hex_part[12:16], 16),
        )

    def add(self, claim_id: str) -> None:
        for pos in self._positions(claim_id):
            self._buf[pos >> 3] |= 1 << (pos & 7)

    def contains(self, claim_id: str) -> bool:
        return all(bool(self._buf[pos >> 3] & (1 << (pos & 7))) for pos in self._positions(claim_id))

    def encode(self) -> str:
        return base64.b64encode(bytes(self._buf)).decode("ascii")


def filter_markdown_against_fence(
    markdown: str,
    *,
    fence: MemoryDeletionFence | None = None,
    forgotten_claim_ids: frozenset[str] = frozenset(),
    overflow_bloom: OverflowBloomFence | None = None,
    exempt_claim_ids: frozenset[str] = frozenset(),
    reject_if_stripped: bool = False,
) -> tuple[str, int]:
    """Scrub fenced lines from paged or raw Markdown; raise `MEMORY_REMOVED_FACT` pre-write on blocked Undo."""

    def _is_line_blocked(line: str) -> bool:
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "<!--")):
            return False
        cid = memory_claim_id(stripped)
        return (
            (fence is not None and fence.matches_text(stripped))
            or cid in forgotten_claim_ids
            or (overflow_bloom is not None and overflow_bloom.contains(cid) and cid not in exempt_claim_ids)
        )

    pages = parse_paged_v2_document(markdown)
    if not pages:
        # Malformed paged document (e.g. duplicate marker) or plain markdown: NEVER bypass the fence!
        kept_raw: list[str] = []
        removed_raw = 0
        for line in markdown.splitlines(keepends=True):
            if _is_line_blocked(line):
                removed_raw += 1
                continue
            kept_raw.append(line)
        if reject_if_stripped and removed_raw > 0:
            raise MemoryRefused("MEMORY_REMOVED_FACT", "Undo blocked by active deletion fence")
        return ("".join(kept_raw) if removed_raw else markdown), removed_raw

    removed_count = 0
    for page in pages:
        kept_lines: list[str] = []
        changed = False
        for line in page.body.splitlines():
            if _is_line_blocked(line):
                removed_count += 1
                changed = True
                continue
            kept_lines.append(line)
        if changed:
            page.body = "\n".join(kept_lines).strip()
            page.dirty = True
    if reject_if_stripped and removed_count > 0:
        raise MemoryRefused("MEMORY_REMOVED_FACT", "Undo blocked by active deletion fence")
    if removed_count == 0:
        return markdown, 0
    return serialize_paged_v2_pages(pages, base_markdown=markdown), removed_count


def scrub_revisions_against_fence(
    revisions: list[dict[str, Any]],
    *,
    fence: MemoryDeletionFence | None = None,
    forgotten_claim_ids: frozenset[str] = frozenset(),
    overflow_bloom: OverflowBloomFence | None = None,
    exempt_claim_ids: frozenset[str] = frozenset(),
) -> list[dict[str, Any]]:
    """Scrub forgotten facts out of every stored revision snapshot while preserving untouched pages."""
    scrubbed: list[dict[str, Any]] = []
    for rev in revisions:
        raw_md = rev.get("markdown")
        if isinstance(raw_md, str):
            clean_md, _ = filter_markdown_against_fence(
                raw_md,
                fence=fence,
                forgotten_claim_ids=forgotten_claim_ids,
                overflow_bloom=overflow_bloom,
                exempt_claim_ids=exempt_claim_ids,
            )
            scrubbed.append({**rev, "markdown": clean_md})
        else:
            scrubbed.append(dict(rev))
    return scrubbed
