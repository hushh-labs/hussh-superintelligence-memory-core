# SPDX-License-Identifier: Apache-2.0
"""Closed identifiers, provenance contracts, secret stripping, and refusal codes for core memory."""

from __future__ import annotations

import hashlib
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .secret_patterns import REDACTED, _placeholder_token, _valid, find_secret_spans, is_card_number

WIKI_HOT_MAX_CHARS = 8_000
WIKI_RETRIEVED_MAX_CHARS = 6_000
MAX_PAGE_BODY_CHARS = 64_000
MAX_CLAIM_CHARS = 1_000

NON_EXTERNALIZABLE_DOMAINS: frozenset[str] = frozenset(
    {
        "one_memory",
        "one_todos",
        "one_living_sources",
        "source_library",
        "one_wiki",
        "secrets",
        "device_intent",
        "financial",
        "identity",
        "consent",
        "kyc",
        "kyc_connector",
        "kyc_workflow",
        "runtime_secrets",
        "wallet",
    }
)

NON_REQUESTABLE_PROJECTION_STATES: frozenset[str] = frozenset(
    {"private_candidate", "empty", "failed", "pending", "stale", "conflicted"}
)

_BLOB_ID_RE = re.compile(r"^blb_[0-9a-f]{16}$")
_PAGE_ID_RE = re.compile(r"^wpg_[0-9a-f]{16}$")
_CLAIM_ID_RE = re.compile(r"^wcl_[0-9a-f]{16}$")
_SOURCE_ID_RE = re.compile(r"^wsr_[0-9a-f]{16}$")
_TOMBSTONE_ID_RE = re.compile(r"^wtb_[0-9a-f]{16}$")
_PROJECTION_ID_RE = re.compile(r"^wpr_[0-9a-f]{16}$")
_ORIGIN_RE = re.compile(r"^(?:files|wiki|connector:[a-z0-9_]{1,32})$")
_DOMAIN_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_ITEM_PATH_RE = re.compile(r"^[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*){0,15}$")

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Protocol field syntax only. Screen opaque bearer values before vendor-specific spans.
    re.compile(r"(?i)\bauthorization[ \t]*:[ \t]*bearer[ \t]+[a-z0-9._~+/-]+=*"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----[\s\S]*?(?:-----END \1-----|\Z)"),
    re.compile(r"\bHFG:(?:[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}|[A-Za-z0-9_-]+\.[0-9a-fA-F]{32,128})(?![\w-])"),
    # A short-lived handle to a value the host holds. It grants access, so it is never memory.
    re.compile(r"\bone_secret_ref:[A-Za-z0-9_-]{16,}"),
)


_QUOTED_FIELD = re.compile(
    r"""(?i)["']([a-z][a-z _-]{0,31})["']\s*:\s*(?:(["'])((?:\\.|(?!\2)[^\\\r\n])*)\2|(\d+)\b)"""
)


def _sensitive_field(key: str, value: str) -> bool:
    if value == REDACTED or _placeholder_token().fullmatch(value):
        return False
    field = re.sub(r"[-_ ]", "", key.lower())
    if field in {"password", "passwd", "pwd", "passphrase", "passcode"}:
        return _valid("password_value", value)
    if field in {
        "apikey",
        "accesskey",
        "secretkey",
        "clientsecret",
        "privatekey",
        "secret",
        "token",
        "accesstoken",
        "authtoken",
        "refreshtoken",
        "bearertoken",
        "sessiontoken",
    }:
        return _valid("token_value", value)
    return value.isdigit() and (
        (field in {"pin", "pincode"} and 4 <= len(value) <= 6)
        or (field in {"cvv", "cvv2", "cvc"} and len(value) in (3, 4))
    )


class MemoryRefused(Exception):
    """Typed closed refusal raised across blob, wiki, and PKM operations."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = code
        self.message = message or code
        super().__init__(f"{code}: {self.message}" if message else code)


class UnreadablePkmRecord(MemoryRefused):
    """An occupied PKM key whose contents cannot be trusted."""


def sanitize_recalled_value(value: object) -> tuple[object, int]:
    """Redact credentials and card numbers from recalled raw blob structures without mutating input."""
    if isinstance(value, dict):
        sanitized_dict: dict[object, object] = {}
        hits = 0
        for key, child in value.items():
            clean_key, k_hits = sanitize_recalled_value(key)
            clean_child, c_hits = sanitize_recalled_value(child)
            hits += k_hits + c_hits
            if isinstance(key, str) and isinstance(clean_child, (str, int)) and not isinstance(clean_child, bool):
                combined = f"{key.replace('_', ' ')}: {clean_child}"
                _, pair_hits = strip_secret_spans(combined)
                if pair_hits or _sensitive_field(key, str(clean_child)):
                    clean_child = REDACTED
                    hits += max(1, pair_hits)
            sanitized_dict[clean_key] = clean_child
        return sanitized_dict, hits
    if isinstance(value, list):
        out_list: list[object] = []
        hits = 0
        for item in value:
            clean_item, i_hits = sanitize_recalled_value(item)
            out_list.append(clean_item)
            hits += i_hits
        return out_list, hits
    if isinstance(value, tuple):
        out_tuple: list[object] = []
        hits = 0
        for item in value:
            clean_item, i_hits = sanitize_recalled_value(item)
            out_tuple.append(clean_item)
            hits += i_hits
        return tuple(out_tuple), hits
    if isinstance(value, int) and not isinstance(value, bool) and is_card_number(value):
        return REDACTED, 1
    if isinstance(value, str):
        return strip_secret_spans(value)
    return value, 0


def require_clean_value(value: object) -> None:
    """Reject credential spans in JSON leaves and object keys before persistence."""
    if isinstance(value, dict):
        for key, child in value.items():
            require_clean_value(key)
            require_clean_value(child)
            # A label in the key and its secret in the value read as one line.
            if isinstance(key, str) and isinstance(child, (str, int)) and not isinstance(child, bool):
                require_clean_value(f"{key.replace('_', ' ')}: {child}")
    elif isinstance(value, (tuple, list)):
        for child in value:
            require_clean_value(child)
    elif isinstance(value, int) and not isinstance(value, bool) and is_card_number(value):
        raise MemoryRefused("PKM_SECRET_REJECTED", "Credential pattern refused")
    elif isinstance(value, str) and strip_secret_spans(value)[1]:
        raise MemoryRefused("PKM_SECRET_REJECTED", "Credential pattern refused")


def mint_prefixed_id(prefix: str, seed_bytes: bytes) -> str:
    digest = hashlib.sha256(seed_bytes).hexdigest()[:16]
    return f"{prefix}_{digest}"


def validate_blob_id(value: str) -> str:
    if not isinstance(value, str) or not _BLOB_ID_RE.fullmatch(value):
        raise MemoryRefused("MEMORY_INVALID_BLOB_ID", str(value))
    return value


def validate_page_id(value: str) -> str:
    if not isinstance(value, str) or not _PAGE_ID_RE.fullmatch(value):
        raise MemoryRefused("WIKI_INVALID_PAGE_ID", str(value))
    return value


def validate_claim_id(value: str) -> str:
    if not isinstance(value, str) or not _CLAIM_ID_RE.fullmatch(value):
        raise MemoryRefused("WIKI_INVALID_CLAIM_ID", str(value))
    return value


def validate_origin(value: str) -> str:
    if not isinstance(value, str) or not _ORIGIN_RE.fullmatch(value):
        raise MemoryRefused(
            "BLOB_INVALID_ORIGIN",
            f"Origin must be 'files', 'wiki', or 'connector:<source>', got {value!r}",
        )
    return value


def validate_domain(value: str, *, allow_internal: bool = False) -> str:
    if not isinstance(value, str):
        raise MemoryRefused("PKM_INVALID_DOMAIN", "Domain must be a string")
    cleaned = value.strip().lower()
    if not _DOMAIN_RE.fullmatch(cleaned):
        raise MemoryRefused("PKM_INVALID_DOMAIN", f"Invalid domain slug: {value!r}")
    if not allow_internal and cleaned in NON_EXTERNALIZABLE_DOMAINS:
        raise MemoryRefused("PKM_DOMAIN_NON_EXTERNALIZABLE", cleaned)
    return cleaned


def validate_item_path(value: str) -> str:
    if not isinstance(value, str) or not _ITEM_PATH_RE.fullmatch(value):
        raise MemoryRefused("PKM_INVALID_ITEM_PATH", f"Invalid dotted item_path: {value!r}")
    return value


def strip_secret_spans(text: str) -> tuple[str, int]:
    """Redact raw credentials/tokens before persisting into Wiki claims or PKM documents."""
    redacted = text
    count = 0
    for pattern in _SECRET_PATTERNS:
        redacted, n = pattern.subn(REDACTED, redacted)
        count += n

    def screen_field(match: re.Match[str]) -> str:
        nonlocal count
        group = 3 if match[2] else 4
        if not _sensitive_field(match[1], match[group]):
            return match[0]
        count += 1
        start, end = match.span(group)
        return redacted[match.start() : start] + REDACTED + redacted[end : match.end()]

    redacted = _QUOTED_FIELD.sub(screen_field, redacted)
    spans = find_secret_spans(redacted)
    for span in reversed(spans):
        redacted = redacted[: span.start] + REDACTED + redacted[span.end :]
    return redacted, count + len(spans)


class WikiSourceRef(BaseModel):
    """Verifiable provenance pointer linking a Wiki claim or PKM projection to its origin."""

    model_config = ConfigDict(frozen=True)

    source_id: str
    kind: Literal["blob_object", "interaction_turn", "pkm_record", "owner_direct"]
    ref_id: str
    observed_at: str
    excerpt: str = ""

    @field_validator("source_id")
    @classmethod
    def _check_source_id(cls, v: str) -> str:
        if not _SOURCE_ID_RE.fullmatch(v):
            raise ValueError(f"Invalid source_id {v!r}")
        return v


class WikiClaim(BaseModel):
    """Atomic, cited personal fact with explicit supersession and retraction lineage."""

    model_config = ConfigDict(frozen=True)

    claim_id: str
    topic_key: str
    statement: str = Field(min_length=1, max_length=MAX_CLAIM_CHARS)
    structured_value: object = None
    target_domain: str | None = None
    target_item_path: str | None = None
    status: Literal["active", "superseded", "uncertain", "retracted"] = "active"
    superseded_by: str | None = None
    observed_at: str
    sources: tuple[WikiSourceRef, ...]

    @field_validator("claim_id")
    @classmethod
    def _check_claim_id(cls, v: str) -> str:
        return validate_claim_id(v)


class WikiTombstone(BaseModel):
    """Immutable erasure record preventing resurrected stale claims or projections."""

    model_config = ConfigDict(frozen=True)

    tombstone_id: str
    target_kind: Literal["blob", "page", "claim", "pkm"]
    target_id: str
    reason: Literal["owner_forget", "superseded", "retracted", "source_deleted", "reclassified_private"]
    erased_at: str
    shredded_key_slots: int = 0

    @field_validator("tombstone_id")
    @classmethod
    def _check_tombstone_id(cls, v: str) -> str:
        if not _TOMBSTONE_ID_RE.fullmatch(v):
            raise ValueError(f"Invalid tombstone_id {v!r}")
        return v


class WikiProjectionReceipt(BaseModel):
    """Revision-bound projection state tracking eligibility across the PCHP Data Door."""

    model_config = ConfigDict(frozen=True)

    receipt_id: str
    claim_id: str
    page_id: str
    page_revision: int
    domain: str
    item_path: str
    state: Literal["materialized", "private_candidate", "conflicted", "stale"]
    exposure_eligibility: bool
    conflict_reason: str | None = None
    document_revision: int | None = None

    @field_validator("receipt_id")
    @classmethod
    def _check_receipt_id(cls, v: str) -> str:
        if not _PROJECTION_ID_RE.fullmatch(v):
            raise ValueError(f"Invalid projection receipt_id {v!r}")
        return v
