# SPDX-License-Identifier: Apache-2.0
"""Core encrypted memory primitives: Unified Blob Objects, Personal Wiki, and NoSQL PKM Store."""

from .blobs import BlobDescriptor, BlobView, EncryptedBlobStore, extract_blob_text_and_rows
from .cas import ABSENT, CasObjectStore, FileSystemCasStore, InMemoryCasStore, ObjectVersion
from .contracts import (
    NON_EXTERNALIZABLE_DOMAINS,
    NON_REQUESTABLE_PROJECTION_STATES,
    WIKI_HOT_MAX_CHARS,
    WIKI_RETRIEVED_MAX_CHARS,
    MemoryRefused,
    WikiClaim,
    WikiProjectionReceipt,
    WikiSourceRef,
    WikiTombstone,
    mint_prefixed_id,
    strip_secret_spans,
)
from .maintenance import (
    ForgetOutcomeCode,
    ForgetPropagationResult,
    MaintenanceReport,
    WikiMaintenanceRunner,
    normalize_statement_fingerprint,
)
from .pkm import EncryptedPkmStore, PkmDocument
from .wiki import EncryptedWikiLibrary, WikiPageRevision, render_wiki_page_markdown

__all__ = [
    "ABSENT",
    "BlobDescriptor",
    "BlobView",
    "CasObjectStore",
    "EncryptedBlobStore",
    "EncryptedPkmStore",
    "EncryptedWikiLibrary",
    "FileSystemCasStore",
    "ForgetOutcomeCode",
    "ForgetPropagationResult",
    "InMemoryCasStore",
    "MaintenanceReport",
    "MemoryRefused",
    "NON_EXTERNALIZABLE_DOMAINS",
    "NON_REQUESTABLE_PROJECTION_STATES",
    "ObjectVersion",
    "PkmDocument",
    "WIKI_HOT_MAX_CHARS",
    "WIKI_RETRIEVED_MAX_CHARS",
    "WikiClaim",
    "WikiMaintenanceRunner",
    "WikiPageRevision",
    "WikiProjectionReceipt",
    "WikiSourceRef",
    "WikiTombstone",
    "extract_blob_text_and_rows",
    "mint_prefixed_id",
    "normalize_statement_fingerprint",
    "render_wiki_page_markdown",
    "strip_secret_spans",
]
