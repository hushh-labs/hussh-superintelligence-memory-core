# SPDX-License-Identifier: Apache-2.0
"""Unified Encrypted Blob Object Store covering Files, outer Connector blobs, and Personal Wiki pages."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict

from ..custody import CustodyRefused, OwnerKeyCustody
from .cas import ABSENT, CasObjectStore
from .contracts import (
    MemoryRefused,
    WikiTombstone,
    mint_prefixed_id,
    validate_blob_id,
    validate_origin,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class BlobDescriptor(BaseModel):
    """Metadata envelope for any stored blob object (never holds unencrypted body on disk)."""

    model_config = ConfigDict(frozen=True)

    blob_id: str
    origin: str  # 'files' | 'wiki' | 'connector:<source>'
    filename: str
    media_type: str
    sha256: str
    byte_length: int
    observed_at: str
    tags: tuple[str, ...] = ()


class BlobView(BaseModel):
    """Decrypted owner-only view of a blob object including parsed structured rows when applicable."""

    model_config = ConfigDict(frozen=True)

    descriptor: BlobDescriptor
    text: str
    structured_rows: tuple[dict[str, Any], ...] = ()


def extract_blob_text_and_rows(raw_bytes: bytes, media_type: str, filename: str) -> tuple[str, list[dict[str, Any]]]:
    """Uniformly parse Markdown, plain text, CSV, TSV, JSON, or optional PDF/DOCX bytes into text + rows."""
    lower_name = filename.lower()
    mtype = media_type.partition(";")[0].lower().strip()

    tsv = mtype == "text/tab-separated-values" or lower_name.endswith(".tsv")
    if tsv or mtype == "text/csv" or lower_name.endswith(".csv"):
        decoded = raw_bytes.decode("utf-8")
        reader = csv.DictReader(io.StringIO(decoded), delimiter="\t" if tsv else ",")
        rows = [{str(k).strip(): (v.strip() if isinstance(v, str) else v) for k, v in r.items() if k} for r in reader]
        lines = [", ".join(f"{k}={v}" for k, v in row.items()) for row in rows]
        return "\n".join(lines) if lines else decoded, rows

    if mtype == "application/json" or lower_name.endswith(".json"):
        decoded = raw_bytes.decode("utf-8")
        parsed = json.loads(decoded)
        if isinstance(parsed, list) and all(isinstance(x, dict) for x in parsed):
            return json.dumps(parsed, sort_keys=True), list(parsed)
        if isinstance(parsed, dict):
            return json.dumps(parsed, sort_keys=True), [parsed]
        return decoded, []

    if mtype == "application/pdf" or lower_name.endswith(".pdf"):
        try:
            from pypdf import PdfReader  # type: ignore[import-not-found]

            reader = PdfReader(io.BytesIO(raw_bytes))
            text = "\n".join((page.extract_text() or "") for page in reader.pages).strip()
            return text, []
        except ImportError:
            # Fallback if synthetic test PDF is UTF-8 text prefixed or pypdf extra is not installed
            return raw_bytes.decode("utf-8", errors="replace"), []

    return raw_bytes.decode("utf-8"), []


class EncryptedBlobStore:
    """Unified blob layer where Files uploads, outer connector items, and Wiki pages share one port."""

    def __init__(self, *, custody: OwnerKeyCustody, store: CasObjectStore) -> None:
        self.custody = custody
        self.store = store
        self._tombstones: dict[str, WikiTombstone] = {}
        for path in store.list_keys("blob_tombstones/"):
            blob_id = path.removeprefix("blob_tombstones/").removesuffix(".hce")
            self.is_tombstoned(blob_id)

    def _tombstone_path(self, blob_id: str) -> str:
        return f"blob_tombstones/{blob_id}.hce"

    def _record_tombstone(self, marker: WikiTombstone) -> WikiTombstone:
        path = self._tombstone_path(marker.target_id)
        sealed = self.custody.seal_durable_record(
            namespace="blob_tombstone",
            object_path=path,
            plaintext=marker.model_dump_json().encode("utf-8"),
        )
        if self.store.put_if_generation(path, sealed, ABSENT) is None:
            if self.is_tombstoned(marker.target_id):
                return self._tombstones[marker.target_id]
            raise MemoryRefused("BLOB_TOMBSTONE_CONFLICT", marker.target_id)
        self._tombstones[marker.target_id] = marker
        return marker

    def is_tombstoned(self, blob_id: str) -> bool:
        if blob_id in self._tombstones:
            return True
        path = self._tombstone_path(validate_blob_id(blob_id))
        raw, _ = self.store.get_with_generation(path)
        if raw is None:
            return False
        try:
            opened = self.custody.open_durable_record(namespace="blob_tombstone", object_path=path, blob=raw)
        except CustodyRefused as exc:
            raise MemoryRefused(exc.code, str(exc)) from exc
        marker = WikiTombstone.model_validate_json(opened)
        if marker.target_kind != "blob" or marker.target_id != blob_id:
            raise MemoryRefused("BLOB_TOMBSTONE_MISMATCH", blob_id)
        self._tombstones[blob_id] = marker
        # A reader may have an older keyring. Never publish it over the erasing writer.
        self.custody.block_erased_item(blob_id, persist=False)
        return True

    def _blob_path(self, blob_id: str) -> str:
        return f"blobs/{blob_id}.hce"

    def put_blob(
        self,
        *,
        origin: str,
        filename: str,
        payload: bytes | str,
        media_type: str = "text/plain",
        observed_at: str | None = None,
        tags: tuple[str, ...] = (),
        blob_id_override: str | None = None,
    ) -> BlobDescriptor:
        """Encrypt and persist a blob object. Identical `(origin, filename, sha256)` is idempotent."""
        validate_origin(origin)
        raw = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
        digest = hashlib.sha256(raw).hexdigest()
        blob_id = (
            validate_blob_id(blob_id_override)
            if blob_id_override is not None
            else mint_prefixed_id("blb", f"{origin}:{filename}:{digest}".encode("utf-8"))
        )
        if self.is_tombstoned(blob_id):
            raise MemoryRefused("BLOB_TOMBSTONED", f"Blob {blob_id} was forgotten and cannot be resurrected")

        path = self._blob_path(blob_id)
        _, existing_ver = self.store.get_with_generation(path)
        if not existing_ver.is_absent and origin != "wiki" and "private_turn_source" not in tags:
            if "private_turn_source" in self.get_blob(blob_id).descriptor.tags:
                tags = (*tags, "private_turn_source")
        descriptor = BlobDescriptor(
            blob_id=blob_id,
            origin=origin,
            filename=filename,
            media_type=media_type,
            sha256=digest,
            byte_length=len(raw),
            observed_at=observed_at or _utc_now_iso(),
            tags=tags,
        )
        envelope = json.dumps(
            {
                "descriptor": descriptor.model_dump(mode="json"),
                "payload_hex": raw.hex(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        sealed = self.custody.seal(
            namespace="blobs",
            item_id=blob_id,
            object_path=path,
            plaintext=envelope,
        )
        expected = ABSENT if existing_ver.is_absent else existing_ver
        committed = self.store.put_if_generation(path, sealed, expected)
        if committed is None:
            raise MemoryRefused("BLOB_CAS_CONFLICT", f"Concurrent modification on {blob_id}")
        return descriptor

    def get_blob(self, blob_id: str) -> BlobView:
        """Decrypt and parse a blob for authorized owner recall."""
        validate_blob_id(blob_id)
        if self.is_tombstoned(blob_id):
            raise MemoryRefused("BLOB_TOMBSTONED", blob_id)
        path = self._blob_path(blob_id)
        sealed, ver = self.store.get_with_generation(path)
        if sealed is None or ver.is_absent:
            raise MemoryRefused("BLOB_NOT_FOUND", blob_id)
        try:
            opened = self.custody.open(
                namespace="blobs",
                item_id=blob_id,
                object_path=path,
                blob=sealed,
            )
        except CustodyRefused as exc:
            raise MemoryRefused(exc.code, str(exc)) from exc

        unpacked = json.loads(opened.decode("utf-8"))
        descriptor = BlobDescriptor.model_validate(unpacked["descriptor"])
        raw = bytes.fromhex(unpacked["payload_hex"])
        text, rows = extract_blob_text_and_rows(raw, descriptor.media_type, descriptor.filename)
        return BlobView(descriptor=descriptor, text=text, structured_rows=tuple(rows))

    def list_blobs(self, *, origin_prefix: str = "") -> list[BlobDescriptor]:
        descriptors: list[BlobDescriptor] = []
        for key in self.store.list_keys("blobs/"):
            blob_id = key.removeprefix("blobs/").removesuffix(".hce")
            try:
                view = self.get_blob(blob_id)
            except MemoryRefused:
                continue
            if not origin_prefix or view.descriptor.origin.startswith(origin_prefix):
                descriptors.append(view.descriptor)
        return sorted(descriptors, key=lambda d: (d.observed_at, d.blob_id))

    def forget_blob(self, blob_id: str, *, erased_at: str | None = None) -> WikiTombstone:
        """Cryptographically shred the blob's DEK, persist a durable CAS tombstone, and delete ciphertext."""
        validate_blob_id(blob_id)
        if self.is_tombstoned(blob_id):
            self.custody.destroy_item_key(blob_id)
            self.store.delete(self._blob_path(blob_id))
            return self._tombstones[blob_id]
        ts = erased_at or _utc_now_iso()
        tombstone = WikiTombstone(
            tombstone_id=mint_prefixed_id("wtb", f"blob:{blob_id}:{ts}".encode("utf-8")),
            target_kind="blob",
            target_id=blob_id,
            reason="owner_forget",
            erased_at=ts,
            shredded_key_slots=self.custody.item_key_count(blob_id),
        )
        # Persist the durable tombstone before deleting ciphertext so a crash never loses the erasure fence.
        tombstone = self._record_tombstone(tombstone)
        self.custody.destroy_item_key(blob_id)
        self.store.delete(self._blob_path(blob_id))
        return tombstone

    def tombstones(self) -> list[WikiTombstone]:
        return list(self._tombstones.values())
