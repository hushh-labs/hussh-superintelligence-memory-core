# SPDX-License-Identifier: Apache-2.0
"""Append-only Hash-Chained Transparency Log for PCHP (`GRANT`, `READ`, `REVOKE`)."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from ..custody import OwnerKeyCustody

GENESIS_HASH = "0" * 64
ReceiptEventType = Literal["GRANT", "READ", "REVOKE"]


class TransparencyReceipt(BaseModel):
    """Single immutable, HMAC-signed link in the owner's hash-chained PCHP Transparency Log."""

    model_config = ConfigDict(frozen=True)

    owner_id: str
    seq: int
    event_type: ReceiptEventType
    requester_id: str
    grant_id: str
    scopes: tuple[str, ...]
    released_fields: tuple[str, ...]
    purpose: str
    created_at_ms: int
    metadata: dict[str, Any]
    prev_hash: str
    hash: str
    signature: str


def canonical_receipt_payload(
    *,
    owner_id: str,
    seq: int,
    event_type: ReceiptEventType,
    requester_id: str,
    grant_id: str,
    scopes: tuple[str, ...],
    released_fields: tuple[str, ...],
    purpose: str,
    created_at_ms: int,
    metadata: dict[str, Any],
) -> str:
    return json.dumps(
        {
            "owner_id": owner_id,
            "seq": seq,
            "event_type": event_type,
            "requester_id": requester_id,
            "grant_id": grant_id,
            "scopes": list(scopes),
            "released_fields": list(released_fields),
            "purpose": purpose,
            "created_at_ms": created_at_ms,
            "metadata": metadata,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def compute_chain_hash(prev_hash: str, canonical_payload: str) -> str:
    return hashlib.sha256(f"{prev_hash}\n{canonical_payload}".encode("utf-8")).hexdigest()


class HashChainedTransparencyLog:
    """Owner-verifiable hash-chained PCHP receipt ledger (`GRANT`, `READ`, `REVOKE`)."""

    def __init__(self, *, custody: OwnerKeyCustody) -> None:
        self.custody = custody
        self._entries: list[TransparencyReceipt] = []

    def append(
        self,
        *,
        event_type: ReceiptEventType,
        requester_id: str,
        grant_id: str,
        scopes: list[str] | tuple[str, ...],
        released_fields: list[str] | tuple[str, ...] = (),
        purpose: str,
        metadata: dict[str, Any] | None = None,
        created_at_ms: int | None = None,
    ) -> TransparencyReceipt:
        seq = len(self._entries) + 1
        prev_hash = GENESIS_HASH if not self._entries else self._entries[-1].hash
        ts_ms = created_at_ms if created_at_ms is not None else int(time.time() * 1000)
        clean_scopes = tuple(sorted({str(s) for s in scopes if s}))
        clean_fields = tuple(sorted({str(f) for f in released_fields if f}))
        meta = dict(metadata or {})

        body = canonical_receipt_payload(
            owner_id=self.custody.owner_id,
            seq=seq,
            event_type=event_type,
            requester_id=requester_id,
            grant_id=grant_id,
            scopes=clean_scopes,
            released_fields=clean_fields,
            purpose=purpose,
            created_at_ms=ts_ms,
            metadata=meta,
        )
        chain_hash = compute_chain_hash(prev_hash, body)
        sig = self.custody.hmac_hex("pchp-transparency-log", chain_hash.encode("utf-8"))

        receipt = TransparencyReceipt(
            owner_id=self.custody.owner_id,
            seq=seq,
            event_type=event_type,
            requester_id=requester_id,
            grant_id=grant_id,
            scopes=clean_scopes,
            released_fields=clean_fields,
            purpose=purpose,
            created_at_ms=ts_ms,
            metadata=meta,
            prev_hash=prev_hash,
            hash=chain_hash,
            signature=sig,
        )
        self._entries.append(receipt)
        return receipt

    def entries(self) -> list[TransparencyReceipt]:
        return list(self._entries)

    def verify_chain(self, entries_override: list[TransparencyReceipt] | None = None) -> tuple[bool, str | None]:
        """Cryptographically verify sequence order, hash linkage, and HMAC signatures."""
        chain = self._entries if entries_override is None else entries_override
        expected_prev = GENESIS_HASH
        for idx, entry in enumerate(chain, start=1):
            if entry.seq != idx:
                return False, f"SEQ_MISMATCH at index {idx}: got {entry.seq}"
            if entry.prev_hash != expected_prev:
                return False, f"PREV_HASH_MISMATCH at seq {entry.seq}"
            body = canonical_receipt_payload(
                owner_id=entry.owner_id,
                seq=entry.seq,
                event_type=entry.event_type,
                requester_id=entry.requester_id,
                grant_id=entry.grant_id,
                scopes=entry.scopes,
                released_fields=entry.released_fields,
                purpose=entry.purpose,
                created_at_ms=entry.created_at_ms,
                metadata=entry.metadata,
            )
            recomputed = compute_chain_hash(entry.prev_hash, body)
            if not hmac.compare_digest(recomputed, entry.hash):
                return False, f"HASH_TAMPERED at seq {entry.seq}"
            expected_sig = self.custody.hmac_hex("pchp-transparency-log", recomputed.encode("utf-8"))
            if not hmac.compare_digest(expected_sig, entry.signature):
                return False, f"SIGNATURE_INVALID at seq {entry.seq}"
            expected_prev = entry.hash
        return True, None
