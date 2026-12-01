# SPDX-License-Identifier: Apache-2.0
"""Local owner key custody with HKDF-SHA256 derivation, AES-256-GCM, and cryptographic erasure."""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class CustodyRefused(PermissionError):
    """Raised when ciphertext fails authentication or a key epoch has been erased."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = code
        super().__init__(message or code)


def canonical_aad(owner_id: str, namespace: str, object_path: str, epoch: int = 0) -> bytes:
    """Bind ciphertext to owner, storage namespace, exact path, and key epoch."""
    if not owner_id or not namespace or not object_path or epoch < 0:
        raise CustodyRefused("CUSTODY_INVALID_AAD", "AAD requires non-empty owner, namespace, path, and epoch >= 0")
    return f"hussh/core/v1|{owner_id}|{namespace}|{object_path}|epoch={epoch}".encode("utf-8")


@dataclass
class OwnerKeyCustody:
    """Ephemeral or file-sealed local 256-bit owner key ring supporting O(1) cryptographic erasure.

    Each logical item (`item_id`, such as a blob ID, wiki page ID, or PKM document key) holds an
    independent wrapped 256-bit Data Encryption Key (DEK) so `destroy_item_key(item_id)` permanently
    shreds that item's key material without touching sibling items or requiring Cloud KMS.
    """

    owner_id: str
    master_key: bytes = field(default_factory=lambda: os.urandom(32), repr=False)
    _item_deks: dict[tuple[str, int], bytes] = field(default_factory=dict, repr=False)
    _erased_items: set[str] = field(default_factory=set, repr=False)
    _item_epochs: dict[str, int] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if not self.owner_id or not isinstance(self.owner_id, str):
            raise ValueError("owner_id must be a non-empty string")
        if not isinstance(self.master_key, (bytes, bytearray)) or len(self.master_key) != 32:
            raise ValueError("master_key must be 32 raw bytes")
        self.master_key = bytes(self.master_key)

    @classmethod
    def deterministic_for_tests(cls, owner_id: str, passphrase: str = "dev-test-seed") -> OwnerKeyCustody:
        """Derive a reproducible 32-byte test key strictly for local fixtures and CLI inspection."""
        seed = hashlib.sha256(f"hussh-test-custody:{owner_id}:{passphrase}".encode("utf-8")).digest()
        return cls(owner_id=owner_id, master_key=seed)

    def signing_key_bytes(self, purpose: str) -> bytes:
        """Derive a domain-separated 32-byte HMAC key (for PCHP handles, receipts, or blind refs)."""
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=f"hussh/signing/v1/{self.owner_id}/{purpose}".encode("utf-8"),
        ).derive(self.master_key)

    def hmac_hex(self, purpose: str, message: bytes) -> str:
        key = self.signing_key_bytes(purpose)
        return hmac.new(key, message, hashlib.sha256).hexdigest()

    def current_epoch(self, item_id: str) -> int:
        if item_id in self._erased_items:
            raise CustodyRefused("CUSTODY_KEY_ERASED", f"Key material erased for {item_id}")
        return self._item_epochs.get(item_id, 0)

    def _get_or_mint_dek(self, item_id: str, epoch: int) -> bytes:
        if item_id in self._erased_items:
            raise CustodyRefused("CUSTODY_KEY_ERASED", f"Key material erased for {item_id}")
        slot = (item_id, epoch)
        dek = self._item_deks.get(slot)
        if dek is None:
            # Deterministic initial derivation seeded with random salt stored in-memory so shredding
            # the slot makes prior ciphertexts permanently unrecoverable.
            dek = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=os.urandom(16),
                info=f"hussh/dek/v1/{self.owner_id}/{item_id}/{epoch}".encode("utf-8"),
            ).derive(self.master_key)
            self._item_deks[slot] = dek
            self._item_epochs[item_id] = max(self._item_epochs.get(item_id, 0), epoch)
        return dek

    def seal(self, *, namespace: str, item_id: str, object_path: str, plaintext: bytes) -> bytes:
        """Encrypt `plaintext` under `(item_id, current_epoch)` with 12-byte nonce + AAD."""
        epoch = self.current_epoch(item_id)
        dek = self._get_or_mint_dek(item_id, epoch)
        nonce = os.urandom(12)
        aad = canonical_aad(self.owner_id, namespace, object_path, epoch)
        ct = AESGCM(dek).encrypt(nonce, plaintext, aad)
        header = epoch.to_bytes(4, "big")
        return b"HCE1" + header + nonce + ct

    def open(self, *, namespace: str, item_id: str, object_path: str, blob: bytes) -> bytes:
        """Authenticate and decrypt ciphertext produced by `seal`, failing closed if erased or tampered."""
        if item_id in self._erased_items:
            raise CustodyRefused("CUSTODY_KEY_ERASED", f"Key material erased for {item_id}")
        if not isinstance(blob, (bytes, bytearray)) or len(blob) < 4 + 4 + 12 + 16 or blob[:4] != b"HCE1":
            raise CustodyRefused("CUSTODY_CIPHERTEXT_MALFORMED", "Invalid HCE1 envelope header")
        epoch = int.from_bytes(blob[4:8], "big")
        dek = self._item_deks.get((item_id, epoch))
        if dek is None:
            raise CustodyRefused("CUSTODY_KEY_ERASED", f"Missing or shredded key epoch {epoch} for {item_id}")
        nonce = bytes(blob[8:20])
        ct = bytes(blob[20:])
        aad = canonical_aad(self.owner_id, namespace, object_path, epoch)
        try:
            return AESGCM(dek).decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            raise CustodyRefused("CUSTODY_INTEGRITY_FAILED", "AES-GCM authentication failed") from exc

    def destroy_item_key(self, item_id: str) -> int:
        """Cryptographically shred all DEK epochs for `item_id`. Returns count of shredded key slots."""
        shredded = 0
        for slot in [k for k in self._item_deks if k[0] == item_id]:
            del self._item_deks[slot]
            shredded += 1
        self._item_epochs.pop(item_id, None)
        self._erased_items.add(item_id)
        return shredded

    def export_keyring_snapshot(self) -> dict[str, object]:
        """Serialize active DEKs wrapped under `master_key` so CLI inspection works across invocations."""
        wrap_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=f"hussh/keyring-wrap/v1/{self.owner_id}".encode("utf-8"),
        ).derive(self.master_key)
        aead = AESGCM(wrap_key)
        entries: list[dict[str, object]] = []
        for (item_id, epoch), dek in sorted(self._item_deks.items()):
            nonce = os.urandom(12)
            aad = f"{self.owner_id}|{item_id}|{epoch}".encode("utf-8")
            wrapped = nonce + aead.encrypt(nonce, dek, aad)
            entries.append({"item_id": item_id, "epoch": epoch, "wrapped_hex": wrapped.hex()})
        return {
            "owner_id": self.owner_id,
            "erased_items": sorted(self._erased_items),
            "item_epochs": dict(sorted(self._item_epochs.items())),
            "entries": entries,
        }

    @classmethod
    def restore_keyring_snapshot(cls, master_key: bytes, snapshot: dict[str, object]) -> OwnerKeyCustody:
        owner_id = str(snapshot["owner_id"])
        custody = cls(owner_id=owner_id, master_key=master_key)
        custody._erased_items = {str(x) for x in snapshot.get("erased_items", [])}  # type: ignore[arg-type]
        raw_epochs = snapshot.get("item_epochs", {})
        if isinstance(raw_epochs, dict):
            custody._item_epochs = {str(k): int(v) for k, v in raw_epochs.items()}
        wrap_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=f"hussh/keyring-wrap/v1/{owner_id}".encode("utf-8"),
        ).derive(custody.master_key)
        aead = AESGCM(wrap_key)
        for entry in snapshot.get("entries", []):  # type: ignore[union-attr]
            item_id = str(entry["item_id"])
            epoch = int(entry["epoch"])
            raw = bytes.fromhex(str(entry["wrapped_hex"]))
            aad = f"{owner_id}|{item_id}|{epoch}".encode("utf-8")
            custody._item_deks[(item_id, epoch)] = aead.decrypt(raw[:12], raw[12:], aad)
        return custody
