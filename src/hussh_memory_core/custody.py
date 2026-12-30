# SPDX-License-Identifier: Apache-2.0
"""Local owner key custody with HKDF-SHA256 derivation, AES-256-GCM, and cryptographic erasure."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CAS_KEYRING_PATH = "custody/keyring.hce"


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


def _derive_wrap_key(owner_id: str, master_key: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=f"hussh/keyring-wrap/v1/{owner_id}".encode("utf-8"),
    ).derive(master_key)


def _derive_durable_record_key(owner_id: str, master_key: bytes, namespace: str) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=f"hussh/durable/v1/{owner_id}/{namespace}".encode("utf-8"),
    ).derive(master_key)


@dataclass
class OwnerKeyCustody:
    """Ephemeral or CAS-sealed local 256-bit owner key ring supporting O(1) cryptographic erasure.

    Each logical item (`item_id`, such as a blob ID, wiki page ID, or PKM document key) holds an
    independent wrapped 256-bit Data Encryption Key (DEK) minted with unstored random salt so
    `destroy_item_key(item_id)` permanently shreds that item's key material without touching
    sibling items or requiring Cloud KMS.
    """

    owner_id: str
    master_key: bytes = field(default_factory=lambda: os.urandom(32), repr=False)
    _item_deks: dict[tuple[str, int], bytes] = field(default_factory=dict, repr=False)
    _erased_items: set[str] = field(default_factory=set, repr=False)
    _item_epochs: dict[str, int] = field(default_factory=dict, repr=False)
    _keyring_epoch: int = field(default=0, repr=False)
    _keyring_store: Any = field(default=None, repr=False)
    _keyring_path: str = field(default=CAS_KEYRING_PATH, repr=False)

    def __post_init__(self) -> None:
        if not self.owner_id or not isinstance(self.owner_id, str):
            raise ValueError("owner_id must be a non-empty string")
        if not isinstance(self.master_key, (bytes, bytearray)) or len(self.master_key) != 32:
            raise ValueError("master_key must be 32 raw bytes")
        self.master_key = bytes(self.master_key)

    @property
    def keyring_epoch(self) -> int:
        return self._keyring_epoch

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

    def seal_durable_record(self, *, namespace: str, object_path: str, plaintext: bytes) -> bytes:
        """Seal an owner audit/tombstone record in `HCE1` under a master-derived scope key.

        Unlike per-item content DEKs (which are individually shredded), durable anti-resurrection
        tombstones must remain readable under `master_key` even if an older keyring snapshot is
        later presented against the store.
        """
        key = _derive_durable_record_key(self.owner_id, self.master_key, namespace)
        nonce = os.urandom(12)
        aad = canonical_aad(self.owner_id, namespace, object_path, 0)
        ct = AESGCM(key).encrypt(nonce, plaintext, aad)
        return b"HCE1" + (0).to_bytes(4, "big") + nonce + ct

    def open_durable_record(self, *, namespace: str, object_path: str, blob: bytes) -> bytes:
        """Authenticate and decrypt a master-scoped `HCE1` durable record."""
        if not isinstance(blob, (bytes, bytearray)) or len(blob) < 4 + 4 + 12 + 16 or blob[:4] != b"HCE1":
            raise CustodyRefused("CUSTODY_CIPHERTEXT_MALFORMED", "Invalid HCE1 envelope header")
        epoch = int.from_bytes(blob[4:8], "big")
        key = _derive_durable_record_key(self.owner_id, self.master_key, namespace)
        nonce = bytes(blob[8:20])
        ct = bytes(blob[20:])
        aad = canonical_aad(self.owner_id, namespace, object_path, epoch)
        try:
            return AESGCM(key).decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            raise CustodyRefused("CUSTODY_INTEGRITY_FAILED", "AES-GCM authentication failed") from exc

    def block_erased_item(self, item_id: str, *, persist: bool = True) -> None:
        """Enforce an external durable tombstone inside custody using erase-wins semantics."""
        removed = False
        for slot in [k for k in self._item_deks if k[0] == item_id]:
            del self._item_deks[slot]
            removed = True
        if self._item_epochs.pop(item_id, None) is not None:
            removed = True
        if item_id not in self._erased_items:
            self._erased_items.add(item_id)
            removed = True
        if removed and persist and self._keyring_store is not None:
            self.save_keyring_to_cas()

    def bind_cas_keyring(
        self,
        store: Any,
        *,
        path: str = CAS_KEYRING_PATH,
        persist_now: bool = False,
    ) -> None:
        """Enable automatic write-ahead CAS persistence for every DEK mint and erasure."""
        self._keyring_store = store
        self._keyring_path = path
        if persist_now:
            self.save_keyring_to_cas()

    def _decode_cas_keyring_blob(self, *, path: str, blob: bytes) -> tuple[int, dict[str, object]]:
        if not isinstance(blob, (bytes, bytearray)) or len(blob) < 4 + 4 + 12 + 16 or blob[:4] != b"HCE1":
            raise CustodyRefused("CUSTODY_CIPHERTEXT_MALFORMED", "Invalid HCE1 keyring envelope")
        epoch = int.from_bytes(blob[4:8], "big")
        wrap_key = _derive_wrap_key(self.owner_id, self.master_key)
        nonce = bytes(blob[8:20])
        ct = bytes(blob[20:])
        aad = canonical_aad(self.owner_id, "custody_keyring", path, epoch)
        try:
            opened = AESGCM(wrap_key).decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            raise CustodyRefused("CUSTODY_INTEGRITY_FAILED", "Keyring envelope authentication failed") from exc
        parsed = json.loads(opened.decode("utf-8"))
        if not isinstance(parsed, dict) or str(parsed.get("owner_id")) != self.owner_id:
            raise CustodyRefused("CUSTODY_OWNER_MISMATCH", "Keyring owner mismatch")
        return epoch, parsed

    def save_keyring_to_cas(self, store: Any | None = None, *, path: str | None = None) -> int:
        """Persist the owner keyring as an `HCE1`-sealed monotonic CAS object (erase-wins)."""
        target_store = store if store is not None else self._keyring_store
        if target_store is None:
            raise CustodyRefused("CUSTODY_KEYRING_STORE_UNBOUND", "No CAS store bound for keyring persistence")
        target_path = path or self._keyring_path
        existing_raw, existing_ver = target_store.get_with_generation(target_path)
        if existing_raw is not None and not existing_ver.is_absent:
            existing_epoch, existing_snap = self._decode_cas_keyring_blob(path=target_path, blob=existing_raw)
            if self._keyring_epoch < existing_epoch:
                raise CustodyRefused(
                    "CUSTODY_KEYRING_ROLLBACK_REFUSED",
                    f"Refused stale keyring epoch {self._keyring_epoch} behind persisted {existing_epoch}",
                )
            for item_id in existing_snap.get("erased_items", []):  # type: ignore[union-attr]
                sid = str(item_id)
                self._erased_items.add(sid)
                self._item_epochs.pop(sid, None)
                for slot in [k for k in self._item_deks if k[0] == sid]:
                    del self._item_deks[slot]
            next_epoch = max(self._keyring_epoch, existing_epoch + 1)
        else:
            next_epoch = max(1, self._keyring_epoch)

        snapshot = self.export_keyring_snapshot()
        snapshot["keyring_epoch"] = next_epoch
        payload = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode("utf-8")
        wrap_key = _derive_wrap_key(self.owner_id, self.master_key)
        nonce = os.urandom(12)
        aad = canonical_aad(self.owner_id, "custody_keyring", target_path, next_epoch)
        ct = AESGCM(wrap_key).encrypt(nonce, payload, aad)
        sealed = b"HCE1" + next_epoch.to_bytes(4, "big") + nonce + ct

        committed = target_store.put_if_generation(target_path, sealed, existing_ver)
        if committed is None:
            raise CustodyRefused("CUSTODY_KEYRING_CAS_CONFLICT", f"Concurrent keyring update on {target_path}")
        self._keyring_epoch = next_epoch
        return next_epoch

    @classmethod
    def open_or_create_in_cas(
        cls,
        *,
        owner_id: str,
        master_key: bytes,
        store: Any,
        path: str = CAS_KEYRING_PATH,
        extra_erased_items: Iterable[str] = (),
    ) -> OwnerKeyCustody:
        """Hydrate an `HCE1`-sealed CAS keyring or initialize a fresh bound keyring with erase-wins fencing."""
        extra = {str(x) for x in extra_erased_items}
        raw, ver = store.get_with_generation(path)
        if raw is None or ver.is_absent:
            custody = cls(owner_id=owner_id, master_key=master_key)
            custody._erased_items.update(extra)
            custody.bind_cas_keyring(store, path=path, persist_now=bool(extra))
            return custody

        probe = cls(owner_id=owner_id, master_key=master_key)
        epoch, snap = probe._decode_cas_keyring_blob(path=path, blob=raw)
        prior_erased = {str(x) for x in snap.get("erased_items", [])}  # type: ignore[union-attr]
        custody = cls.restore_keyring_snapshot(master_key, snap, extra_erased_items=extra)
        custody._keyring_epoch = max(custody._keyring_epoch, epoch)
        custody.bind_cas_keyring(store, path=path, persist_now=False)
        if not extra.issubset(prior_erased):
            custody.save_keyring_to_cas()
        return custody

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
            # Random 128-bit salt is never written to the HCE1 envelope so shredding the slot
            # makes prior ciphertexts permanently unrecoverable even with master_key.
            dek = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=os.urandom(16),
                info=f"hussh/dek/v1/{self.owner_id}/{item_id}/{epoch}".encode("utf-8"),
            ).derive(self.master_key)
            prev_epoch_val = self._item_epochs.get(item_id)
            self._item_deks[slot] = dek
            self._item_epochs[item_id] = max(prev_epoch_val or 0, epoch)
            if self._keyring_store is None:
                self._keyring_epoch += 1
            else:
                try:
                    # Write-ahead keyring durability: persist DEK before sealing any object.
                    self.save_keyring_to_cas()
                except Exception:
                    del self._item_deks[slot]
                    if prev_epoch_val is None:
                        self._item_epochs.pop(item_id, None)
                    else:
                        self._item_epochs[item_id] = prev_epoch_val
                    raise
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

    def item_key_count(self, item_id: str) -> int:
        """Count the slots covered by a write-ahead erasure marker."""
        return sum(key_id == item_id for key_id, _ in self._item_deks)

    def destroy_item_key(self, item_id: str) -> int:
        """Cryptographically shred all DEK epochs for `item_id`. Returns count of shredded key slots."""
        shredded = 0
        for slot in [k for k in self._item_deks if k[0] == item_id]:
            del self._item_deks[slot]
            shredded += 1
        self._item_epochs.pop(item_id, None)
        already_erased = item_id in self._erased_items
        self._erased_items.add(item_id)
        if shredded > 0 or not already_erased:
            if self._keyring_store is None:
                self._keyring_epoch += 1
            else:
                self.save_keyring_to_cas()
        return shredded

    def export_keyring_snapshot(self) -> dict[str, object]:
        """Serialize active DEKs wrapped under `master_key` with monotonic epoch metadata."""
        wrap_key = _derive_wrap_key(self.owner_id, self.master_key)
        aead = AESGCM(wrap_key)
        entries: list[dict[str, object]] = []
        for (item_id, epoch), dek in sorted(self._item_deks.items()):
            if item_id in self._erased_items:
                continue
            nonce = os.urandom(12)
            aad = f"{self.owner_id}|{item_id}|{epoch}".encode("utf-8")
            wrapped = nonce + aead.encrypt(nonce, dek, aad)
            entries.append({"item_id": item_id, "epoch": epoch, "wrapped_hex": wrapped.hex()})
        return {
            "owner_id": self.owner_id,
            "keyring_epoch": self._keyring_epoch,
            "erased_items": sorted(self._erased_items),
            "item_epochs": dict(sorted(self._item_epochs.items())),
            "entries": entries,
        }

    @classmethod
    def restore_keyring_snapshot(
        cls,
        master_key: bytes,
        snapshot: dict[str, object],
        *,
        extra_erased_items: Iterable[str] = (),
    ) -> OwnerKeyCustody:
        owner_id = str(snapshot["owner_id"])
        custody = cls(owner_id=owner_id, master_key=master_key)
        erased = {str(x) for x in snapshot.get("erased_items", [])}  # type: ignore[arg-type]
        erased.update(str(x) for x in extra_erased_items)
        custody._erased_items = erased
        custody._keyring_epoch = int(snapshot.get("keyring_epoch", 0))  # type: ignore[arg-type]
        raw_epochs = snapshot.get("item_epochs", {})
        if isinstance(raw_epochs, dict):
            custody._item_epochs = {
                str(k): int(v) for k, v in raw_epochs.items() if str(k) not in erased
            }
        wrap_key = _derive_wrap_key(owner_id, custody.master_key)
        aead = AESGCM(wrap_key)
        for entry in snapshot.get("entries", []):  # type: ignore[union-attr]
            item_id = str(entry["item_id"])
            if item_id in erased:
                continue
            epoch = int(entry["epoch"])
            raw = bytes.fromhex(str(entry["wrapped_hex"]))
            aad = f"{owner_id}|{item_id}|{epoch}".encode("utf-8")
            try:
                custody._item_deks[(item_id, epoch)] = aead.decrypt(raw[:12], raw[12:], aad)
            except InvalidTag as exc:
                raise CustodyRefused("CUSTODY_INTEGRITY_FAILED", "Wrapped DEK authentication failed") from exc
        return custody

    def reconcile_keyring_snapshot(
        self,
        snapshot: dict[str, object],
        *,
        extra_erased_items: Iterable[str] = (),
    ) -> dict[str, int]:
        """Merge an external or backup keyring snapshot using monotonic erase-wins semantics.

        Live keys missing locally can be recovered, while any item erased locally, in the snapshot,
        or in durable tombstones (`extra_erased_items`) is strictly refused from resurrection.
        """
        if str(snapshot.get("owner_id")) != self.owner_id:
            raise CustodyRefused("CUSTODY_OWNER_MISMATCH", "Snapshot owner_id does not match custody")
        snap_epoch = int(snapshot.get("keyring_epoch", 0))  # type: ignore[arg-type]
        merged_erased = set(self._erased_items)
        merged_erased.update(str(x) for x in snapshot.get("erased_items", []))  # type: ignore[arg-type]
        merged_erased.update(str(x) for x in extra_erased_items)

        self._erased_items = merged_erased
        for item_id in merged_erased:
            self._item_epochs.pop(item_id, None)
            for slot in [k for k in self._item_deks if k[0] == item_id]:
                del self._item_deks[slot]

        wrap_key = _derive_wrap_key(self.owner_id, self.master_key)
        aead = AESGCM(wrap_key)
        recovered = 0
        blocked_erased = 0
        for entry in snapshot.get("entries", []):  # type: ignore[union-attr]
            item_id = str(entry["item_id"])
            epoch = int(entry["epoch"])
            if item_id in merged_erased:
                blocked_erased += 1
                continue
            raw = bytes.fromhex(str(entry["wrapped_hex"]))
            aad = f"{self.owner_id}|{item_id}|{epoch}".encode("utf-8")
            try:
                dek = aead.decrypt(raw[:12], raw[12:], aad)
            except InvalidTag as exc:
                raise CustodyRefused("CUSTODY_INTEGRITY_FAILED", "Wrapped DEK authentication failed") from exc
            slot = (item_id, epoch)
            if slot not in self._item_deks:
                self._item_deks[slot] = dek
                self._item_epochs[item_id] = max(self._item_epochs.get(item_id, 0), epoch)
                recovered += 1

        self._keyring_epoch = max(self._keyring_epoch, snap_epoch) + 1
        if self._keyring_store is not None:
            self.save_keyring_to_cas()
        return {
            "recovered_keys": recovered,
            "blocked_erased_keys": blocked_erased,
            "keyring_epoch": self._keyring_epoch,
        }
