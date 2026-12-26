# SPDX-License-Identifier: Apache-2.0
"""PCHP Data Door: CRT, DAT (`HFG:` handle), Sealed Envelope, Pairwise Subject Ref, and Revocation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
import uuid
from typing import TYPE_CHECKING, Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import BaseModel, ConfigDict

from ..custody import OwnerKeyCustody
from ..memory.contracts import UnreadablePkmRecord
if TYPE_CHECKING:
    from ..memory.pkm import EncryptedPkmStore
    from ..memory.wiki import EncryptedWikiLibrary
from .ledger import HashChainedTransparencyLog, TransparencyReceipt
from .scope_registry import PchpScopeRegistry

DAT_HANDLE_PREFIX = "HFG"
MAX_TTL_SECONDS = 365 * 24 * 60 * 60


class PchpRefused(PermissionError):
    """Fail-closed PCHP error raised on missing consent, expired/revoked DAT, or scope violation."""

    def __init__(self, code: str, message: str = "", *, required_scopes: tuple[str, ...] = ()) -> None:
        self.code = code
        self.message = message or code
        self.required_scopes = required_scopes
        super().__init__(f"{code}: {self.message}" if message else code)


class PchpHandshakeRequest(BaseModel):
    """Channel-agnostic counterparty knock asking for scoped access (email, peer agent, web, or device)."""

    model_config = ConfigDict(frozen=True)

    request_id: str
    requester_id: str
    requested_scopes: tuple[str, ...]
    purpose: str
    ttl_seconds: int = 3600
    thread_id: str = "default"
    prompt_context: str = ""
    idempotency_key: str = ""


class ConsentReceiptToken(BaseModel):
    """Owner's signed statement (CRT): requester, approved scopes, purpose, expiry, and signature."""

    model_config = ConfigDict(frozen=True)

    grant_id: str
    owner_subject_ref: str
    requester_id: str
    approved_scopes: tuple[str, ...]
    unmapped_scopes: tuple[str, ...]
    purpose: str
    issued_at_ms: int
    expires_at_ms: int
    crt_signature: str


class SealedEnvelope(BaseModel):
    """PCHP Sealed Envelope carrying AES-256-GCM encrypted scoped facts + provenance + receipt."""

    model_config = ConfigDict(frozen=True)

    envelope_id: str
    grant_id: str
    owner_subject_ref: str
    requester_id: str
    thread_id: str
    aad_json: str
    nonce_hex: str
    ciphertext_hex: str
    released_scopes: tuple[str, ...]
    missing_scopes: tuple[str, ...]
    read_receipt_hash: str

    def open_with_session_key(self, envelope_key: bytes) -> dict[str, Any]:
        """Decrypt the Sealed Envelope using its negotiated 256-bit session key."""
        nonce = bytes.fromhex(self.nonce_hex)
        ct = bytes.fromhex(self.ciphertext_hex)
        plaintext = AESGCM(envelope_key).decrypt(nonce, ct, self.aad_json.encode("utf-8"))
        return json.loads(plaintext.decode("utf-8"))


class _StoredGrant:
    def __init__(
        self,
        *,
        crt: ConsentReceiptToken,
        handle_fingerprint: str,
    ) -> None:
        self.crt = crt
        self.handle_fingerprint = handle_fingerprint
        self.revoked = False
        self.revoked_at_ms: int | None = None


def pairwise_subject_ref(*, custody: OwnerKeyCustody, requester_id: str) -> str:
    """Length-prefixed pairwise pseudonym so two counterparties cannot join records on one owner."""
    material = f"{len(requester_id)}:{requester_id}:{custody.owner_id}".encode("utf-8")
    digest = custody.hmac_hex("pchp-subject-ref", material)
    return f"sub_{digest[:32]}"


class PchpDataDoor:
    """Enforces the 4 PCHP primitives between private memory (`Wiki` + `PKM`) and any counterparty."""

    def __init__(
        self,
        *,
        custody: OwnerKeyCustody,
        wiki: EncryptedWikiLibrary,
        pkm: EncryptedPkmStore,
        registry: PchpScopeRegistry | None = None,
        ledger: HashChainedTransparencyLog | None = None,
    ) -> None:
        self.custody = custody
        self.wiki = wiki
        self.pkm = pkm
        self.registry = registry or PchpScopeRegistry()
        self.ledger = ledger or HashChainedTransparencyLog(custody=custody)
        self._pending_requests: dict[str, PchpHandshakeRequest] = {}
        self._grants: dict[str, _StoredGrant] = {}
        self.pkm.active_recipients = self.active_recipient_count_for_domain
        self._idempotent_reads: dict[tuple[str, str], tuple[str, SealedEnvelope, bytes]] = {}

    def active_recipient_count_for_domain(self, domain: str, *, now_ms: int | None = None) -> int:
        ts = now_ms if now_ms is not None else int(time.time() * 1000)
        count = 0
        for stored in self._grants.values():
            if stored.revoked or stored.crt.expires_at_ms <= ts:
                continue
            mapped, _ = self.registry.resolve(stored.crt.approved_scopes)
            if any(b.domain == domain for b in mapped):
                count += 1
        return count

    def submit_handshake_request(self, request: PchpHandshakeRequest) -> dict[str, Any]:
        """Multi-round-trip PCHP knock: silence means no; returns structured consent challenge."""
        if not request.requester_id or not request.purpose:
            raise PchpRefused("PCHP_INVALID_REQUEST", "requester_id and purpose are required")
        if request.ttl_seconds <= 0 or request.ttl_seconds > MAX_TTL_SECONDS:
            raise PchpRefused("PCHP_INVALID_TTL", f"ttl_seconds must be in 1..{MAX_TTL_SECONDS}")
        mapped, unmapped = self.registry.resolve(request.requested_scopes)
        self._pending_requests[request.request_id] = request
        return {
            "status": "CONSENT_REQUIRED",
            "request_id": request.request_id,
            "requester_id": request.requester_id,
            "mapped_scopes": [b.scope for b in mapped],
            "unmapped_fail_closed_scopes": unmapped,
            "effective_max_tier": max((self.registry.effective_tier(s) for s in request.requested_scopes), default=4),
            "purpose": request.purpose,
        }

    def approve_grant(
        self,
        *,
        requester_id: str,
        scopes: list[str] | tuple[str, ...],
        purpose: str,
        ttl_seconds: int = 3600,
        now_ms: int | None = None,
    ) -> tuple[ConsentReceiptToken, str, TransparencyReceipt]:
        """Issue `(CRT, plaintext DAT handle 'HFG:...', GRANT receipt)`. Handle is returned once."""
        if not requester_id or not purpose:
            raise PchpRefused("PCHP_INVALID_GRANT", "requester_id and purpose are required")
        if ttl_seconds <= 0 or ttl_seconds > MAX_TTL_SECONDS:
            raise PchpRefused("PCHP_INVALID_TTL", f"ttl_seconds out of bounds: {ttl_seconds}")

        mapped, unmapped = self.registry.resolve(scopes)
        approved_scopes = tuple(b.scope for b in mapped)
        if not approved_scopes:
            raise PchpRefused(
                "PCHP_NO_MAPPABLE_SCOPES",
                "All requested scopes are unmapped and failed closed",
                required_scopes=tuple(unmapped),
            )

        issued_ms = now_ms if now_ms is not None else int(time.time() * 1000)
        expires_ms = issued_ms + ttl_seconds * 1000
        grant_id = f"grt_{uuid.uuid4().hex[:16]}"
        sub_ref = pairwise_subject_ref(custody=self.custody, requester_id=requester_id)

        crt_body = json.dumps(
            {
                "grant_id": grant_id,
                "owner_subject_ref": sub_ref,
                "requester_id": requester_id,
                "approved_scopes": list(approved_scopes),
                "purpose": purpose,
                "issued_at_ms": issued_ms,
                "expires_at_ms": expires_ms,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        crt_sig = self.custody.hmac_hex("pchp-crt", crt_body.encode("utf-8"))
        crt = ConsentReceiptToken(
            grant_id=grant_id,
            owner_subject_ref=sub_ref,
            requester_id=requester_id,
            approved_scopes=approved_scopes,
            unmapped_scopes=tuple(unmapped),
            purpose=purpose,
            issued_at_ms=issued_ms,
            expires_at_ms=expires_ms,
            crt_signature=crt_sig,
        )

        dat_handle = self._mint_dat_handle(
            grant_id=grant_id,
            requester_id=requester_id,
            issued_ms=issued_ms,
            expires_ms=expires_ms,
        )
        fingerprint = hashlib.sha256(dat_handle.encode("utf-8")).hexdigest()
        self._grants[grant_id] = _StoredGrant(crt=crt, handle_fingerprint=fingerprint)

        grant_receipt = self.ledger.append(
            event_type="GRANT",
            requester_id=requester_id,
            grant_id=grant_id,
            scopes=approved_scopes,
            released_fields=(),
            purpose=purpose,
            created_at_ms=issued_ms,
            metadata={"unmapped_scopes": list(unmapped), "expires_at_ms": expires_ms},
        )
        return crt, dat_handle, grant_receipt

    def _mint_dat_handle(
        self, *, grant_id: str, requester_id: str, issued_ms: int, expires_ms: int
    ) -> str:
        payload = {
            "gid": grant_id,
            "uid": self.custody.owner_id,
            "sub": requester_id,
            "iat": issued_ms,
            "exp": expires_ms,
        }
        raw = (
            base64.urlsafe_b64encode(
                json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            )
            .decode("utf-8")
            .rstrip("=")
        )
        sig = self.custody.hmac_hex("pchp-dat-handle", raw.encode("utf-8"))
        return f"{DAT_HANDLE_PREFIX}:{raw}.{sig}"

    def _verify_dat_handle(self, dat_handle: str, *, requester_id: str, now_ms: int) -> _StoredGrant:
        if not isinstance(dat_handle, str) or ":" not in dat_handle or "." not in dat_handle:
            raise PchpRefused("PCHP_DAT_MALFORMED", "Expected HFG:<payload>.<hmac>")
        prefix, rest = dat_handle.split(":", 1)
        raw, sig = rest.rsplit(".", 1)
        if prefix != DAT_HANDLE_PREFIX:
            raise PchpRefused("PCHP_DAT_MALFORMED", "Invalid DAT handle prefix")
        expected_sig = self.custody.hmac_hex("pchp-dat-handle", raw.encode("utf-8"))
        if not hmac.compare_digest(expected_sig, sig):
            raise PchpRefused("PCHP_DAT_SIGNATURE_INVALID", "DAT handle failed HMAC verification")

        padded = raw + "=" * (-len(raw) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode("utf-8")).decode("utf-8"))
        grant_id = str(payload.get("gid") or "")
        stored = self._grants.get(grant_id)
        if stored is None:
            raise PchpRefused("PCHP_GRANT_UNKNOWN", grant_id)

        fp = hashlib.sha256(dat_handle.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(fp, stored.handle_fingerprint):
            raise PchpRefused("PCHP_DAT_FINGERPRINT_MISMATCH", grant_id)
        if stored.revoked:
            raise PchpRefused("PCHP_GRANT_REVOKED", f"Grant {grant_id} has been revoked")
        if payload.get("sub") != requester_id or stored.crt.requester_id != requester_id:
            raise PchpRefused("PCHP_REQUESTER_MISMATCH", "DAT handle bound to different requester")
        if int(payload.get("exp", 0)) <= now_ms or stored.crt.expires_at_ms <= now_ms:
            raise PchpRefused("PCHP_GRANT_EXPIRED", f"Grant {grant_id} expired")
        return stored

    def read_scoped(
        self,
        *,
        dat_handle: str,
        requester_id: str,
        requested_scopes: list[str] | tuple[str, ...],
        thread_id: str = "default",
        idempotency_key: str = "",
        now_ms: int | None = None,
    ) -> tuple[SealedEnvelope, bytes]:
        """Execute a fail-closed scoped read across PKM + Wiki and seal the result with a READ receipt."""
        ts_ms = now_ms if now_ms is not None else int(time.time() * 1000)
        stored = self._verify_dat_handle(dat_handle, requester_id=requester_id, now_ms=ts_ms)
        grant_id = stored.crt.grant_id

        # Scope widening is strictly forbidden without a new handshake!
        approved_set = set(stored.crt.approved_scopes)
        unauthorized = [s for s in requested_scopes if s not in approved_set]
        if unauthorized:
            raise PchpRefused(
                "PCHP_SCOPE_NOT_GRANTED",
                f"Scopes outside approved CRT: {unauthorized}",
                required_scopes=tuple(unauthorized),
            )

        bindings, _ = self.registry.resolve(requested_scopes)
        facts: dict[str, Any] = {}
        citations: dict[str, list[dict[str, Any]]] = {}
        released_scopes: list[str] = []
        released_fields: list[str] = []
        missing_scopes: list[str] = []

        versions: list[tuple[str, int, bool, str]] = []
        active_wiki_by_topic: dict[str, tuple[Any, list[dict[str, Any]], str, int]] = {}
        for page in self.wiki.list_pages():
            for claim in page.claims:
                # A targeted claim must pass its PKM gate, even after deletion.
                if claim.status == "active" and not claim.target_domain and not claim.target_item_path:
                    val = claim.structured_value if claim.structured_value is not None else claim.statement
                    active_wiki_by_topic[claim.topic_key] = (
                        val,
                        [s.model_dump(mode="json", exclude={"excerpt"}) for s in claim.sources],
                        page.page_id, page.revision,
                    )

        for binding in bindings:
            try:
                doc, generation = self.pkm.get_document_with_generation(binding.domain, binding.item_path)
            except UnreadablePkmRecord:
                # Never fall through to Wiki or a previously cached delivery.
                missing_scopes.append(binding.scope)
                continue
            if doc is not None:
                versions.append((binding.scope, doc.revision, doc.exposure_eligibility, generation.token))
            if doc is not None and doc.exposure_eligibility:
                facts[binding.scope] = doc.value
                citations[binding.scope] = [s.model_dump(mode="json", exclude={"excerpt"}) for s in doc.source_refs]
                released_scopes.append(binding.scope)
                released_fields.append(f"{binding.domain}.{binding.item_path}")
                continue
            # Fallback to active cited Personal Wiki claim ONLY if PKM has no conflicted/ineligible block
            if doc is None and binding.wiki_topic_key and binding.wiki_topic_key in active_wiki_by_topic:
                val, srcs, page_id, revision = active_wiki_by_topic[binding.wiki_topic_key]
                versions.append((page_id, revision, True, "wiki"))
                facts[binding.scope] = val
                citations[binding.scope] = srcs
                released_scopes.append(binding.scope)
                released_fields.append(f"wiki.{binding.wiki_topic_key}")
                continue
            missing_scopes.append(binding.scope)

        # Revalidate the exact request and current authorization view before
        # returning a prior delivery. Retain only a fingerprint and sealed reply.
        if idempotency_key:
            fingerprint = hashlib.sha256(json.dumps(
                [thread_id, requested_scopes, versions, released_fields, missing_scopes, facts, citations],
                sort_keys=True, separators=(",", ":"),
            ).encode()).hexdigest()
            cached = self._idempotent_reads.get((grant_id, idempotency_key))
            if cached is not None:
                if cached[0] != fingerprint:
                    raise PchpRefused("PCHP_IDEMPOTENCY_CONFLICT", "Request or source changed")
                return cached[1], cached[2]

        read_receipt = self.ledger.append(
            event_type="READ",
            requester_id=requester_id,
            grant_id=grant_id,
            scopes=requested_scopes,
            released_fields=released_fields,
            purpose=stored.crt.purpose,
            created_at_ms=ts_ms,
            metadata={
                "thread_id": thread_id,
                "missing_scopes": missing_scopes,
                "idempotency_key": idempotency_key,
            },
        )

        envelope_id = f"env_{uuid.uuid4().hex[:16]}"
        envelope_key = os.urandom(32)
        nonce = os.urandom(12)
        aad_json = json.dumps(
            {
                "envelope_id": envelope_id,
                "grant_id": grant_id,
                "owner_subject_ref": stored.crt.owner_subject_ref,
                "requester_id": requester_id,
                "thread_id": thread_id,
                "read_receipt_hash": read_receipt.hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        inner_payload = json.dumps(
            {
                "owner_subject_ref": stored.crt.owner_subject_ref,
                "facts": facts,
                "citations": citations,
                "missing_scopes": missing_scopes,
                "purpose": stored.crt.purpose,
                "read_receipt_hash": read_receipt.hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        ct = AESGCM(envelope_key).encrypt(nonce, inner_payload, aad_json.encode("utf-8"))

        envelope = SealedEnvelope(
            envelope_id=envelope_id,
            grant_id=grant_id,
            owner_subject_ref=stored.crt.owner_subject_ref,
            requester_id=requester_id,
            thread_id=thread_id,
            aad_json=aad_json,
            nonce_hex=nonce.hex(),
            ciphertext_hex=ct.hex(),
            released_scopes=tuple(released_scopes),
            missing_scopes=tuple(missing_scopes),
            read_receipt_hash=read_receipt.hash,
        )
        if idempotency_key:
            self._idempotent_reads[(grant_id, idempotency_key)] = (fingerprint, envelope, envelope_key)
        return envelope, envelope_key

    def revoke_grant(
        self, grant_id: str, *, reason: str = "owner_revoked", now_ms: int | None = None
    ) -> TransparencyReceipt:
        """Fail-closed revocation: immediately invalidates the DAT handle and appends a REVOKE receipt."""
        stored = self._grants.get(grant_id)
        if stored is None:
            raise PchpRefused("PCHP_GRANT_UNKNOWN", grant_id)
        ts_ms = now_ms if now_ms is not None else int(time.time() * 1000)
        stored.revoked = True
        for key in [k for k in self._idempotent_reads if k[0] == grant_id]:
            del self._idempotent_reads[key]
        stored.revoked_at_ms = ts_ms
        return self.ledger.append(
            event_type="REVOKE",
            requester_id=stored.crt.requester_id,
            grant_id=grant_id,
            scopes=stored.crt.approved_scopes,
            released_fields=(),
            purpose=stored.crt.purpose,
            created_at_ms=ts_ms,
            metadata={"reason": reason},
        )
