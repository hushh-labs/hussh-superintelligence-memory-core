# SPDX-License-Identifier: Apache-2.0
"""Track B Sealed Puppy Relay: X25519 + HKDF-SHA256 + AES-256-GCM Phone/Pod-to-Computer private hop."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from typing import Any, Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ENVELOPE_VERSION = 1
DIR_PHONE_TO_COMPUTER = "p2d"
DIR_COMPUTER_TO_PHONE = "d2p"
_DIR_BYTE: dict[str, int] = {DIR_PHONE_TO_COMPUTER: 0x00, DIR_COMPUTER_TO_PHONE: 0x01}
_KEY_INFO = b"hussh/puppy-envelope/aes256gcm/v1"
_AAD_KEYS = frozenset({"v", "ownerId", "deviceId", "sessionId", "epoch", "seq", "dir", "innerType"})
_MAX_INNER_BYTES = 1_048_576

# Canonical WebSocket close codes aligned with the Private Pod Puppy Relay door (`pod_puppy_relay.py`).
WS_CLOSE_NORMAL = 1000
WS_CLOSE_GOING_AWAY = 1001
WS_CLOSE_POLICY_VIOLATION = 1008
RELAY_DEVICE_INFERENCE_REFUSAL_REASON = "a device answers, it does not ask"

RelayRole = Literal["phone", "pod", "computer", "device"]
_REQUESTER_ROLES: frozenset[str] = frozenset({"phone", "pod"})
_DEVICE_ROLES: frozenset[str] = frozenset({"computer", "device"})


class PuppyRelayError(PermissionError):
    """Raised on failed key exchange, AAD/epoch mismatch, sequence replay, or device-role violation."""

    def __init__(
        self,
        code: str,
        message: str = "",
        *,
        ws_close_code: int = WS_CLOSE_POLICY_VIOLATION,
    ) -> None:
        self.code = code
        self.ws_close_code = ws_close_code
        super().__init__(f"{code}: {message}" if message else code)


def generate_x25519_keypair() -> tuple[X25519PrivateKey, str]:
    priv = X25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv, base64.b64encode(pub_raw).decode("ascii")


def derive_session_frame_key(private_key: X25519PrivateKey, peer_public_b64: str) -> bytes:
    try:
        raw = base64.b64decode(peer_public_b64, validate=True)
    except Exception as exc:
        raise PuppyRelayError("RELAY_BAD_PUBLIC_KEY", "Peer X25519 key is not valid base64") from exc
    if len(raw) != 32:
        raise PuppyRelayError("RELAY_BAD_PUBLIC_KEY", "Peer X25519 key must be 32 raw bytes")
    shared = private_key.exchange(X25519PublicKey.from_public_bytes(raw))
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_KEY_INFO).derive(shared)


def canonical_frame_aad(aad: dict[str, Any]) -> bytes:
    if set(aad.keys()) != _AAD_KEYS:
        raise PuppyRelayError("RELAY_AAD_KEYS_INVALID", "AAD must contain the exact 8 binding fields")
    if aad["v"] != ENVELOPE_VERSION or aad["dir"] not in _DIR_BYTE:
        raise PuppyRelayError("RELAY_AAD_HEADER_INVALID", "Unrecognized version or direction")
    for field_name in ("epoch", "seq"):
        val = aad[field_name]
        if isinstance(val, bool) or not isinstance(val, int) or val < 1:
            raise PuppyRelayError("RELAY_AAD_COUNTER_INVALID", f"{field_name} must be positive int")
    return json.dumps(aad, sort_keys=True, separators=(",", ":")).encode("utf-8")


def deterministic_nonce(direction: str, seq: int) -> bytes:
    if direction not in _DIR_BYTE or seq < 1 or seq >= (1 << 64):
        raise PuppyRelayError("RELAY_NONCE_INVALID", f"Invalid direction={direction} or seq={seq}")
    return bytes([_DIR_BYTE[direction], 0, 0, 0]) + seq.to_bytes(8, "big")


@dataclass
class PuppyRelayEndpoint:
    """Stateful endpoint (`phone`/`pod` or `computer`/`device`) enforcing incarnation-epoch, replay & direction rules."""

    role: RelayRole
    owner_id: str
    device_id: str
    session_id: str
    epoch: int
    frame_key: bytes
    _tx_seq: int = 0
    _rx_seq: int = 0

    def __post_init__(self) -> None:
        if self.role not in (_REQUESTER_ROLES | _DEVICE_ROLES):
            raise PuppyRelayError("RELAY_ROLE_INVALID", f"Unsupported relay role {self.role!r}")
        if isinstance(self.epoch, bool) or not isinstance(self.epoch, int) or self.epoch < 1:
            raise PuppyRelayError("RELAY_INCARNATION_EPOCH_INVALID", "Incarnation epoch must be positive int")

    @property
    def incarnation_epoch(self) -> int:
        """Pod or relay incarnation epoch bound in canonical AAD; bumped on every pod replacement."""
        return self.epoch

    @property
    def _is_requester_role(self) -> bool:
        return self.role in _REQUESTER_ROLES

    @property
    def _outbound_dir(self) -> str:
        return DIR_PHONE_TO_COMPUTER if self._is_requester_role else DIR_COMPUTER_TO_PHONE

    @property
    def _inbound_dir(self) -> str:
        return DIR_COMPUTER_TO_PHONE if self._is_requester_role else DIR_PHONE_TO_COMPUTER

    def rotate_incarnation_epoch(self, new_epoch: int) -> None:
        """Fence older frames while keeping both sequence counters for the life of this key.

        A replacement that loses counter state must pair again with fresh session keys.
        """
        if isinstance(new_epoch, bool) or not isinstance(new_epoch, int) or new_epoch <= self.epoch:
            raise PuppyRelayError(
                "RELAY_INCARNATION_EPOCH_INVALID",
                f"New incarnation epoch {new_epoch!r} must exceed current epoch {self.epoch}",
                ws_close_code=WS_CLOSE_POLICY_VIOLATION,
            )
        self.epoch = new_epoch

    def seal_frame(self, inner_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        # Hard device-role invariant (`pod_puppy_relay.py`):
        # A trusted computer/device NEVER initiates `inference.request`; it only answers.
        if not self._is_requester_role and (
            inner_type == "inference.request" or str(payload.get("type") or "") == "inference.request"
        ):
            raise PuppyRelayError(
                "RELAY_DIRECTION_VIOLATION",
                RELAY_DEVICE_INFERENCE_REFUSAL_REASON,
                ws_close_code=WS_CLOSE_POLICY_VIOLATION,
            )
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(raw) > _MAX_INNER_BYTES:
            raise PuppyRelayError("RELAY_FRAME_TOO_LARGE", f"{len(raw)} > {_MAX_INNER_BYTES}")

        self._tx_seq += 1
        direction = self._outbound_dir
        aad_dict = {
            "v": ENVELOPE_VERSION,
            "ownerId": self.owner_id,
            "deviceId": self.device_id,
            "sessionId": self.session_id,
            "epoch": self.epoch,
            "seq": self._tx_seq,
            "dir": direction,
            "innerType": inner_type,
        }
        aad = canonical_frame_aad(aad_dict)
        nonce = deterministic_nonce(direction, self._tx_seq)
        ct = AESGCM(self.frame_key).encrypt(nonce, raw, aad)
        return {
            "type": "sealed",
            "aad": aad_dict,
            "ciphertext_b64": base64.b64encode(ct).decode("ascii"),
        }

    def open_frame(self, frame: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        if not isinstance(frame, dict) or frame.get("type") != "sealed":
            raise PuppyRelayError("RELAY_MALFORMED_FRAME", "Expected type='sealed'")
        aad_dict = frame.get("aad")
        if not isinstance(aad_dict, dict):
            raise PuppyRelayError("RELAY_MALFORMED_FRAME", "Missing AAD dictionary")
        aad = canonical_frame_aad(aad_dict)

        if aad_dict["dir"] != self._inbound_dir:
            raise PuppyRelayError("RELAY_DIRECTION_MISMATCH", f"Expected {self._inbound_dir}")
        if (
            aad_dict["ownerId"] != self.owner_id
            or aad_dict["deviceId"] != self.device_id
            or aad_dict["sessionId"] != self.session_id
        ):
            raise PuppyRelayError("RELAY_SESSION_BINDING_MISMATCH", "Frame bound to foreign session/device")
        if aad_dict["epoch"] != self.epoch:
            raise PuppyRelayError(
                "RELAY_INCARNATION_EPOCH_MISMATCH",
                f"Frame incarnation epoch {aad_dict['epoch']} != active epoch {self.epoch}",
                ws_close_code=WS_CLOSE_POLICY_VIOLATION,
            )

        seq = int(aad_dict["seq"])
        if seq <= self._rx_seq:
            raise PuppyRelayError("RELAY_REPLAY_DETECTED", f"Sequence {seq} <= last seen {self._rx_seq}")

        inner_type = str(aad_dict["innerType"])
        if self._is_requester_role and inner_type == "inference.request":
            raise PuppyRelayError(
                "RELAY_DIRECTION_VIOLATION",
                RELAY_DEVICE_INFERENCE_REFUSAL_REASON,
                ws_close_code=WS_CLOSE_POLICY_VIOLATION,
            )

        nonce = deterministic_nonce(self._inbound_dir, seq)
        try:
            ct = base64.b64decode(str(frame.get("ciphertext_b64") or ""), validate=True)
            plaintext = AESGCM(self.frame_key).decrypt(nonce, ct, aad)
        except (InvalidTag, ValueError) as exc:
            raise PuppyRelayError("RELAY_AUTH_FAILED", "Sealed frame failed AES-GCM authentication") from exc

        decoded = json.loads(plaintext.decode("utf-8"))
        if self._is_requester_role and isinstance(decoded, dict) and str(decoded.get("type") or "") == "inference.request":
            raise PuppyRelayError(
                "RELAY_DIRECTION_VIOLATION",
                RELAY_DEVICE_INFERENCE_REFUSAL_REASON,
                ws_close_code=WS_CLOSE_POLICY_VIOLATION,
            )

        self._rx_seq = seq
        return inner_type, decoded


def pair_local_puppy_relay(
    *, owner_id: str, device_id: str = "mac-lmstudio-01", session_id: str = "ses_track_b", epoch: int = 1
) -> tuple[PuppyRelayEndpoint, PuppyRelayEndpoint]:
    """Perform ephemeral X25519 key agreement returning `(phone_endpoint, computer_endpoint)`."""
    phone_priv, phone_pub_b64 = generate_x25519_keypair()
    comp_priv, comp_pub_b64 = generate_x25519_keypair()

    phone_key = derive_session_frame_key(phone_priv, comp_pub_b64)
    comp_key = derive_session_frame_key(comp_priv, phone_pub_b64)
    assert phone_key == comp_key

    phone = PuppyRelayEndpoint(
        role="phone",
        owner_id=owner_id,
        device_id=device_id,
        session_id=session_id,
        epoch=epoch,
        frame_key=phone_key,
    )
    computer = PuppyRelayEndpoint(
        role="computer",
        owner_id=owner_id,
        device_id=device_id,
        session_id=session_id,
        epoch=epoch,
        frame_key=comp_key,
    )
    return phone, computer
