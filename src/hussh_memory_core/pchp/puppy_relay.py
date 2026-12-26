# SPDX-License-Identifier: Apache-2.0
"""Track B Sealed Puppy Relay: X25519 + HKDF-SHA256 + AES-256-GCM Phone/Pod-to-Computer private hop."""

from __future__ import annotations

import base64
import json
import re
import time
from dataclasses import dataclass, field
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
_AAD_KEYS = frozenset({"v", "hushhId", "deviceId", "sessionId", "epoch", "seq", "dir", "innerType"})
_MAX_INNER_BYTES = 1_048_576
_MAX_POD_WIRE_BYTES = 1_048_576

# After relay.ready, the Research broker and Hermes use these sealed messages.
_POD_HERMES_TYPES = {
    DIR_PHONE_TO_COMPUTER: frozenset({"inference.request", "inference.cancel"}),
    DIR_COMPUTER_TO_PHONE: frozenset({
        "inference.delta", "inference.result", "inference.done", "inference.error",
        "relay.heartbeat", "relay.status", "model.catalog",
    }),
}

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
    if (type(aad["v"]) is not int or aad["v"] != ENVELOPE_VERSION
            or not isinstance(aad["dir"], str) or aad["dir"] not in _DIR_BYTE):
        raise PuppyRelayError("RELAY_AAD_HEADER_INVALID", "Unrecognized version or direction")
    for field_name in ("epoch", "seq"):
        val = aad[field_name]
        if isinstance(val, bool) or not isinstance(val, int) or val < 1:
            raise PuppyRelayError("RELAY_AAD_COUNTER_INVALID", f"{field_name} must be positive int")
    for name in ("hushhId", "deviceId", "sessionId", "innerType"):
        if not isinstance(aad[name], str) or not aad[name]:
            raise PuppyRelayError("RELAY_AAD_HEADER_INVALID", name)
    return json.dumps(aad, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def deterministic_nonce(direction: str, seq: int) -> bytes:
    if direction not in _DIR_BYTE or type(seq) is not int or not 1 <= seq < 2**63:
        raise PuppyRelayError("RELAY_NONCE_INVALID", f"Invalid direction={direction} or seq={seq}")
    return bytes([_DIR_BYTE[direction], 0, 0, 0]) + seq.to_bytes(8, "big")


def valid_capabilities(value: Any) -> tuple[str, ...] | None:
    """An omitted declaration differs from an explicit empty allowlist."""
    if value is None:
        return None
    if not isinstance(value, list):
        raise PuppyRelayError("RELAY_CAPABILITIES_INVALID")
    names = (str(item or "").strip() for item in value[:32])
    return tuple(name for name in names if re.fullmatch(r"[a-z0-9_.-]{1,64}", name))


@dataclass
class PuppyRelayEndpoint:
    """Stateful endpoint (`phone`/`pod` or `computer`/`device`) enforcing incarnation-epoch, replay & direction rules."""

    role: RelayRole
    owner_id: str
    device_id: str
    session_id: str
    epoch: int
    frame_key: bytes = field(repr=False)
    profile: Literal["local", "pod-hermes"] = field(default="local", kw_only=True)
    _tx_seq: int = field(default=0, init=False)
    _rx_seq: int = field(default=0, init=False)
    _last_device_frame: float = field(default_factory=lambda: time.monotonic(), init=False)

    def __post_init__(self) -> None:
        if self.profile not in ("local", "pod-hermes"):
            raise PuppyRelayError("RELAY_PROFILE_INVALID")
        if len(self.frame_key) != 32:
            raise PuppyRelayError("RELAY_KEY_LENGTH_INVALID")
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

    def check_device_silence(self) -> None:
        """Hosts also schedule this check while idle, independent of outbound traffic."""
        if self._is_requester_role and time.monotonic() - self._last_device_frame >= 180:
            raise PuppyRelayError("RELAY_DEVICE_SILENT", ws_close_code=WS_CLOSE_GOING_AWAY)

    def _aad(self, direction: str, seq: int, kind: str) -> bytes:
        return canonical_frame_aad({
            "v": ENVELOPE_VERSION, "hushhId": self.owner_id, "sessionId": self.session_id,
            "deviceId": self.device_id, "epoch": self.epoch, "dir": direction, "seq": seq, "innerType": kind,
        })

    def _check_type(self, direction: str, kind: str, body: dict[str, Any]) -> None:
        if direction == DIR_COMPUTER_TO_PHONE and "inference.request" in (kind, body.get("type")):
            raise PuppyRelayError("RELAY_DIRECTION_VIOLATION", RELAY_DEVICE_INFERENCE_REFUSAL_REASON)
        if not isinstance(kind, str) or not kind or body.get("type") != kind:
            raise PuppyRelayError("RELAY_TYPE_MISMATCH")
        if self.profile == "pod-hermes" and kind not in _POD_HERMES_TYPES[direction]:
            raise PuppyRelayError("RELAY_FRAME_TYPE_REFUSED")

    def _check_wire_size(self, frame: dict[str, Any], encoded_length: int) -> None:
        if self.profile != "pod-hermes":
            return
        # The transport still has to bound the original bytes before parsing.
        # Standard base64 is ASCII and needs no extra JSON escaping.
        header = json.dumps({**frame, "ciphertext": ""}, ensure_ascii=False, separators=(",", ":"))
        if len(header.encode("utf-8")) + encoded_length > _MAX_POD_WIRE_BYTES:
            raise PuppyRelayError("RELAY_FRAME_TOO_LARGE")

    def seal_frame(self, inner_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        self.check_device_silence()
        body = payload if "type" in payload else {"type": inner_type, **payload}
        self._check_type(self._outbound_dir, inner_type, body)
        raw = json.dumps(body, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(raw) > _MAX_INNER_BYTES:
            raise PuppyRelayError("RELAY_FRAME_TOO_LARGE")
        seq = self._tx_seq + 1
        direction = self._outbound_dir
        aad = self._aad(direction, seq, inner_type)
        frame = {
            "type": "sealed", "v": ENVELOPE_VERSION, "dir": direction, "seq": seq,
            "innerType": inner_type,
        }
        # Include the v1 authentication tag and base64 padding before using this sequence.
        self._check_wire_size(frame, 4 * ((len(raw) + 16 + 2) // 3))
        ct = AESGCM(self.frame_key).encrypt(deterministic_nonce(direction, seq), raw, aad)
        frame["ciphertext"] = base64.b64encode(ct).decode("ascii")
        self._tx_seq = seq
        return frame

    def open_frame(self, frame: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        self.check_device_silence()
        keys = {"type", "v", "dir", "seq", "innerType", "ciphertext"}
        if (not isinstance(frame, dict) or set(frame) != keys or frame["type"] != "sealed"
                or type(frame["v"]) is not int or frame["v"] != ENVELOPE_VERSION):
            raise PuppyRelayError("RELAY_MALFORMED_FRAME")
        if frame["dir"] != self._inbound_dir:
            raise PuppyRelayError("RELAY_DIRECTION_MISMATCH")
        seq, inner_type = frame["seq"], frame["innerType"]
        nonce = deterministic_nonce(self._inbound_dir, seq)
        if seq <= self._rx_seq:
            raise PuppyRelayError("RELAY_REPLAY_DETECTED")
        if seq != self._rx_seq + 1:
            raise PuppyRelayError("RELAY_SEQUENCE_GAP")
        aad = self._aad(self._inbound_dir, seq, inner_type)
        encoded = frame["ciphertext"]
        if not isinstance(encoded, str) or len(encoded) > 4 * ((_MAX_INNER_BYTES + 66) // 3):
            raise PuppyRelayError("RELAY_MALFORMED_FRAME")
        self._check_wire_size(frame, len(encoded))
        try:
            ct = base64.b64decode(encoded, validate=True)
            if len(ct) > _MAX_INNER_BYTES + 64:
                raise PuppyRelayError("RELAY_FRAME_TOO_LARGE")
            plaintext = AESGCM(self.frame_key).decrypt(nonce, ct, aad)
        except (InvalidTag, ValueError) as exc:
            raise PuppyRelayError("RELAY_AUTH_FAILED") from exc
        if len(plaintext) > _MAX_INNER_BYTES:
            raise PuppyRelayError("RELAY_FRAME_TOO_LARGE")
        try:
            decoded = json.loads(plaintext.decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            raise PuppyRelayError("RELAY_MALFORMED_FRAME") from exc
        if not isinstance(decoded, dict):
            raise PuppyRelayError("RELAY_MALFORMED_FRAME")
        self._check_type(self._inbound_dir, inner_type, decoded)
        del decoded["type"]
        self._rx_seq = seq
        self._last_device_frame = time.monotonic()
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
