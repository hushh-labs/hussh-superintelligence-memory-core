# SPDX-License-Identifier: Apache-2.0
"""Focused security & negative-control tests for PCHP Data Door, Ledger, and Sealed Puppy Relay."""

from __future__ import annotations

import pytest

from hussh_memory_core.custody import OwnerKeyCustody
from hussh_memory_core.memory import (
    EncryptedBlobStore,
    EncryptedPkmStore,
    EncryptedWikiLibrary,
    InMemoryCasStore,
    WikiSourceRef,
    mint_prefixed_id,
)
from hussh_memory_core.pchp import (
    PchpDataDoor,
    PchpRefused,
    PuppyRelayError,
    pair_local_puppy_relay,
    pairwise_subject_ref,
)


def test_pchp_fail_closed_scopes_pairwise_pseudonym_and_revocation() -> None:
    custody = OwnerKeyCustody(owner_id="owner_01")
    cas = InMemoryCasStore()
    blobs = EncryptedBlobStore(custody=custody, store=cas)
    wiki = EncryptedWikiLibrary(custody=custody, store=cas, blob_store=blobs)
    pkm = EncryptedPkmStore(custody=custody, store=cas)
    door = PchpDataDoor(custody=custody, wiki=wiki, pkm=pkm)

    src = WikiSourceRef(
        source_id=mint_prefixed_id("wsr", b"s1"),
        kind="owner_direct",
        ref_id="t1",
        observed_at="2026-11-20T00:00:00+00:00",
    )
    pkm.put_document(
        domain="career",
        item_path="employment.current_employer",
        value="Nova Labs",
        source_refs=(src,),
    )
    pkm.put_document(
        domain="prefs",
        item_path="dietary.restrictions",
        value="no peanuts",
        source_refs=(src,),
    )

    # Pairwise subject_ref prevents two counterparties from joining records on one owner
    ref_a = pairwise_subject_ref(custody=custody, requester_id="brand_alpha")
    ref_b = pairwise_subject_ref(custody=custody, requester_id="brand_beta")
    assert ref_a != ref_b

    crt, dat, _ = door.approve_grant(
        requester_id="brand_alpha",
        scopes=("story.career.current_employer", "story.career.start_date", "unmapped.custom.scope"),
        purpose="Verify employment",
        ttl_seconds=600,
    )
    assert "unmapped.custom.scope" in crt.unmapped_scopes

    # Negative control 1: ungranted scope (`prefs.dietary.restrictions`) is strictly refused
    with pytest.raises(PchpRefused) as scope_err:
        door.read_scoped(
            dat_handle=dat,
            requester_id="brand_alpha",
            requested_scopes=("prefs.dietary.restrictions",),
        )
    assert scope_err.value.code == "PCHP_SCOPE_NOT_GRANTED"

    # Negative control 2: stolen DAT handle presented by a different counterparty is refused
    with pytest.raises(PchpRefused) as sub_err:
        door.read_scoped(
            dat_handle=dat,
            requester_id="brand_beta",
            requested_scopes=("story.career.current_employer",),
        )
    assert sub_err.value.code == "PCHP_REQUESTER_MISMATCH"

    # Authorized read returns granted field + reports missing field honestly inside Sealed Envelope
    env, key = door.read_scoped(
        dat_handle=dat,
        requester_id="brand_alpha",
        requested_scopes=("story.career.current_employer", "story.career.start_date"),
        idempotency_key="turn_1",
    )
    opened = env.open_with_session_key(key)
    assert opened["facts"] == {"story.career.current_employer": "Nova Labs"}
    assert opened["missing_scopes"] == ["story.career.start_date"]

    # Revocation immediately blocks further reads and preserves valid hash-chained receipts
    door.revoke_grant(crt.grant_id)
    with pytest.raises(PchpRefused) as rev_err:
        door.read_scoped(
            dat_handle=dat,
            requester_id="brand_alpha",
            requested_scopes=("story.career.current_employer",),
            idempotency_key="turn_2",
        )
    assert rev_err.value.code == "PCHP_GRANT_REVOKED"
    valid_chain, err = door.ledger.verify_chain()
    assert valid_chain is True and err is None


def test_puppy_relay_replay_tamper_and_direction_violation() -> None:
    phone, computer = pair_local_puppy_relay(owner_id="owner_01", session_id="ses_99")
    frame = phone.seal_frame("inference.request", {"prompt": "hello"})
    inner_type, payload = computer.open_frame(frame)
    assert inner_type == "inference.request" and payload == {"prompt": "hello"}

    # Negative control 1: sequence replay is rejected
    with pytest.raises(PuppyRelayError) as rep_err:
        computer.open_frame(frame)
    assert rep_err.value.code == "RELAY_REPLAY_DETECTED"

    # Negative control 2: computer is forbidden from initiating `inference.request`
    with pytest.raises(PuppyRelayError) as dir_err:
        computer.seal_frame("inference.request", {"injected": True})
    assert dir_err.value.code == "RELAY_DIRECTION_VIOLATION"

    # Negative control 3: AAD tampering fails AES-GCM authentication
    reply = computer.seal_frame("inference.response", {"answer": "Nova Labs"})
    tampered = {
        "type": "sealed",
        "aad": {**reply["aad"], "sessionId": "forged_session"},
        "ciphertext_b64": reply["ciphertext_b64"],
    }
    with pytest.raises(PuppyRelayError) as bind_err:
        phone.open_frame(tampered)
    assert bind_err.value.code == "RELAY_SESSION_BINDING_MISMATCH"
