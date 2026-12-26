# SPDX-License-Identifier: Apache-2.0
"""Focused security & negative-control tests for PCHP Data Door, Ledger, and Sealed Puppy Relay."""

from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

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
    DIR_COMPUTER_TO_PHONE,
    REFUSAL_CODE_FORBIDDEN,
    REFUSAL_CODE_WRITER_UNKNOWN,
    RELAY_DEVICE_INFERENCE_REFUSAL_REASON,
    WS_CLOSE_POLICY_VIOLATION,
    PchpDataDoor,
    PchpRefused,
    PchpScopeRegistry,
    PuppyRelayEndpoint,
    PuppyRelayError,
    ReservedBranchRegistry,
    ScopeBinding,
    pair_local_puppy_relay,
    pairwise_subject_ref,
)
from hussh_memory_core.pchp.puppy_relay import canonical_frame_aad, deterministic_nonce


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
        excerpt="unrelated private detail",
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
    assert "unrelated private detail" not in json.dumps(opened)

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

    # Negative control 2: computer/device is forbidden from initiating `inference.request` (hard 1008)
    with pytest.raises(PuppyRelayError) as dir_err:
        computer.seal_frame("inference.request", {"injected": True})
    assert dir_err.value.code == "RELAY_DIRECTION_VIOLATION"
    assert dir_err.value.ws_close_code == WS_CLOSE_POLICY_VIOLATION == 1008
    assert RELAY_DEVICE_INFERENCE_REFUSAL_REASON in str(dir_err.value)

    # Negative control 2b: sender-side & receiver-side (rogue device) smuggled payload type="inference.request" refused with 1008
    with pytest.raises(PuppyRelayError) as send_smug_err:
        computer.seal_frame("inference.response", {"type": "inference.request", "prompt": "hijack"})
    assert send_smug_err.value.code == "RELAY_DIRECTION_VIOLATION"
    assert send_smug_err.value.ws_close_code == WS_CLOSE_POLICY_VIOLATION == 1008

    rogue_aad = {
        "v": 1,
        "hushhId": "owner_01",
        "deviceId": computer.device_id,
        "sessionId": "ses_99",
        "epoch": 1,
        "seq": 1,
        "dir": DIR_COMPUTER_TO_PHONE,
        "innerType": "inference.response",
    }
    rogue_ct = AESGCM(computer.frame_key).encrypt(
        deterministic_nonce(DIR_COMPUTER_TO_PHONE, 1),
        json.dumps({"type": "inference.request", "prompt": "hijack"}).encode("utf-8"),
        canonical_frame_aad(rogue_aad),
    )
    rogue_frame = {
        "type": "sealed",
        **{k: rogue_aad[k] for k in ("v", "dir", "seq", "innerType")},
        "ciphertext": base64.b64encode(rogue_ct).decode("ascii"),
    }
    with pytest.raises(PuppyRelayError) as smug_err:
        phone.open_frame(rogue_frame)
    assert smug_err.value.code == "RELAY_DIRECTION_VIOLATION"
    assert smug_err.value.ws_close_code == WS_CLOSE_POLICY_VIOLATION == 1008

    # Negative control 3: AAD tampering fails session binding check
    reply = computer.seal_frame("inference.response", {"answer": "Nova Labs"})
    phone.session_id = "foreign_session"
    with pytest.raises(PuppyRelayError, match="RELAY_AUTH_FAILED") as bind_err:
        phone.open_frame(reply)
    phone.session_id = "ses_99"
    assert phone.open_frame(reply) == ("inference.response", {"answer": "Nova Labs"})
    assert bind_err.value.ws_close_code == 1008

    # Negative control 4: incarnation-epoch rotation fences stale-epoch frames from replaced gVisor pods (1008)
    pod_ep = PuppyRelayEndpoint(
        role="pod",
        owner_id="owner_01",
        device_id="mac-01",
        session_id="ses_epoch",
        epoch=1,
        frame_key=phone.frame_key,
    )
    device_ep = PuppyRelayEndpoint(
        role="device",
        owner_id="owner_01",
        device_id="mac-01",
        session_id="ses_epoch",
        epoch=1,
        frame_key=computer.frame_key,
    )
    old_epoch_reply = device_ep.seal_frame("inference.response", {"answer": "from epoch 1"})
    pod_ep.rotate_incarnation_epoch(2)
    assert pod_ep.incarnation_epoch == 2
    with pytest.raises(PuppyRelayError) as epoch_err:
        pod_ep.open_frame(old_epoch_reply)
    assert epoch_err.value.code == "RELAY_AUTH_FAILED"
    assert epoch_err.value.ws_close_code == 1008


def test_reserved_pkm_branches_sync_and_writer_enforcement() -> None:
    registry = ReservedBranchRegistry()
    assert registry.version == 1
    assert registry.enforcement == "enforce"
    assert registry.memory_screen_policy == "read_only_reserved"
    assert registry.min_client_version == "2.0.0"

    # Dec 7 sync: `one_agent_display_name` owns `identity._private_agent_preferences` (shareable=never, send_to_model=never)
    pref_rule = registry.rule_for("identity", "_private_agent_preferences.display_name")
    assert pref_rule is not None
    assert pref_rule.shareable == "never"
    assert pref_rule.send_to_model == "never"
    assert (
        registry.evaluate_write(
            domain="identity",
            paths=("_private_agent_preferences.display_name",),
            writer_id="one_agent_display_name",
        )
        == []
    )
    # Internal `_`-prefixed never/never branch is excluded from model prompt pairs
    prompt_pairs = registry.reserved_pairs_for_prompt()
    assert all("_private_agent_preferences" not in branch for branch, _ in prompt_pairs)

    # Dec 15 sync: `messages_wallet_add` and `messages_wallet_allow_sharing` authorized on `wallet.*`
    assert (
        registry.evaluate_write(
            domain="wallet",
            paths=("cards.travel",),
            writer_id="messages_wallet_add",
        )
        == []
    )
    assert (
        registry.evaluate_write(
            domain="wallet",
            paths=("cards.travel.allow_sharing",),
            writer_id="messages_wallet_allow_sharing",
        )
        == []
    )
    # `wallet.artwork` stays isolated from `messages_wallet_add`
    artwork_refusals = registry.evaluate_write(
        domain="wallet",
        paths=("artwork.card_01",),
        writer_id="messages_wallet_add",
    )
    assert len(artwork_refusals) == 1
    assert artwork_refusals[0].reason == "writer_not_listed"
    assert artwork_refusals[0].code == REFUSAL_CODE_FORBIDDEN

    # Dec 17 sync: canonical Finance route pattern & `financial.agent_memory` exception
    fin_rule = registry.rule_for("financial", "portfolio.holdings")
    assert fin_rule is not None
    assert fin_rule.offer_route_pattern == "/one/finance?tab=portfolio"
    assert registry.is_reserved("financial", "agent_memory.notes") is False

    # Negative controls: memory_agent, unknown writer, auto-save mode, and missing capability fail closed
    agent_refusals = registry.evaluate_write(
        domain="identity",
        paths=("_private_agent_preferences.display_name",),
        writer_id="pkm_structure_agent",
    )
    assert len(agent_refusals) == 1 and agent_refusals[0].reason == "memory_agent"

    unknown_refusals = registry.evaluate_write(
        domain="wallet",
        paths=("cards.travel",),
        writer_id="unregistered_writer",
    )
    assert len(unknown_refusals) == 1
    assert unknown_refusals[0].reason == "writer_unknown"
    assert unknown_refusals[0].code == REFUSAL_CODE_WRITER_UNKNOWN

    autosave_refusals = registry.evaluate_write(
        domain="wallet",
        paths=("cards.travel",),
        writer_id="messages_wallet_add",
        authorization_mode="product_default_auto_save_policy",
    )
    assert len(autosave_refusals) == 1 and autosave_refusals[0].reason == "auto_save_mode"

    cap_refusals = registry.evaluate_write(
        domain="identity",
        paths=("identity_profile.legal_name",),
        writer_id="agent_chat_kyc_owner_confirmed",
    )
    assert len(cap_refusals) == 1 and cap_refusals[0].reason == "capability_missing"
    assert (
        registry.evaluate_write(
            domain="identity",
            paths=("identity_profile.legal_name",),
            writer_id="agent_chat_kyc_owner_confirmed",
            capabilities=("information_request_id",),
        )
        == []
    )

    # Migration writer is never refused here
    assert (
        registry.evaluate_write(
            domain="identity",
            paths=("_private_agent_preferences.display_name",),
            writer_id="pkm_upgrade_orchestrator",
        )
        == []
    )

    # PCHP scope registry refuses binding any scope to non-externalizable or shareable=never reserved branch
    scope_reg = PchpScopeRegistry()
    for internal_domain in ("one_living_sources", "kyc", "kyc_connector", "kyc_workflow"):
        with pytest.raises(ValueError, match="non-externalizable"):
            scope_reg.register(
                ScopeBinding(
                    scope=f"test.{internal_domain}.item",
                    tier=2,
                    domain=internal_domain,
                    item_path="calendar.next",
                )
            )


def test_relay_counters_span_incarnations_in_both_directions() -> None:
    phone, device = pair_local_puppy_relay(owner_id="owner_test")
    seen = set()
    ciphertexts = set()
    for epoch in (1, 2, 5):
        if epoch > 1:
            for endpoint in (phone, device):
                endpoint.rotate_incarnation_epoch(epoch)
        for sender, receiver, kind in (
            (phone, device, "inference.request"),
            (device, phone, "inference.response"),
        ):
            payload = {"text": "same message"}
            frame = sender.seal_frame(kind, payload)
            aad = frame
            pair = (sender.frame_key, deterministic_nonce(aad["dir"], aad["seq"]))
            if pair in seen:
                pytest.fail("Relay reused an encryption input across incarnations")
            seen.add(pair)
            # Exclude the authentication tag, which also depends on the epoch.
            body = base64.b64decode(frame["ciphertext"])[:-16]
            assert body not in ciphertexts
            ciphertexts.add(body)
            assert receiver.open_frame(frame) == (kind, payload)
            with pytest.raises(PuppyRelayError, match="RELAY_REPLAY_DETECTED"):
                receiver.open_frame(frame)
