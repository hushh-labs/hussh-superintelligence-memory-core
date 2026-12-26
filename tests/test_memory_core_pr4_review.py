# SPDX-License-Identifier: Apache-2.0
"""Regression checks for consent, durable forgetting and the Pod transport boundary."""

import json

import pytest

from hussh_memory_core.memory import MAX_DELETION_FENCE_ENTRIES, WikiSourceRef, mint_prefixed_id
from hussh_memory_core.pchp import PuppyRelayError
from test_forget_and_owner_recall import FORGET, TURNS, grouped_node, node_with_cameras, reopen
from test_pod_hermes_flat_envelope_parity import endpoint

KEPT = {"items": [{"name": "blue canoe"}]}


def test_private_transition_removes_old_wiki_and_replay():
    node, ask, history = grouped_node(KEPT)
    decision = node.model._scripted["pkm_structure"]["structure_decision"]
    decision["externalizable_paths"] = []
    (out,) = node.process_memory_message(message=ask, confirm=lambda _: True).outcomes
    assert out.committed and out.forget_scope == "record_part"
    node = reopen(node)
    (doc,) = node.pkm.list_documents()
    assert doc.local_only and doc.value == KEPT and not node.pkm.list_documents(eligible_only=True)
    pages = node.wiki.list_pages()
    assert pages
    surfaces = [
        node.wiki.hot_digest(), node.wiki.recall("", include_historical=True),
        *(page.model_dump_json() for page in pages),
        *(node.blobs.get_blob(page.compiled_blob_id).text for page in pages),
    ]
    assert "kayak" not in str(surfaces) and "canoe" not in str(surfaces)
    assert node.filter_chat_memory_recall([*history, ask, "Keep this"]) == ["Keep this"]


def test_replay_after_survivor_correction():
    node, ask, history = grouped_node(KEPT)
    (out,) = node.process_memory_message(message=ask, confirm=lambda _: True).outcomes
    assert out.committed
    node = reopen(node)
    assert node.filter_chat_memory_recall(history) == ["items: name: blue canoe"]
    source = WikiSourceRef(
        source_id=mint_prefixed_id("wsr", b"later"), kind="owner_direct",
        ref_id="later", observed_at="2026-12-25T10:00:00+00:00",
    )
    page, claim, _ = node.wiki.upsert_claim(
        folder="prefs", title="Prefs Memory", topic_key="prefs.boats",
        statement="The canoe is green.", structured_value={"items": [{"name": "green canoe"}]},
        sources=(source,), target_domain="prefs", target_item_path="boats",
    )
    node.pkm.project_wiki_claim(page_id=page.page_id, page_revision=page.revision, claim=claim)
    node = reopen(node)
    assert "green canoe" in str(node.pkm.list_documents()[0].value)
    assert node.filter_chat_memory_recall(history) == []
    # Neither an unrelated Markdown edit nor rolling-window eviction restores the old turns.
    node.record_chat_memory_transition(previous_markdown="Other: violet", next_markdown="Other: amber")
    node.deletion_fence.record_request(*(f"Forget {i}" for i in range(MAX_DELETION_FENCE_ENTRIES)))
    later = "I have a new kayak."
    assert reopen(node).filter_chat_memory_recall([*history, ask, later]) == [later]


@pytest.mark.parametrize("whole", [False, True])
def test_grant_during_confirmation_blocks_before_any_mutation(whole):
    if whole:
        node, ask, history = node_with_cameras(), FORGET, [text for text, _ in TURNS.values()]
    else:
        node, ask, history = grouped_node(KEPT)

    def snapshot(current):
        return (
            current.pkm.list_documents(), current.wiki.list_pages(),
            current.deletion_fence.hydrate(force=True).to_record(),
            current.filter_chat_memory_recall([*history, ask]),
        )

    before = snapshot(node)

    def approve(_):
        node.data_door.approve_grant(requester_id="fixture", scopes=["prefs.travel.seat"], purpose="test")
        assert node.data_door.active_recipient_count_for_domain("prefs") == 1
        return True

    (out,) = node.process_memory_message(message=ask, confirm=approve).outcomes
    assert not out.committed and out.refusal == "PKM_GRANT_PINNED"
    assert snapshot(node) == before == snapshot(reopen(node))


def test_serialized_pod_wire_budget():
    """The Pod measures compact UTF-8 wire bytes, including padded base64."""
    device, pod = endpoint("device"), endpoint("pod")
    body = {"requestId": "r", "text": "x" * 800_000}
    with pytest.raises(PuppyRelayError, match="RELAY_FRAME_TOO_LARGE"):
        device.seal_frame("inference.delta", body)
    # A valid standalone frame can exceed the Pod transport ceiling.
    large = endpoint("device", profile="local").seal_frame("inference.delta", body)
    assert len(json.dumps(large, separators=(",", ":")).encode()) > 1_048_576
    with pytest.raises(PuppyRelayError, match="RELAY_FRAME_TOO_LARGE"):
        pod.open_frame(large)
    frame = device.seal_frame("inference.delta", {"requestId": "r", "text": "ok"})
    assert frame["seq"] == 1 and pod.open_frame(frame)[1]["text"] == "ok"


@pytest.mark.parametrize("seq", [1, 2**63 - 1])
def test_last_fitting_utf8_delta_and_one_byte_over(seq):
    device, pod = endpoint("device"), endpoint("pod")
    device._tx_seq = pod._rx_seq = seq - 1
    kind = "inference.delta"
    header = {"type": "sealed", "v": 1, "dir": "d2p", "seq": seq, "innerType": kind, "ciphertext": ""}

    def size(obj):
        return len(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode())

    body = {"requestId": "r", "text": "你好"}
    body["text"] += "x" * (3 * ((1_048_576 - size(header)) // 4) - 16 - size({"type": kind, **body}))
    with pytest.raises(PuppyRelayError, match="RELAY_FRAME_TOO_LARGE"):
        device.seal_frame(kind, {**body, "text": body["text"] + "x"})
    frame = device.seal_frame(kind, body)
    assert 1_048_576 - 3 <= size(frame) <= 1_048_576
    assert frame["seq"] == seq and pod.open_frame(frame) == (kind, body)
