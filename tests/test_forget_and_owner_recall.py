# SPDX-License-Identifier: Apache-2.0
"""One forgotten item leaves no trace in its neighbours, and private facts answer only their owner."""

import json

import pytest

from hussh_memory_core.memory import MemoryRefused, WikiSourceRef, mint_prefixed_id
from hussh_memory_core.runtime import DeterministicCiDoubleModel, PersonalIntelligenceNode

OWNER = "owner"
TURNS = {
    "cameras.rangefinder": ("I own a black rangefinder.", {"item": "rangefinder", "color": "black"}),
    "cameras.instant": ("I've also got a cream instant camera.", {"item": "instant camera", "color": "cream"}),
    "cameras.compact": ("My third camera is a green compact.", {"item": "compact", "color": "green"}),
    "bikes.road": ("My second bike is a road bike.", {"item": "road bike"}),
}
FORGET = "Forget my instant camera, please."


def node_with_cameras():
    model = DeterministicCiDoubleModel(scripted_by_schema={
        "memory_segmentation": {"segments": [{"source_text": FORGET, "context_quotes": []}]},
        "memory_intent": {"save_class": "durable", "intent_class": "deletion", "mutation_intent": "delete",
                          "requires_confirmation": True, "confirmation_reason": "Remove the instant camera"},
        "memory_merge": {"merge_mode": "delete_entity", "target_domain": "prefs",
                         "target_entity_path": "cameras.instant", "target_entity_id": "instant"},
    })
    node = PersonalIntelligenceNode(owner_id=OWNER, model=model)
    for path, (sentence, value) in TURNS.items():
        blob = node.blobs.put_blob(origin="files", filename="turn.txt", payload=sentence,
                                   media_type="text/plain", tags=("private_turn_source",))
        source = WikiSourceRef(source_id=mint_prefixed_id("wsr", path.encode()), kind="blob_object",
                               ref_id=blob.blob_id, observed_at="2026-12-22T10:00:00+00:00", excerpt=sentence)
        page, claim, _ = node.wiki.upsert_claim(
            folder="prefs", title="Prefs", topic_key=path, statement=sentence, structured_value=value,
            sources=(source,), target_domain="prefs", target_item_path=path)
        node.pkm.project_wiki_claim(page_id=page.page_id, page_revision=page.revision, claim=claim)
    return node


def reopen(node, owner_id=OWNER):
    return PersonalIntelligenceNode(owner_id=owner_id, model=node.model, store=node.store, custody=node.custody)


def test_forgetting_one_item_removes_the_hint_from_its_neighbours_only():
    node = node_with_cameras()
    before = [d for d in node.pkm.list_documents() if d.item_path != "cameras.instant"]
    (out,) = node.process_memory_message(message=FORGET, confirm=lambda _: True).outcomes
    assert out.committed and out.forgotten_items == 1
    node = reopen(node)
    assert node.pkm.list_documents() == before
    hits = node.wiki.recall("camera cameras")
    surfaces = json.dumps([hits, node.wiki.hot_digest(), [p.tldr for p in node.wiki.list_pages()]])
    for gone in ("third", "instant", "cream"):
        assert gone not in surfaces
    assert "color: green" in surfaces and "color: black" in surfaces
    # A fact outside the collection keeps the owner's own words.
    assert "My second bike is a road bike." in node.wiki.hot_digest()
    # The original sentence is still there as evidence.
    texts = [node.blobs.get_blob(b.blob_id).text for b in node.blobs.list_blobs()]
    assert "My third camera is a green compact." in texts


def test_replay_carries_current_facts_and_never_the_forget_request():
    node = node_with_cameras()
    history = [sentence for sentence, _ in TURNS.values()]
    assert node.filter_chat_memory_recall(history) == history
    node.process_memory_message(message=FORGET, confirm=lambda _: True)
    node = reopen(node)
    assert node.filter_chat_memory_recall([*history, FORGET]) == [
        "item: rangefinder, color: black", "item: compact, color: green", "My second bike is a road bike.",
    ]
    # Only that request is withheld, not a later message which shares its words.
    later = "Please don't forget my camera strap at the shop."
    assert node.filter_chat_memory_recall([later]) == [later]


def test_a_declined_forget_changes_nothing():
    node = node_with_cameras()
    before = node.pkm.list_documents(), node.wiki.list_pages()
    node.process_memory_message(message=FORGET, confirm=lambda _: False)
    assert (node.pkm.list_documents(), node.wiki.list_pages()) == before
    assert FORGET in node.filter_chat_memory_recall([FORGET])


def private_node():
    node = PersonalIntelligenceNode(owner_id=OWNER, model=DeterministicCiDoubleModel())
    source = WikiSourceRef(source_id=mint_prefixed_id("wsr", b"locker"), kind="owner_direct",
                           ref_id="locker", observed_at="2026-12-22T10:00:00+00:00")
    for value in ({"gym_locker": 42, "work_locker": 17}, {"gym_locker": 63, "work_locker": 17}):
        node.pkm.put_document(domain="profile", item_path="lockers", value=value,
                              source_refs=(source,), local_only=True)
    return node


def test_the_verified_owner_can_read_a_private_fact_and_nothing_shared_can():
    node = reopen(private_node())
    seen = []
    (fact,) = node.recall_owner_facts("gym locker", verify_owner=lambda owner: seen.append(owner) or True)
    assert seen == [OWNER] and fact["private"] is True
    assert fact["value"] == {"gym_locker": 63, "work_locker": 17}
    assert node.recall_owner_facts("bicycle", verify_owner=lambda _: True) == []
    # Reading does not change who else may see it.
    assert node.pkm.list_documents(eligible_only=True) == []
    assert node.wiki.recall("gym locker") == [] and "63" not in node.wiki.hot_digest()


@pytest.mark.parametrize("answer", [False, None, "yes", 1])
def test_owner_recall_is_refused_without_exact_proof_even_after_a_good_read(answer):
    node = private_node()
    assert node.recall_owner_facts("locker", verify_owner=lambda _: True)
    with pytest.raises(MemoryRefused, match="OWNER_RECALL_DENIED"):
        node.recall_owner_facts("locker", verify_owner=lambda _: answer)
    with pytest.raises(TypeError):
        node.recall_owner_facts("locker")


def test_owner_recall_reads_other_writing_systems_and_skips_unapproved_facts():
    node = private_node()
    source = node.pkm.list_documents()[0].source_refs
    node.pkm.put_document(domain="health", item_path="allergy", value="मूंगफली से एलर्जी", source_refs=source)
    node.pkm.put_document(domain="prefs", item_path="tea", value="jasmine", source_refs=source,
                          projection_state="private_candidate")
    (fact,) = node.recall_owner_facts("मूंगफली", verify_owner=lambda _: True)
    assert fact["domain"] == "health"
    assert node.recall_owner_facts("jasmine", verify_owner=lambda _: True) == []


GROUPED = {"items": [{"name": "red kayak"}, {"name": "blue canoe", "size": "smaller than the kayak"}]}


def grouped_node(kept, *, private=False, mode="correct_entity"):
    """The record holds two items. The scripted model proposes what should be left."""
    path = "boats"
    ask = "Forget my kayak."
    node = PersonalIntelligenceNode(owner_id=OWNER, model=DeterministicCiDoubleModel(scripted_by_schema={
        "memory_segmentation": {"segments": [{"source_text": ask, "context_quotes": []}]},
        "memory_intent": {"save_class": "durable", "intent_class": "deletion", "mutation_intent": "delete",
                          "requires_confirmation": True, "confirmation_reason": "Remove the kayak"},
        "memory_merge": {"merge_mode": mode, "target_domain": "prefs",
                         "target_entity_path": path, "target_entity_id": path},
        "pkm_structure": {"candidate_payload": kept, "primary_json_path": path, "target_entity_scope": path, "write_mode": "confirm_first",
                          "structure_decision": {
                              "action": "match_existing_domain", "target_domain": "prefs", "json_paths": [path],
                              "top_level_scope_paths": [path], "externalizable_paths": [path],
                              "summary_projection": {}, "sensitivity_labels": {path: "standard"}}},
    }))
    first, second = "I have a red kayak.", "I have a blue canoe, smaller than the kayak."
    for sentence, value in ((first, {"items": GROUPED["items"][:1]}), (second, GROUPED)):
        blob = node.blobs.put_blob(origin="files", filename="turn.txt", payload=sentence,
                                   media_type="text/plain", tags=("private_turn_source",))
        source = WikiSourceRef(source_id=mint_prefixed_id("wsr", sentence.encode()), kind="blob_object",
                               ref_id=blob.blob_id, observed_at="2026-12-22T10:00:00+00:00", excerpt=sentence)
        if private:
            node.pkm.put_document(domain="prefs", item_path=path, value=value, source_refs=(source,), local_only=True)
            continue
        page, claim, _ = node.wiki.upsert_claim(
            folder="prefs", title="Prefs Memory", topic_key=path, statement=sentence, structured_value=value,
            sources=(source,), target_domain="prefs", target_item_path=path)
        node.pkm.project_wiki_claim(page_id=page.page_id, page_revision=page.revision, claim=claim)
    return node, ask, [first, second]


# A model that asks to delete the whole record gets the same result: only the named part goes.
@pytest.mark.parametrize("mode", ["correct_entity", "delete_entity"])
def test_one_item_leaves_a_shared_record_and_the_rest_stays_word_for_word(mode):
    left = {"items": [{"name": "blue canoe"}]}
    node, ask, history = grouped_node(left, mode=mode)
    seen = []
    (out,) = node.process_memory_message(message=ask, confirm=lambda p: seen.append(p) or True).outcomes
    assert out.committed and out.forgotten_items == 1 and out.forget_scope == "record_part"
    assert seen[0].structure.candidate_payload == left  # The owner reviewed exactly what stays.
    node = reopen(node)
    (doc,) = node.pkm.list_documents()
    assert doc.value == left and doc.projection_state == "materialized"
    current = json.dumps([node.wiki.recall(""), node.wiki.recall("", include_historical=True),
                          node.wiki.hot_digest(), node.filter_chat_memory_recall([*history, ask])])
    assert "blue canoe" in current and "kayak" not in current
    assert node.filter_chat_memory_recall(history) == ["items: name: blue canoe"]


@pytest.mark.parametrize("kept", [
    {"items": [{"name": "blue canoe"}, {"name": "green raft"}]},   # added
    {"items": [{"name": "navy canoe"}]},                            # reworded
    {"items": [GROUPED["items"][1], GROUPED["items"][0]]},          # reordered, nothing removed
    {"items": []}, {}, GROUPED,                                     # emptied or unchanged
    {"items": [{"name": "blue canoe", "owner": "me"}]},             # new detail
])
def test_a_removal_that_changes_anything_else_is_refused_before_review(kept):
    node, ask, _ = grouped_node(kept)
    before = node.pkm.list_documents(), node.wiki.list_pages()
    (out,) = node.process_memory_message(message=ask, confirm=lambda _: pytest.fail("unexpected review")).outcomes
    assert out.refusal == "PKM_DELETE_TARGET_UNRESOLVED" and not out.committed
    assert (node.pkm.list_documents(), node.wiki.list_pages()) == before


def test_removing_part_of_a_private_record_needs_review_and_stays_private():
    node, ask, _ = grouped_node({"items": [{"name": "blue canoe"}]}, private=True)
    (waiting,) = node.process_memory_message(message=ask).outcomes
    assert waiting.pending_confirmation and not waiting.committed
    (out,) = node.process_memory_message(message=ask, confirm=lambda _: True).outcomes
    assert out.committed
    (doc,) = node.pkm.list_documents()
    assert doc.local_only and not doc.exposure_eligibility and "kayak" not in doc.model_dump_json()
    assert not node.wiki.list_pages()
    assert node.recall_owner_facts("canoe", verify_owner=lambda _: True)[0]["value"] == doc.value
