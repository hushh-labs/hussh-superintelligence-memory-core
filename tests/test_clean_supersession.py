# SPDX-License-Identifier: Apache-2.0
"""Exercise typed correction decisions through the encrypted owner-message pipeline."""

import json

import pytest

from hussh_memory_core.runtime import DeterministicCiDoubleModel, PersonalIntelligenceNode


OLD = "My current employer is Redwood Press."
CHANGE = "I changed jobs."
CURRENT = "My current employer is Harbour Books."
OTHER = "I am vegetarian."
PATH = "employment.current_employer"
TURN = f"{CHANGE}\n{CURRENT}"


def seeded_node(*, sensitive=False):
    model = DeterministicCiDoubleModel()
    node = PersonalIntelligenceNode(owner_id="example", model=model)
    (seed,) = node.process_memory_message(message=OLD, confirm=lambda p: True).outcomes
    assert seed.committed

    def intent(system, user):
        result = model._default_structured_response("memory_intent", user)
        message = json.loads(user)["message"]
        if message != OTHER:
            result.update(intent_class="correction", mutation_intent="correct",
                          requires_confirmation=message == CHANGE)
        return result

    def merge(system, user):
        if json.loads(user)["message"] == OTHER:
            return model._default_structured_response("memory_merge", user)
        return dict(merge_mode="correct_entity", target_domain="career",
                    target_entity_id="current_employer", target_entity_path=PATH)

    def structure(system, user):
        result = model._default_structured_response("pkm_structure", user)
        if json.loads(user)["message"] == CHANGE:
            result["write_mode"] = "confirm_first"
            if sensitive:
                result["structure_decision"].update(
                    sensitivity_labels={PATH: "restricted"}, externalizable_paths=[]
                )
        return result

    node.memory_agents.model = DeterministicCiDoubleModel(scripted_by_schema={
        "memory_intent": intent, "memory_merge": merge, "pkm_structure": structure,
    })
    return node


def test_one_review_and_one_direct_supersession_preserve_source_and_history():
    node = seeded_node()
    reviews = []
    first, last = node.process_memory_message(
        message=TURN, confirm=lambda p: reviews.append(p) is None
    ).outcomes
    assert not (first.committed or first.pending_confirmation or first.wiki_claim_id or first.refusal)
    assert last.committed and last.target_revision == first.target_revision == 1
    assert [p.source_text for p in reviews] == [CURRENT]
    (page,) = node.wiki.list_pages()
    old, current = page.claims
    assert (old.statement, old.status, old.superseded_by) == (OLD, "superseded", current.claim_id)
    assert (current.statement, current.status, current.claim_id) == (CURRENT, "active", last.wiki_claim_id)
    (ref,) = current.sources
    assert ref.excerpt == CURRENT and node.blobs.get_blob(ref.ref_id).text == TURN
    (doc,) = node.pkm.list_documents()
    assert doc.value == CURRENT and doc.source_refs[-1].ref_id == current.claim_id
    assert not node.wiki.recall("Redwood") and node.wiki.recall("Harbour")


@pytest.mark.parametrize("confirm", [None, lambda p: p.source_text == CHANGE])
def test_unapproved_replacement_never_falls_back_to_precursor(confirm):
    node = seeded_node()
    before = node.wiki.list_pages(), node.pkm.list_documents()
    first, last = node.process_memory_message(message=TURN, confirm=confirm).outcomes
    assert not first.committed and not first.pending_confirmation
    assert last.pending_confirmation and not last.committed
    assert before == (node.wiki.list_pages(), node.pkm.list_documents())


def test_interleaved_unrelated_write_survives():
    node = seeded_node()
    first, other, last = node.process_memory_message(
        message=f"{CHANGE}\n{OTHER}\n{CURRENT}", confirm=lambda p: True
    ).outcomes
    assert not first.committed and other.committed and last.committed
    assert {d.value for d in node.pkm.list_documents()} == {CURRENT, OTHER}


def test_standard_replacement_cannot_relax_earlier_sensitive_label():
    node = seeded_node(sensitive=True)
    first, last = node.process_memory_message(message=TURN, confirm=lambda p: True).outcomes
    assert not first.committed and last.committed and last.local_only_sensitive
    (doc,) = node.pkm.list_documents()
    assert doc.local_only and not doc.exposure_eligibility
    assert not node.wiki.recall("Harbour")


def test_generation_changed_during_final_review_prevents_any_wiki_change():
    node = seeded_node()
    before = node.wiki.list_pages()

    def replace_generation(proposal):
        assert proposal.source_text == CURRENT
        key = node.pkm._doc_path("career", PATH)
        sealed, generation = node.store.get_with_generation(key)
        assert node.store.put_if_generation(key, sealed, generation)
        return True

    first, last = node.process_memory_message(message=TURN, confirm=replace_generation).outcomes
    assert not first.committed and not last.committed and last.refusal == "PKM_CAS_CONFLICT"
    assert node.wiki.list_pages() == before


def test_a_later_turn_cannot_coalesce_across_an_approved_revision():
    node = seeded_node()
    for message in (CHANGE, CURRENT):
        (outcome,) = node.process_memory_message(message=message, confirm=lambda p: True).outcomes
        assert outcome.committed
    (page,) = node.wiki.list_pages()
    original, intermediate, current = page.claims
    assert original.superseded_by == intermediate.claim_id
    assert intermediate.superseded_by == current.claim_id
    assert current.statement == CURRENT and current.status == "active"
