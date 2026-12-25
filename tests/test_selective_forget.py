# SPDX-License-Identifier: Apache-2.0
"""Scripted decisions exercise selective retirement, without scoring inference."""

import json

import pytest

from hussh_memory_core.memory import WikiSourceRef, mint_prefixed_id
from hussh_memory_core.runtime import DeterministicCiDoubleModel, PersonalIntelligenceNode


TARGET = {
    "merge_mode": "delete_entity", "target_domain": "prefs",
    "target_entity_path": "desk.lamp", "target_entity_id": "lamp",
}
HEADING = "At my desk:"
REQUEST = "Remove the lamp and retain the other items."


def seeded_node(merge, value="Amber lamp", *, save_class="durable", mutation="delete"):
    model = DeterministicCiDoubleModel(scripted_by_schema={
        "memory_segmentation": {"segments": [{"source_text": REQUEST, "context_quotes": [HEADING]}]},
        "memory_intent": {
            "save_class": save_class, "intent_class": "deletion", "mutation_intent": mutation,
            "requires_confirmation": True, "confirmation_reason": "Remove only the desk lamp",
        },
        "memory_merge": merge,
        "pkm_structure": lambda *_: pytest.fail("deletions cannot become saves"),
    })
    node = PersonalIntelligenceNode(owner_id="owner", model=model)
    for path, statement in (("desk.clock", "Brass clock"), ("desk.lamp", value), ("study.lamp", "Blue lamp")):
        source = WikiSourceRef(
            source_id=mint_prefixed_id("wsr", path.encode()), kind="owner_direct",
            ref_id=path, observed_at="2026-12-22T10:00:00+00:00",
        )
        page, claim, _ = node.wiki.upsert_claim(
            folder="prefs", title="Furniture", topic_key=path, statement=str(statement),
            structured_value=statement,
            sources=(source,), target_domain="prefs", target_item_path=path,
        )
        node.pkm.project_wiki_claim(page_id=page.page_id, page_revision=page.revision, claim=claim)
    return node


def test_reviewed_selection_preserves_sibling_and_same_id_in_other_scope():
    def merge(system, user):
        req = json.loads(user)
        assert req["section_context"] == [HEADING]
        assert req["intent_frame"]["mutation_intent"] == "delete"
        assert {e["item_path"] for e in req["existing_entities"]} == {"desk.clock", "desk.lamp", "study.lamp"}
        return TARGET

    node = seeded_node(merge)
    siblings = [d for d in node.pkm.list_documents() if d.item_path != "desk.lamp"]
    (out,) = node.process_memory_message(
        message=f"{HEADING}\n{REQUEST}", confirm=lambda p: p.pkm_target == "prefs.desk.lamp",
    ).outcomes
    assert out.committed and out.forgotten_items == 1 and out.forget_scope == "pkm_and_linked_claim"
    assert node.pkm.list_documents() == siblings
    assert any(t.target_id == out.wiki_claim_id for t in node.wiki.tombstones())
    assert {c.target_item_path for p in node.wiki.list_pages() for c in p.claims if c.status == "active"} == {
        "desk.clock", "study.lamp",
    }


@pytest.mark.parametrize(("merge", "value", "reason"), [
    ({"merge_mode": "no_op", "match_reason": "partial record"}, "Amber lamp and stand", "PKM_DELETE_TARGET_UNRESOLVED"),
    ({"merge_mode": "create_entity"}, "Amber lamp", "PKM_DELETE_TARGET_UNRESOLVED"),
    (TARGET, {"parts": [{"shade": "amber"}, {"stand": "oak"}]}, "PKM_DELETE_TARGET_UNRESOLVED"),
    (TARGET, "Amber lamp" + " x" * 110, "PKM_DELETE_TARGET_UNRESOLVED"),
    (TARGET | {"target_entity_id": "clock"}, "Amber lamp", "PKM_DOCUMENT_NOT_FOUND"),
])
def test_unresolved_removal_never_reaches_review_or_structure(merge, value, reason):
    node = seeded_node(merge, value)
    before = node.pkm.list_documents(), node.wiki.list_pages()
    (out,) = node.process_memory_message(
        message=f"{HEADING}\n{REQUEST}", confirm=lambda _: pytest.fail("unexpected review"),
    ).outcomes
    assert out.refusal == reason and not out.committed and not out.forgotten_items
    assert (node.pkm.list_documents(), node.wiki.list_pages()) == before


@pytest.mark.parametrize(("save_class", "mutation"), [
    ("ephemeral", "delete"), ("ambiguous", "delete"), ("durable", "no_op"),
])
def test_inconsistent_deletion_is_an_explicit_refusal_before_merge(save_class, mutation):
    node = seeded_node(lambda *_: pytest.fail("unexpected merge"), save_class=save_class, mutation=mutation)
    before = node.pkm.list_documents(), node.wiki.list_pages()
    (out,) = node.process_memory_message(
        message=f"{HEADING}\n{REQUEST}", confirm=lambda _: pytest.fail("unexpected review"),
    ).outcomes
    assert out.refusal == "PKM_DELETE_TARGET_UNRESOLVED"
    assert not out.committed and not out.forgotten_items
    assert (node.pkm.list_documents(), node.wiki.list_pages()) == before
