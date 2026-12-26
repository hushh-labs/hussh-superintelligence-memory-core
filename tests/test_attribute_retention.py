# SPDX-License-Identifier: Apache-2.0
"""Verify the model handoff and encrypted projection with scripted semantic decisions."""

import json

import pytest

from hussh_memory_core.memory import WIKI_RETRIEVED_MAX_CHARS
from hussh_memory_core.runtime import DeterministicCiDoubleModel, PersonalIntelligenceNode


PATH = "employment.current_employer"
PRIOR = {"organization": "Atlas", "notes": "a" * 210, "allocation": {"days": 3, "remote": False}}


def fixture_node(*, private=False, prior=PRIOR, proposal=None, mode="extend"):
    model = DeterministicCiDoubleModel()
    node = PersonalIntelligenceNode(owner_id="example", model=model)
    seen = []

    def structure(system, user):
        request = json.loads(user)
        result = model._default_structured_response("pkm_structure", user)
        if request["merge_decision"]["merge_mode"] == "create_entity":
            result["candidate_payload"] = prior
            if private:
                result["structure_decision"].update(
                    sensitivity_labels={PATH: "restricted"}, externalizable_paths=[], summary_projection={}
                )
        else:
            seen.append(request["existing_entities"])
            result["candidate_payload"] = proposal
        return result

    def intent(system, user):
        result = model._default_structured_response("memory_intent", user)
        result["mutation_intent"] = mode
        return result

    def merge(system, user):
        return dict(merge_mode=f"{mode}_entity", target_domain="career",
                    target_entity_id="current_employer", target_entity_path=PATH)

    node.memory_agents.model = DeterministicCiDoubleModel(scripted_by_schema={"pkm_structure": structure})
    (seed,) = node.process_memory_message(message="I work at Atlas.", confirm=lambda p: True).outcomes
    assert seed.committed
    node.pkm.put_document(domain="career", item_path="other.current_employer", value="Unrelated",
                          source_refs=node.pkm.list_documents()[0].source_refs, local_only=True)
    node.memory_agents.model = DeterministicCiDoubleModel(scripted_by_schema={
        "memory_intent": intent, "memory_merge": merge, "pkm_structure": structure,
    })
    return node, seen


@pytest.mark.parametrize("private", [False, True])
def test_extension_supplies_complete_matched_value_and_respects_privacy(private):
    combined = {**PRIOR, "division": "Translation"}
    node, seen = fixture_node(private=private, proposal=combined)
    message = "I work in the Translation division."
    (result,) = node.process_memory_message(message=message, confirm=lambda p: True).outcomes
    assert seen == [[dict(domain="career", entity_id="current_employer", item_path=PATH,
                          entity_scope="employment", prior_value=PRIOR, local_only=private)]]
    assert result.committed and result.local_only_sensitive is private
    doc = node.pkm.get_document_optional("career", PATH)
    assert doc.value == combined and doc.local_only is private
    if private:
        assert not doc.exposure_eligibility and not node.wiki.list_pages()
    else:
        (page,) = node.wiki.list_pages()
        previous, current = page.claims
        assert previous.status == "superseded" and current.status == "active"
        assert current.statement == message and current.structured_value == combined
        assert node.wiki.recall("allocation")[0]["structured_value"] == combined
    assert bool(node.wiki.recall("Atlas")) is not private


def test_correction_never_reintroduces_obsolete_fields_by_host_union():
    replacement = {"organization": "Elm"}
    node, seen = fixture_node(mode="correct", proposal=replacement)
    (result,) = node.process_memory_message(message="My employer is now Elm.", confirm=lambda p: True).outcomes
    assert seen[0][0]["prior_value"] == PRIOR
    assert not node.wiki.recall("allocation") and not node.wiki.recall("Atlas")
    assert result.committed and node.pkm.get_document_optional("career", PATH).value == replacement


@pytest.mark.parametrize("prior, refusal", [
    ({"notes": "x" * WIKI_RETRIEVED_MAX_CHARS}, "PKM_PRIOR_VALUE_OVER_LIMIT"),
    (PRIOR, "PKM_EMPTY_REPLACEMENT"),
])
def test_missing_snapshot_or_empty_replacement_preserves_existing_record(prior, refusal):
    node, seen = fixture_node(prior=prior, proposal={})
    before = node.pkm.list_documents(), node.wiki.list_pages()
    (result,) = node.process_memory_message(message="I am in Translation.", confirm=lambda p: True).outcomes
    assert not result.committed and result.refusal == refusal
    assert before == (node.pkm.list_documents(), node.wiki.list_pages())
    if refusal == "PKM_PRIOR_VALUE_OVER_LIMIT":
        assert not seen


def test_the_exposure_note_comes_before_the_labels_and_is_not_kept():
    from hussh_memory_core.agents import PKM_STRUCTURE_JSON_SCHEMA
    from hussh_memory_core.agents.contracts import PkmStructureOutput

    assert list(PKM_STRUCTURE_JSON_SCHEMA["properties"])[0] == "exposure"
    assert "exposure" in PKM_STRUCTURE_JSON_SCHEMA["required"]
    assert "exposure" not in PkmStructureOutput.model_fields
