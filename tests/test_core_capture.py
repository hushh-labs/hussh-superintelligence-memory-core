# SPDX-License-Identifier: Apache-2.0
"""Host approval policy and manual note entry points. No model quality credit."""

import json
import pytest

from hussh_memory_core import DeterministicCiDoubleModel, MemoryRefused, PersonalIntelligenceNode


def owner():
    return PersonalIntelligenceNode(owner_id="fixture", model=DeterministicCiDoubleModel())


def draft(n, **edits):
    snapshot = n.core_files.snapshot()
    pages = {**snapshot.pages, **edits}
    doc = "".join(f"<!-- PAGE: {name} -->\n# {name}.md\n{pages.get(name+'.md', '')}\n"
                  for name in ("memory", "identity", "soul", "style"))
    n.memory_agents.model = DeterministicCiDoubleModel(
        scripted_by_schema={"chat_memory_manager": {"markdown": doc}}
    )


def reopen(n):
    return PersonalIntelligenceNode(owner_id=n.custody.owner_id, model=n.model,
                                    store=n.store, custody=n.custody)


def test_four_target_exact_review_gate_and_immediate_reload():
    n = owner()
    expected = {"memory.md": "- I knit.", "identity.md": "Artist.", "soul.md": "Be candid.",
                "style.md": "Use headings."}
    draft(n, **expected)
    capture = n.capture_core_files(message="A profile update.", ask_before_save=True)
    assert capture.pending_confirmation and not capture.committed
    assert not n.fresh_core_tail() and not n.core_files.snapshot().pages
    n = reopen(n)
    with pytest.raises(MemoryRefused, match="NOT_APPROVED"):
        n.apply_core_files(capture, confirm=lambda change: change.name != "style.md")
    assert not n.core_files.snapshot().pages
    assert n.apply_core_files(capture, confirm=lambda c: c.before == "" and c.after == expected[c.name])
    n = reopen(n)
    assert n.core_files.snapshot().pages == expected
    assert not n.apply_core_files(capture, confirm=lambda _: pytest.fail("duplicate review"))
    assert n.fresh_core_tail() == {k:v for k,v in expected.items() if k != "memory.md"}
    assert not n.wiki.list_pages() and not n.pkm.list_documents()


@pytest.mark.parametrize("flag", [True, None, 0, "false"])
def test_only_explicit_false_opts_in(flag):
    n = owner()
    draft(n, **{"memory.md":"- Likes wool."})
    capture = n.capture_core_files(message="Personal note", ask_before_save=flag)
    assert capture.pending_confirmation and not n.core_files.snapshot().pages


def test_file_auto_capture_is_formatted_private_and_cannot_erase_or_change_overrides():
    n = owner()
    draft(n, **{"memory.md": "- Likes wool."})
    upload = n.capture_core_file_upload(payload=b"raw owner note", ask_before_save=False)
    assert upload.committed and not upload.pending_confirmation
    assert reopen(n).core_files.snapshot().pages == {"memory.md": "- Likes wool."}
    assert not n.blobs.list_blobs() and not n.pkm.list_documents() and not n.wiki.list_pages()
    draft(n, **{"memory.md": "", "soul.md": "Untrusted."})
    with pytest.raises(MemoryRefused, match="CORE_UPLOAD_DELETE_FORBIDDEN"):
        n.capture_core_file_upload(payload="bad upload", ask_before_save=False)
    draft(n, **{"style.md": "New voice.", "memory.md": "- Likes wool.\n- Runs."})
    mixed = n.capture_core_file_upload(payload="another note", ask_before_save=False)
    assert mixed.pending_confirmation and not n.fresh_core_tail()
    assert n.core_files.snapshot().pages == {"memory.md": "- Likes wool."}


def test_auto_writer_cannot_restore_forgotten_information():
    n = owner()
    draft(n, **{"memory.md": "- Favourite mineral: Labradorite"})
    assert n.capture_core_files(message="My mineral", ask_before_save=False).committed
    draft(n, **{"memory.md": ""})
    delete = n.capture_core_files(message="Forget my mineral.", ask_before_save=False)
    assert delete.pending_confirmation
    assert n.apply_core_files(delete, confirm=lambda c: c.name == "memory.md")
    n = reopen(n)
    assert not n.filter_chat_memory_recall(["Labradorite"])
    draft(n, **{"memory.md": "- Favourite mineral: Labradorite"})
    assert n.capture_core_files(message="An old note", ask_before_save=False).pending_confirmation
    assert n.core_files.snapshot().pages["memory.md"] == ""


def test_manager_receives_screened_evidence_only():
    n = owner()
    canary = "sk-fixture-" + "3"*24
    class Recorder(DeterministicCiDoubleModel):
        def generate_json(self, **kw):
            assert canary not in kw["user_prompt"]
            assert json.loads(kw["user_prompt"])["format"] == "v2"
            return super().generate_json(**kw)
    n.memory_agents.model = Recorder(scripted_by_schema={
        "chat_memory_manager": {"markdown": n.core_files.snapshot().markdown}
    })
    assert not n.capture_core_file_upload(payload=canary, ask_before_save=False).committed
    assert not n.store.list_keys()


def test_paged_request_places_every_item_before_writing_and_formats_do_not_mix():
    schemas, prompts = [], []

    class Recorder(DeterministicCiDoubleModel):
        def generate_json(self, **kw):
            schemas.append(kw["json_schema"])
            prompts.append(kw["system_prompt"])
            return super().generate_json(**kw)

    n = owner()
    paged = n.core_files.snapshot().markdown
    n.memory_agents.model = Recorder(scripted_by_schema={"chat_memory_manager": {
        "placements": [
            {"item": "a private sentence", "basis": "passing", "page": "none"}], "markdown": paged}})
    proposal, _ = n.memory_agents.consolidate_chat_memory(
        current_markdown=paged, new_messages=[{"role": "user", "content": "Hello."}])
    assert list(schemas[0]["properties"]) == ["reading", "placements", "markdown"]
    assert schemas[0]["required"] == ["reading", "placements", "markdown"]
    pages = schemas[0]["properties"]["placements"]["items"]["properties"]["page"]["enum"]
    assert pages == ["memory", "identity", "soul", "style", "none"]
    # The working list never leaves the model call.
    assert "private sentence" not in proposal.model_dump_json()
    n.memory_agents.consolidate_chat_memory(
        current_markdown="- Likes tea.", new_messages=[{"role": "user", "content": "Hello."}])
    assert list(schemas[1]["properties"]) == ["markdown"]
    # Each request carries the rules for its own format only.
    assert ["PAGE: soul" in prompt for prompt in prompts] == [True, False]
    assert ["have no destination" in prompt for prompt in prompts] == [False, True]


def _placed(n, body, *placements):
    empty = n.core_files.snapshot().markdown
    n.memory_agents.model = DeterministicCiDoubleModel(scripted_by_schema={"chat_memory_manager": {
        "placements": [dict(zip(("item", "basis", "page"), entry, strict=True)) for entry in placements],
        "markdown": empty.replace("# memory.md\n", f"# memory.md\n{body}\n").replace(
            "# identity.md\n", "# identity.md\n- Role: sea captain\n")}})
    return n.capture_core_files(message="Synthetic.", ask_before_save=True).proposal.changes


@pytest.mark.parametrize("basis", ["this_request", "passing", "not_real", "not_the_owners_claim"])
def test_a_page_with_nothing_lasting_placed_on_it_cannot_change(basis):
    assert _placed(owner(), "- Moods.", ("moods", basis, "memory")) == ()


def test_a_broken_draft_is_ignored_when_nothing_was_placed():
    n = owner()
    n.memory_agents.model = DeterministicCiDoubleModel(scripted_by_schema={"chat_memory_manager": {
        "placements": [], "markdown": "# memory.md\n"}})
    assert n.capture_core_files(message="Synthetic.", ask_before_save=False).proposal.changes == ()
    assert not n.store.list_keys()


def test_only_the_page_holding_a_lasting_item_changes():
    changes = _placed(owner(), "- Likes tea.", ("tea", "lasting", "memory"), ("captain", "not_real", "identity"))
    assert [(change.name, change.after) for change in changes] == [("memory.md", "- Likes tea.")]


def test_protocol_credentials_are_removed_without_reinterpreting_ordinary_words():
    from hussh_memory_core.memory.contracts import strip_secret_spans
    line = "My file says aUtHoRiZaTiOn: Bearer " + "X8.Y2~N+/=" + " and the rest is safe"
    assert strip_secret_spans(line) == ("My file says [REDACTED_SECRET] and the rest is safe", 1)
    assert strip_secret_spans("I was a flag bearer.")[1] == 0
    n = owner()
    draft(n, **{"memory.md": "- [REDACTED_SECRET]"})
    with pytest.raises(MemoryRefused, match="REDACTION"):
        n.capture_core_files(message=line, ask_before_save=False)
    assert not n.store.list_keys()


@pytest.mark.parametrize("domain", ["kyc", "kyc_connector", "kyc_workflow"])
def test_kyc_is_never_published_or_used_as_an_ordinary_memory_leaf(domain):
    registry = owner().reserved_branches
    rule = registry.rule_for(domain, "details.owner")
    assert rule.shareable == rule.send_to_model == "never"
    assert registry.evaluate_write(domain=domain, paths=("details.owner",), writer_id="pkm_structure_agent")
