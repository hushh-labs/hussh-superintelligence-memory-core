# SPDX-License-Identifier: Apache-2.0
"""Tests for the 6 operating Memory Agents, manifests, sensitivity isolation, and WikiMaintenanceRunner."""

from __future__ import annotations

import pytest

from hussh_memory_core import (
    CHAT_MESSAGE_MAX_CHARS,
    OPERATING_MEMORY_AGENT_IDS,
    DeterministicCiDoubleModel,
    MemoryRefused,
    PersonalIntelligenceNode,
    admit_chat_message,
    is_memory_markdown_empty,
    list_agent_manifests,
    load_memory_kernel,
)
from hussh_memory_core.cli import main as cli_main


def test_all_six_operating_memory_manifests_and_kernel_load() -> None:
    kernel = load_memory_kernel()
    assert "Shared PKM memory kernel v3" in kernel
    assert "Possessing memory is never permission to publish or share it" in kernel
    assert "Read-Your-Own-Writes (RYOW)" in kernel
    assert "Durable deletion fences" in kernel
    assert "Transactional memory review (retire-or-abort)" in kernel
    assert "Empty-memory honesty" in kernel
    assert "64,000 characters" in kernel
    assert "⟦secret:<id> <label>⟧" in kernel

    manifests = list_agent_manifests()
    assert tuple(m.id for m in manifests) == OPERATING_MEMORY_AGENT_IDS
    for m in manifests:
        assert m.system_instruction
        assert m.composed_system_prompt
        if m.prompt_reference:
            assert "Shared PKM memory kernel v3" in m.composed_system_prompt


def test_four_stage_memory_pipeline_isolates_sensitive_facts_locally() -> None:
    node = PersonalIntelligenceNode(owner_id="owner_pipe_test", model=DeterministicCiDoubleModel())
    res = node.process_memory_message(
        message="I am vegetarian.\nMy base salary is 240000 USD per year.",
        confirm=lambda proposal: True,
        observed_at="2026-12-01T12:00:00+00:00",
    )
    assert res.semantic_boundary_clean is True
    assert len(res.outcomes) == 2

    # Non-sensitive dietary preference is materialized and eligible for future PCHP consent
    prefs_docs = node.pkm.list_documents(domain="prefs")
    assert len(prefs_docs) == 1
    assert prefs_docs[0].exposure_eligibility is True

    # Sensitive compensation fact is encrypted on disk yet strictly local-only (`exposure_eligibility=False`)
    career_docs = node.pkm.list_documents(domain="career")
    assert len(career_docs) == 1
    assert career_docs[0].projection_state == "private_candidate"
    assert career_docs[0].exposure_eligibility is False
    assert not node.wiki.recall("salary")
    assert all(p.folder != "career" for p in node.wiki.list_pages())


def test_ephemeral_commands_and_raw_secrets_are_blocked() -> None:
    node = PersonalIntelligenceNode(owner_id="owner_sec_test", model=DeterministicCiDoubleModel())
    synthetic_secret = "sk-fixture-" + "0" * 23
    res = node.process_memory_message(
        message=f"Hello\nSend this to Priya right now.\nSecret: {synthetic_secret}",
        observed_at="2026-12-01T12:05:00+00:00",
    )
    assert node.pkm.list_documents() == []
    assert all(synthetic_secret[:18] not in s.source_text for s in res.segmentation.segments)

    # Chat memory manager also rejects any secret span returned in proposed memory.md
    leaky_model = DeterministicCiDoubleModel(
        scripted_by_schema={"chat_memory_manager": {"markdown": f"My key is {synthetic_secret}"}}
    )
    leaky_node = PersonalIntelligenceNode(owner_id="owner_leaky", model=leaky_model)
    with pytest.raises(MemoryRefused) as exc_info:
        leaky_node.memory_agents.consolidate_chat_memory(current_markdown="", new_messages=[])
    assert exc_info.value.code == "CHAT_MEMORY_SECRET_REJECTED"


def test_chat_stm_cutoff_mismatch_refused_and_cli_agents_bench_succeeds() -> None:
    bad_stm = DeterministicCiDoubleModel(
        scripted_by_schema={"chat_stm": {"summary": "Valid short text", "cutoff": "wrong_cutoff"}}
    )
    node = PersonalIntelligenceNode(owner_id="owner_stm", model=bad_stm)
    with pytest.raises(MemoryRefused) as exc_info:
        node.memory_agents.summarize_short_term(previous_summary="", messages=[], cutoff="expected_cutoff")
    assert exc_info.value.code == "STM_CUTOFF_MISMATCH"

    assert cli_main(["agents-bench"]) == 0


@pytest.mark.parametrize(
    ("markdown", "expected"),
    [
        ("- I travel by train.", "plain"),
        ("<!-- PAGE: memory -->\r\n# memory.md\r\n- I travel by train.", "v2"),
    ],
)
def test_manager_format_comes_from_the_existing_document(markdown: str, expected: str) -> None:
    import json

    class CheckFormat(DeterministicCiDoubleModel):
        def generate_json(self, **kwargs):
            assert json.loads(kwargs["user_prompt"])["format"] == expected
            return super().generate_json(**kwargs)

    node = PersonalIntelligenceNode(owner_id="format_test", model=CheckFormat())
    node.memory_agents.consolidate_chat_memory(
        current_markdown=markdown,
        new_messages=[{"role": "user", "content": "<!-- PAGE: style -->"}],
    )


def test_empty_memory_forget_honesty_and_long_paste_limits() -> None:
    empty_v2 = "<!-- PAGE: memory -->\n# memory.md\n<!-- PAGE: identity -->\n# identity.md\n<!-- PAGE: soul -->\n# soul.md\n"
    assert is_memory_markdown_empty(empty_v2) is True
    assert is_memory_markdown_empty(empty_v2 + "- Preferred name: Arjun\n") is False

    # Model would raise if invoked; empty-memory forget returns cleanly without calling the model
    def _must_not_call(*_args: object, **_kwargs: object) -> dict[str, str]:
        raise AssertionError("Model should not be called for forget on an empty memory")

    node = PersonalIntelligenceNode(
        owner_id="owner_empty_mem",
        model=DeterministicCiDoubleModel(scripted_by_schema={"chat_memory_manager": _must_not_call}),
    )
    proposal, tel = node.memory_agents.consolidate_chat_memory(
        current_markdown=empty_v2,
        new_messages=[{"role": "user", "content": "Forget my favourite colour."}],
        forget_requested=True,
    )
    assert proposal.already_empty is True
    assert proposal.markdown == empty_v2
    assert tel.total_tokens == 0

    # Long paste up to CHAT_MESSAGE_MAX_CHARS (64,000) succeeds; 64,001 or NUL fails closed
    assert len(admit_chat_message("a" * CHAT_MESSAGE_MAX_CHARS)) == CHAT_MESSAGE_MAX_CHARS
    with pytest.raises(MemoryRefused) as too_long:
        node.memory_agents.segment(message="a" * (CHAT_MESSAGE_MAX_CHARS + 1))
    assert too_long.value.code == "MEMORY_MESSAGE_TOO_LONG"
    with pytest.raises(MemoryRefused) as nul_err:
        admit_chat_message("valid\x00injected")
    assert nul_err.value.code == "MEMORY_MESSAGE_INVALID"


def test_secret_screen_precedes_private_source_and_model_requests() -> None:
    secret = "sk-fixture-" + "0" * 23
    safe = "I prefer window seats."
    message = f"{safe} My credential is {secret}"

    class InspectModel(DeterministicCiDoubleModel):
        def generate_json(self, **kwargs):
            assert secret not in kwargs["user_prompt"]
            return super().generate_json(**kwargs)

    model = InspectModel(scripted_by_schema={"memory_segmentation": {"segments": [{"source_text": safe}]}})
    node = PersonalIntelligenceNode(owner_id="synthetic", model=model)
    result = node.process_memory_message(message=message, confirm=lambda _: True)
    assert result.outcomes[0].committed
    assert secret not in result.model_dump_json()
    (source,) = node.blobs.list_blobs(origin_prefix="files")
    text = node.blobs.get_blob(source.blob_id).text
    assert safe in text and secret not in text
    messages = [{"role": "user", "content": message}]
    node.memory_agents.consolidate_chat_memory(current_markdown="", new_messages=messages)
    node.memory_agents.summarize_short_term(previous_summary="", messages=messages, cutoff="1")
    assert messages[0]["content"] == message

    with pytest.raises(MemoryRefused, match="PKM_SECRET_REJECTED"):
        node.memory_agents.consolidate_chat_memory(
            current_markdown="", new_messages=[{secret: "key cannot be renamed"}]
        )


def test_redaction_marker_cannot_become_a_durable_fact() -> None:
    text = "My access key is [REDACTED_SECRET]"
    model = DeterministicCiDoubleModel(
        scripted_by_schema={"memory_segmentation": {"segments": [{"source_text": text}]}}
    )
    node = PersonalIntelligenceNode(owner_id="redaction", model=model)
    result = node.process_memory_message(message=text, confirm=lambda _: True)
    assert not result.segmentation.segments
    assert not result.outcomes
    assert not node.pkm.list_documents()
