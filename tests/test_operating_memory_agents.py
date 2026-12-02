# SPDX-License-Identifier: Apache-2.0
"""Tests for the 6 operating Memory Agents, manifests, sensitivity isolation, and WikiMaintenanceRunner."""

from __future__ import annotations

import pytest

from hussh_memory_core import (
    OPERATING_MEMORY_AGENT_IDS,
    DeterministicCiDoubleModel,
    MemoryRefused,
    PersonalIntelligenceNode,
    list_agent_manifests,
    load_memory_kernel,
)
from hussh_memory_core.cli import main as cli_main


def test_all_six_operating_memory_manifests_and_kernel_load() -> None:
    kernel = load_memory_kernel()
    assert "Shared PKM memory kernel v3" in kernel
    assert "Possessing memory is never permission to publish or share it" in kernel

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


def test_ephemeral_commands_and_raw_secrets_are_blocked() -> None:
    node = PersonalIntelligenceNode(owner_id="owner_sec_test", model=DeterministicCiDoubleModel())
    res = node.process_memory_message(
        message="Hello\nSend this to Priya right now.\nSecret: sk-live-9876543210abcdefghijklmnop",
        observed_at="2026-12-01T12:05:00+00:00",
    )
    assert node.pkm.list_documents() == []
    assert all("sk-live-9876543210" not in s.source_text for s in res.segmentation.segments)

    # Chat memory manager also rejects any secret span returned in proposed memory.md
    leaky_model = DeterministicCiDoubleModel(
        scripted_by_schema={"chat_memory_manager": {"markdown": "My key is sk-live-9876543210abcdefghijklmnop"}}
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
