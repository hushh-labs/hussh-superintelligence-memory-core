# SPDX-License-Identifier: Apache-2.0
"""The shared secret contract holds at every write. Every value here is synthetic."""

import json

import pytest

from hussh_memory_core.agents.contracts import load_agent_manifest
from hussh_memory_core.memory import secret_patterns
from hussh_memory_core.memory.contracts import MemoryRefused, require_clean_value, strip_secret_spans
from hussh_memory_core.memory.secret_patterns import REDACTED, find_secret_spans

CASES = json.loads(secret_patterns._CONTRACT_PATH.read_text(encoding="utf-8"))["cases"]
GOOGLE_KEY = "AI" + "za" + "fake0" * 7
HANDLE = "one_secret_" + "ref:" + "fake0000" * 4


@pytest.mark.parametrize("case", CASES, ids=[case["why"] for case in CASES])
def test_shared_contract_cases(case):
    text = "".join(case["parts"])
    found = [(span.pattern_id, text[span.start : span.end]) for span in find_secret_spans(text)]
    assert found == [(want["id"], "".join(want["value"])) for want in case["expect"]]
    if found:
        with pytest.raises(MemoryRefused):
            require_clean_value({"note": [text]})
    else:
        require_clean_value({"note": [text]})
        assert strip_secret_spans(text) == (text, 0)


@pytest.mark.parametrize("secret", [GOOGLE_KEY, HANDLE, "4111 1111 1111 1111", "378282246310005"])
def test_a_removed_secret_leaves_only_its_marker(secret):
    clean, count = strip_secret_spans(f"before {secret} after")
    assert (clean, count) == (f"before {REDACTED} after", 1)


@pytest.mark.parametrize("text", ["password: hunter2fake", "api_key: fake0000fake", "cvv 123", "card 4111 1111 1111 1111"])
def test_screening_twice_changes_nothing_more(text):
    clean, count = strip_secret_spans(text)
    assert count == 1 and strip_secret_spans(clean) == (clean, 0)
    require_clean_value(clean)


@pytest.mark.parametrize(
    "value",
    [
        {"password": "hunter2fake"},
        {"api_key": "fake0000fake"},
        {"pin": 4821},
        {"card": 4111111111111111},
        [{"deep": {"passcode": "fake42pass"}}],
    ],
)
def test_a_label_and_its_value_are_screened_together(value):
    with pytest.raises(MemoryRefused):
        require_clean_value(value)


@pytest.mark.parametrize(
    "value",
    [
        {"seat": "window", "budget_usd": 4200, "enabled": True, "score": 0.97},
        {"observed_at": "2026-12-01T00:00:00+00:00", "ms": 1798286400004, "us": 1798286400000003},
        {"token_type": "note", "secret_santa": "Asha", "password_manager": "Bitwarden"},
        {"placeholder": "⟦secret:sec_00000000000000ab GitHub token ending 0000⟧"},
        {"claim_id": "wcl_4111111111111111", "phone": "+1 415 555 0100"},
    ],
)
def test_ordinary_memory_is_kept(value):
    require_clean_value(value)


def test_short_term_summary_keeps_its_two_safety_rules():
    prompt = load_agent_manifest("agent_chat_stm").composed_system_prompt
    assert "only when a message gives a receipt confirming it is done" in prompt
    assert "asked for or drafted" in prompt
    assert "Never copy passwords, keys, one-time codes, card numbers" in prompt
