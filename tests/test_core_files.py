# SPDX-License-Identifier: Apache-2.0
from dataclasses import replace

import pytest

from hussh_memory_core.custody import OwnerKeyCustody
from hussh_memory_core.memory import InMemoryCasStore, MemoryRefused
from hussh_memory_core.memory.core_files import EncryptedCoreFiles


@pytest.fixture
def core():
    return EncryptedCoreFiles(custody=OwnerKeyCustody(owner_id="local"), store=InMemoryCasStore())


def document(memory="", identity="", soul="", style=""):
    return "".join(
        f"<!-- PAGE: {key} -->\n# {key}.md\n" + (body + "\n" if body else "")
        for key, body in zip(("memory", "identity", "soul", "style"), (memory, identity, soul, style))
    )


def test_review_exact_batch_and_replay_after_restart(core):
    before = core.snapshot()
    assert not core.propose(before, document()).changes
    doc = document("- Flower: Marigold", "- Role: Editor", "Ask first.", "हिन्दी में लिखो।")
    proposal = core.propose(before, doc)
    assert [c.intent_reason for c in proposal.changes] == [
        "owner_memory", "owner_profile", "standing_principles", "standing_style"
    ]
    for deny in (lambda _: 1, lambda change: change.name != "style.md"):
        with pytest.raises(MemoryRefused, match="NOT_APPROVED"):
            core.apply(proposal, confirm=deny)
        assert not core.store.list_keys()
    reviewed = []
    assert core.apply(proposal, confirm=lambda change: reviewed.append(change) is None)
    assert tuple(reviewed) == proposal.changes
    path, = core.store.list_keys()
    raw = core.store.raw_bytes_for_audit(path)
    assert raw.startswith(b"HCE1") and b"Marigold" not in raw
    restart = EncryptedCoreFiles(custody=core.custody, store=core.store)
    assert restart.snapshot().markdown == doc
    assert restart.tail() == {
        "identity.md": "- Role: Editor", "soul.md": "Ask first.", "style.md": "हिन्दी में लिखो।",
    }
    assert not restart.apply(proposal, confirm=lambda _: pytest.fail("duplicate approval"))
    assert core.store.raw_bytes_for_audit(path) == raw
    assert not restart.propose(restart.snapshot(), doc).changes


def test_forged_change_stale_review_and_atomic_fence(core):
    def approve(_):
        return True

    initial = core.propose(core.snapshot(), document("- Flower: Marigold"))
    core.apply(initial, confirm=approve)
    delete = core.propose(core.snapshot(), document(style="Brief."))
    forged = replace(delete, changes=(replace(delete.changes[0], after="unreviewed"),))
    with pytest.raises(MemoryRefused, match="PROPOSAL_INVALID"):
        core.apply(forged, confirm=approve)

    def race(change):
        if change.name == "style.md":
            core.edit_override("soul.md", "Careful.", confirm=lambda *_: True)
        return True

    with pytest.raises(MemoryRefused, match="CONFLICT"):
        core.apply(delete, confirm=race)
    with pytest.raises(MemoryRefused, match="CONFLICT"):
        core.apply(delete, confirm=approve)
    assert core.fence().epoch == 0
    assert core.snapshot().pages == {"memory.md": "- Flower: Marigold", "soul.md": "Careful."}
    update = core.propose(core.snapshot(), document(soul="Careful.", style="Brief."))
    assert core.apply(update, confirm=approve)
    assert core.fence().matches_text("Marigold")
    assert not core.apply(update, confirm=approve)
    assert core.fence().epoch == 1


def test_migrate_and_preserve_yaml_title_and_sibling_bytes(core):
    prefix = "---\r\ntopic: original\r\n---\r\n# Custom title\r\n"
    for name, body in (("style.md", "Brief."), ("identity.md", "Writer.\r\n")):
        path = f"core/{name}"
        blob = core.custody.seal(
            namespace="memory", item_id=name, object_path=path, plaintext=(prefix + body).encode()
        )
        core.store.put_if_generation(path, blob, core.store.get_with_generation(path)[1])
    snapshot = core.snapshot()
    assert "topic:" not in snapshot.markdown
    proposal = core.propose(snapshot, snapshot.markdown.replace("Brief.", "Verbose."))
    change, = proposal.changes
    assert change.before == prefix + "Brief." and change.after == prefix + "Verbose."
    core.apply(proposal, confirm=lambda _: True)
    assert core.tail() == {"identity.md": prefix + "Writer.\r\n", "style.md": prefix + "Verbose."}


@pytest.mark.parametrize("malformed", [
    document().replace("PAGE: soul", "PAGE: style"),
    document().replace("# style.md", "# soul.md"),
    document().split("<!-- PAGE: style")[0],
    document(style="<!--PAGE: unexpected -->"),
    document(identity="# Injected"),
    document(soul="---\ntopic: unsupported\n---"),
    document(memory="sk-" + "a" * 20),
    document(style="a" * 32001),
])
def test_contamination_refused_before_review(core, malformed):
    with pytest.raises(MemoryRefused):
        core.propose(core.snapshot(), malformed)
    assert not core.store.list_keys()


def test_existing_topic_order_is_preserved(core):
    body = "## Voice\nBrief.\n## Format\nBullets."
    core.edit_override("style.md", body, confirm=lambda *_: True)
    snapshot = core.snapshot()
    for replacement in ("## Format\nBullets.", "## Format\nBullets.\n## Voice\nBrief."):
        with pytest.raises(MemoryRefused, match="TOPIC_INVALID"):
            core.propose(snapshot, document(style=replacement))
    proposal = core.propose(snapshot, document(style=body.replace("Brief.", "Conversational.")))
    assert core.apply(proposal, confirm=lambda _: True)
    assert core.tail()["style.md"].endswith("## Format\nBullets.")
