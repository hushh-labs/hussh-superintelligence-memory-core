# SPDX-License-Identifier: Apache-2.0
"""Focused security & contract tests for encrypted Blobs, Personal Wiki supersession, and PKM CAS."""

from __future__ import annotations

import sqlite3
from contextlib import closing, contextmanager

import pytest

from hussh_memory_core import DeterministicCiDoubleModel, PersonalIntelligenceNode
from hussh_memory_core.custody import CustodyRefused, OwnerKeyCustody
from hussh_memory_core.memory import (
    AdditiveOnlyReviewSink,
    EncryptedBlobStore,
    EncryptedDeletionFenceStore,
    EncryptedPkmStore,
    EncryptedWikiLibrary,
    FileSystemCasStore,
    InMemoryCasStore,
    MemoryRefused,
    MemoryReviewPolicy,
    MemoryReviewSink,
    MemoryWriteBarrier,
    WikiSourceRef,
    apply_transactional_memory_review,
    mint_prefixed_id,
)


def _make_stack() -> tuple[OwnerKeyCustody, InMemoryCasStore, EncryptedBlobStore, EncryptedWikiLibrary, EncryptedPkmStore]:
    custody = OwnerKeyCustody(owner_id="owner_test")
    cas = InMemoryCasStore()
    blobs = EncryptedBlobStore(custody=custody, store=cas)
    wiki = EncryptedWikiLibrary(custody=custody, store=cas, blob_store=blobs)
    pkm = EncryptedPkmStore(custody=custody, store=cas)
    pkm.attach_wiki_invalidation(wiki)
    return custody, cas, blobs, wiki, pkm


def test_ciphertext_at_rest_and_cryptographic_erasure_negative_control() -> None:
    custody, cas, blobs, wiki, _ = _make_stack()
    desc = blobs.put_blob(
        origin="connector:mail_inbox",
        filename="contract.csv",
        payload="employer,start_date\nNova Labs,2026-11-15\n",
        media_type="text/csv",
    )
    raw = cas.raw_bytes_for_audit(f"blobs/{desc.blob_id}.hce")
    assert raw is not None
    assert raw.startswith(b"HCE1")
    assert b"Nova Labs" not in raw

    src = WikiSourceRef(
        source_id=mint_prefixed_id("wsr", b"src-1"),
        kind="blob_object",
        ref_id=desc.blob_id,
        observed_at="2026-11-15T00:00:00+00:00",
    )
    rev, _, _ = wiki.upsert_claim(
        folder="career",
        title="Employment",
        topic_key="current_employer",
        statement="Works at Nova Labs",
        sources=(src,),
        structured_value="Nova Labs",
    )
    # Compiled Personal Wiki page lives in the exact same EncryptedBlobStore (`origin="wiki"`)
    wiki_blob = blobs.get_blob(rev.compiled_blob_id)
    assert wiki_blob.descriptor.origin == "wiki"
    assert "Nova Labs" in wiki_blob.text

    # Negative control: even if an attacker snapshots raw ciphertext before `forget_page`,
    # shredding the item's DEKs renders the captured ciphertext permanently undecryptable.
    captured_wiki_ct = cas.raw_bytes_for_audit(f"wiki/heads/{rev.page_id}.hce")
    assert captured_wiki_ct is not None
    tombstone = wiki.forget_page(rev.page_id)
    assert tombstone.shredded_key_slots >= 2
    blobs.forget_blob(desc.blob_id)
    assert cas.raw_bytes_for_audit(EncryptedDeletionFenceStore.FENCE_OBJECT_PATH) is None

    with pytest.raises(CustodyRefused) as exc_info:
        custody.open(
            namespace="wiki",
            item_id=rev.page_id,
            object_path=f"wiki/heads/{rev.page_id}.hce",
            blob=captured_wiki_ct,
        )
    assert exc_info.value.code == "CUSTODY_KEY_ERASED"


def test_supersession_retraction_and_pkm_projection_invariants() -> None:
    _, _, _, wiki, pkm = _make_stack()
    src = WikiSourceRef(
        source_id=mint_prefixed_id("wsr", b"src-career"),
        kind="owner_direct",
        ref_id="turn_1",
        observed_at="2026-09-01T00:00:00+00:00",
    )
    rev1, claim1, _ = wiki.upsert_claim(
        folder="career",
        title="Work",
        topic_key="current_employer",
        statement="Employer is OldCorp",
        sources=(src,),
        structured_value="OldCorp",
        target_domain="career",
        target_item_path="employment.current_employer",
    )
    r1 = pkm.project_wiki_claim(page_id=rev1.page_id, page_revision=rev1.revision, claim=claim1)
    assert r1.state == "materialized" and r1.exposure_eligibility is True

    # Superseding the claim marks prior claim superseded and updates PKM when re-projected
    rev2, claim2, superseded = wiki.upsert_claim(
        folder="career",
        title="Work",
        topic_key="current_employer",
        statement="Employer is Nova Labs",
        sources=(src,),
        structured_value="Nova Labs",
        target_domain="career",
        target_item_path="employment.current_employer",
    )
    assert claim1.claim_id in superseded
    # Before claim2 projects, claim1's invalidation immediately marks the old PKM doc stale (`eligible=False`)
    stale_doc = pkm.get_document_optional("career", "employment.current_employer")
    assert stale_doc is not None and stale_doc.exposure_eligibility is False

    r2 = pkm.project_wiki_claim(page_id=rev2.page_id, page_revision=rev2.revision, claim=claim2)
    assert r2.state == "materialized"
    live_doc = pkm.get_document_optional("career", "employment.current_employer")
    assert live_doc is not None and live_doc.value == "Nova Labs" and live_doc.exposure_eligibility is True

    # Regression guard (caught on live Gemma 4 12B): concise statement ("Nova Labs") with snake_case
    # `topic_key="current_employer"` must still match natural-language `recall("employer")`!
    concise_rev, concise_claim, _ = wiki.upsert_claim(
        folder="career",
        title="Work",
        topic_key="current_employer",
        statement="Nova Labs",
        sources=(src,),
        structured_value="Nova Labs",
        target_domain="career",
        target_item_path="employment.current_employer",
    )
    recalled = wiki.recall("employer")
    assert any(r.get("claim_id") == concise_claim.claim_id for r in recalled)
    pkm.project_wiki_claim(page_id=concise_rev.page_id, page_revision=concise_rev.revision, claim=concise_claim)

    # Negative controls: CAS revision mismatch & secret credential rejection
    with pytest.raises(MemoryRefused) as cas_err:
        pkm.put_document(
            domain="career",
            item_path="employment.current_employer",
            value="WrongRevCorp",
            source_refs=(src,),
            expected_revision=999,
        )
    assert cas_err.value.code == "PKM_CAS_REVISION_MISMATCH"

    with pytest.raises(MemoryRefused) as sec_err:
        wiki.upsert_claim(
            folder="career",
            title="Work",
            topic_key="api_secret",
            statement="My token is sk-proj1234567890abcdefghijklmno",
            sources=(src,),
        )
    assert sec_err.value.code == "WIKI_SECRET_REJECTED"


def test_ryow_barrier_and_durable_deletion_fence_hydration() -> None:
    custody, cas, _, _, _ = _make_stack()
    barrier = MemoryWriteBarrier()
    applied: list[str] = []
    barrier.schedule_pending(lambda: applied.append("turn_1_save"))
    assert barrier.has_pending_writes is True
    assert barrier.committed_seq == 0
    assert barrier.await_settled() == 1
    assert barrier.has_pending_writes is False
    assert applied == ["turn_1_save"]

    fence_store = EncryptedDeletionFenceStore(custody=custody, store=cas)
    fence = fence_store.record_transition(
        previous_markdown="<!-- PAGE: memory -->\n# memory.md\n- Favourite flower: marigold\n- City: Bengaluru\n",
        next_markdown="<!-- PAGE: memory -->\n# memory.md\n- City: Bengaluru\n",
    )
    assert fence.epoch == 1
    assert fence.matches_text("Owner's favourite flower is marigold.")
    assert not fence.matches_text("Owner lives in Bengaluru.")

    # Raw encrypted CAS object contains zero plaintext removed words and starts with HCE1
    raw_fence = cas.raw_bytes_for_audit(EncryptedDeletionFenceStore.FENCE_OBJECT_PATH)
    assert raw_fence is not None
    assert raw_fence.startswith(b"HCE1")
    assert b"marigold" not in raw_fence

    # Simulate pod restart: clear in-memory cache and re-hydrate from encrypted CAS
    fence_store.clear_cache()
    hydrated = fence_store.hydrate()
    assert hydrated.epoch == 1
    assert hydrated.filter_recalled_statements(
        ["Owner's favourite flower is marigold.", "Owner lives in Bengaluru."]
    ) == ["Owner lives in Bengaluru."]

    # Explicit owner re-addition prunes the prior deletion fence entry
    readded = fence_store.record_transition(
        previous_markdown="<!-- PAGE: memory -->\n# memory.md\n- City: Bengaluru\n",
        next_markdown="<!-- PAGE: memory -->\n# memory.md\n- Favourite flower: marigold\n- City: Bengaluru\n",
    )
    assert not readded.matches_text("Owner's favourite flower is marigold.")


def test_transactional_memory_review_additive_only_retire_or_abort() -> None:
    # 1. Narrowed caller (`may_retire=False`): well-formed supersede/forget aborts entire pass & holds checkpoint
    narrowed = AdditiveOnlyReviewSink(known_ids=frozenset({"mem_city"}))
    assert narrowed.remember("Owner enjoys morning runs.")["status"] == "queued"
    assert narrowed.propose_pkm_fact("travel", "Prefers aisle seats.")["status"] == "proposed"
    sup_res = narrowed.supersede("mem_city", "Owner moved to Mumbai.")
    assert sup_res == {"status": "refused", "reason": "supersede_not_permitted"}
    fgt_res = narrowed.forget("mem_city")
    assert fgt_res == {"status": "refused", "reason": "forget_not_permitted"}
    assert narrowed.counts()["authority_refused"] == 2
    assert narrowed.supersedes == []
    assert narrowed.forgets == []

    writes: list[str] = []
    aborted = apply_transactional_memory_review(
        sink=narrowed,
        policy=MemoryReviewPolicy(may_retire=False, authority="binding_narrowed"),
        through_seq=19,
        records_count=3,
        on_remember=writes.append,
    )
    assert aborted.outcome == "refused_authority"
    assert aborted.checkpoint_seq is None
    assert aborted.written == 0
    assert aborted.pkm_proposals == ()
    assert writes == []

    # 2. Malformed retirement (unknown id / empty fact) stays a shape refusal and does NOT trigger authority abort
    shape_only = AdditiveOnlyReviewSink(known_ids=frozenset({"mem_city"}))
    assert shape_only.remember("Owner likes filter coffee.")["status"] == "queued"
    assert shape_only.forget("mem_missing") == {"status": "refused", "reason": "unknown_memory_id"}
    assert shape_only.supersede("mem_city", "   ") == {"status": "refused", "reason": "empty_fact"}
    assert shape_only.counts()["authority_refused"] == 0

    kept: list[str] = []
    applied_ok = apply_transactional_memory_review(
        sink=shape_only,
        policy=MemoryReviewPolicy(may_retire=False, authority="binding_narrowed"),
        through_seq=20,
        records_count=2,
        on_remember=kept.append,
    )
    assert applied_ok.outcome == "applied"
    assert applied_ok.checkpoint_seq == 20
    assert applied_ok.written == 1
    assert kept == ["Owner likes filter coffee."]

    # 3. Authorized caller (`may_retire=True`) applies supersedes, forgets, and remembers transactionally
    full_sink = MemoryReviewSink(known_ids=frozenset({"mem_city", "mem_old"}))
    assert full_sink.supersede("mem_city", "Owner moved to Mumbai.")["status"] == "queued"
    assert full_sink.forget("mem_old")["status"] == "queued"
    assert full_sink.remember("Owner works on local models.")["status"] == "queued"

    staged = []
    committed = []

    @contextmanager
    def transaction():
        yield
        committed.extend(staged)

    full_res = apply_transactional_memory_review(
        sink=full_sink,
        policy=MemoryReviewPolicy(may_retire=True, authority="binding_scope"),
        through_seq=21,
        records_count=4,
        transaction=transaction(),
        on_supersede=lambda oid, txt: staged.append(("supersede", oid, txt)),
        on_forget=lambda oid: staged.append(("forget", oid)),
        on_remember=lambda txt: staged.append(("remember", txt)),
    )
    assert full_res.outcome == "applied"
    assert full_res.checkpoint_seq == 21
    assert full_res.written == 2
    assert committed == [
        ("supersede", "mem_city", "Owner moved to Mumbai."),
        ("forget", "mem_old"),
        ("remember", "Owner works on local models."),
    ]


@pytest.mark.parametrize(("removed", "recalled", "other"), [
    ("पेय: चाय", "चाय", "पेय: दूध"),
    ("ফল: আম", "আম", "ফল: কলা"),
    ("రంగు: నీలం", "నీలం", "రంగు: ఎరుపు"),
    ("Café: Málaga", "Ma\u0301laga", "Café: Lisbon"),
    ("City: Bengaluru", "BENGALURU", "City: Mumbai"),
])
def test_forgotten_values_survive_restart(tmp_path, removed, recalled, other) -> None:
    node = PersonalIntelligenceNode(
        owner_id="owner_test", model=DeterministicCiDoubleModel(), store=FileSystemCasStore(tmp_path)
    )
    node.record_chat_memory_transition(previous_markdown=f"- {removed}", next_markdown="")
    restored = OwnerKeyCustody.restore_keyring_snapshot(
        node.custody.master_key, node.custody.export_keyring_snapshot()
    )
    reopened = PersonalIntelligenceNode(
        owner_id="owner_test", model=DeterministicCiDoubleModel(),
        custody=restored, store=FileSystemCasStore(tmp_path),
    )
    assert reopened.filter_chat_memory_recall([recalled, other]) == [other]
    reopened.record_chat_memory_transition(previous_markdown="", next_markdown=f"- {removed}")
    assert reopened.filter_chat_memory_recall([recalled]) == [recalled]


@pytest.mark.parametrize(("removed", "restated", "other"), [
    ("मुझे चाय पसंद है", "चाय मेरा पसंदीदा पेय है।", "मुझे क्रिकेट पसंद है"),
    ("मेरी बहन पुणे में रहती है", "मेरी बहन का घर पुणे में है।", "मेरा भाई दिल्ली में रहता है"),
    ("আমি চা পছন্দ করি", "চা আমার পছন্দ।", "আমি ক্রিকেট পছন্দ করি"),
    ("నాకు టీ అంటే ఇష్టం", "టీ నాకు ఇష్టం.", "నాకు క్రికెట్ అంటే ఇష్టం"),
    ("मेरा पसंदीदा पेय: चाय", "चाय", "मेरा पसंदीदा पेय: दूध"),
    ("আমার প্রিয় ফল: আম", "আম", "আমার প্রিয় ফল: কলা"),
    ("నాకు ఇష్టమైన రంగు: నీలం", "నీలం", "నాకు ఇష్టమైన రంగు: ఎరుపు"),
    ("Weekend science fiction reading list: Dune", "Dune", "Weekend science fiction reading list: Foundation"),
    ("Weekend hiking group Pune", "Pune weekend hiking group", "Weekend hiking group Mumbai"),
    ("Weekend hiking group meets Pune", "Pune weekend hiking group", "Weekend hiking trail Mumbai"),
])
def test_fence_keeps_unrelated_facts_in_the_same_template(removed, restated, other) -> None:
    node = PersonalIntelligenceNode(owner_id="owner_test", model=DeterministicCiDoubleModel())
    node.record_chat_memory_transition(previous_markdown=removed, next_markdown=None)
    assert node.filter_chat_memory_recall([removed, restated, other]) == [other]


@pytest.mark.parametrize(("before", "after", "unrelated"), [
    (
        "Works at Hussh as a senior platform engineer",
        "Works at Hussh as a platform engineer",
        "My senior dog is called Bruno",
    ),
    ("Enjoys long evening walks", "Enjoys evening walks", "Long term goal: buy a house"),
])
def test_plain_line_edit_keeps_unrelated_memories(before, after, unrelated) -> None:
    node = PersonalIntelligenceNode(owner_id="owner_test", model=DeterministicCiDoubleModel())
    node.record_chat_memory_transition(previous_markdown=before, next_markdown=after)
    assert node.filter_chat_memory_recall([unrelated, after]) == [unrelated, after]


def test_fence_tracks_value_replaced_under_a_long_shared_label() -> None:
    node = PersonalIntelligenceNode(owner_id="owner_test", model=DeterministicCiDoubleModel())
    before = "Weekend reading list: Dune"
    after = "Weekend reading list: Foundation"
    node.record_chat_memory_transition(previous_markdown=before, next_markdown=after)
    assert node.filter_chat_memory_recall([before, "Dune", after]) == [after]


def test_deletion_fence_rejects_stale_transition(monkeypatch) -> None:
    custody, cas, *_ = _make_stack()
    first = EncryptedDeletionFenceStore(custody=custody, store=cas)
    second = EncryptedDeletionFenceStore(custody=custody, store=cas)
    assert first.hydrate().epoch == 0  # Warm the losing writer’s cache.
    read = cas.get_with_generation

    def interleaved_read(path):
        snapshot = read(path)
        monkeypatch.setattr(cas, "get_with_generation", read)
        second.record_transition(previous_markdown="City: Bengaluru", next_markdown=None)
        return snapshot

    monkeypatch.setattr(cas, "get_with_generation", interleaved_read)
    with pytest.raises(MemoryRefused, match="MEMORY_FENCE_CAS_CONFLICT"):
        first.record_transition(previous_markdown="Flower: Marigold", next_markdown=None)
    assert first.hydrate().matches_text("Bengaluru")
    retried = first.record_transition(previous_markdown="Flower: Marigold", next_markdown=None)
    assert retried.matches_text("Bengaluru") and retried.matches_text("Marigold")


def test_fence_evicts_oldest_fingerprint_even_in_one_transition() -> None:
    custody, cas, *_ = _make_stack()
    store = EncryptedDeletionFenceStore(custody=custody, store=cas)
    store.record_transition(
        previous_markdown="\n".join(f"- City: value{i}" for i in range(129)),
        next_markdown=None,
    )
    fence = store.hydrate(force=True)
    assert len(fence.entries) == 128
    assert not fence.matches_text("value0")
    assert fence.matches_text("value1") and fence.matches_text("value128")


def test_queued_public_transition_settles_once_and_later_reads_succeed() -> None:
    node = PersonalIntelligenceNode(owner_id="owner_test", model=DeterministicCiDoubleModel())
    barrier = node.write_barrier
    barrier.schedule_pending(lambda: node.record_chat_memory_transition(
        previous_markdown="City: Bengaluru", next_markdown=None,
    ))
    assert barrier.await_settled() == 1
    assert not barrier.has_pending_writes
    assert node.deletion_fence.hydrate(force=True).epoch == 1
    assert node.filter_chat_memory_recall(["Bengaluru", "Mumbai"]) == ["Mumbai"]
    node.record_chat_memory_transition(previous_markdown="", next_markdown="City: Bengaluru")
    assert barrier.committed_seq == 2
    assert node.filter_chat_memory_recall(["Bengaluru"]) == ["Bengaluru"]


def test_pending_callback_cannot_read_a_partially_settled_queue() -> None:
    node = PersonalIntelligenceNode(owner_id="owner_test", model=DeterministicCiDoubleModel())
    barrier = node.write_barrier

    def pending():
        assert barrier.await_settled() == 0
        with pytest.raises(MemoryRefused, match="MEMORY_WRITE_IN_PROGRESS"):
            node.filter_chat_memory_recall(["Bengaluru"])

    barrier.schedule_pending(pending)
    assert barrier.await_settled() == 1


def test_failed_write_remains_pending_and_blocks_later_writes() -> None:
    barrier = MemoryWriteBarrier()
    calls = []

    def flaky():
        calls.append("retry")
        if calls.count("retry") == 1:
            raise OSError("commit failed")

    barrier.schedule_pending(lambda: calls.append("first"))
    barrier.schedule_pending(flaky)
    barrier.schedule_pending(lambda: calls.append("last"))
    with pytest.raises(OSError, match="commit failed"):
        barrier.await_settled()
    assert barrier.has_pending_writes and barrier.committed_seq == 1
    assert calls == ["first", "retry"]
    assert barrier.await_settled() == 3
    assert calls == ["first", "retry", "retry", "last"]
    assert not barrier.has_pending_writes


def test_review_rolls_back_on_late_callback_failure() -> None:
    sink = MemoryReviewSink(known_ids=frozenset({"city", "old"}))
    sink.supersede("city", "Mumbai")
    sink.forget("old")
    sink.remember("Marigold")
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE facts (id TEXT PRIMARY KEY, fact TEXT)")
        db.executemany("INSERT INTO facts VALUES (?, ?)", [("city", "Bengaluru"), ("old", "Coffee")])
        db.commit()

        def fail(text):
            assert db.execute("SELECT fact FROM facts").fetchall() == [("Mumbai",)]
            raise OSError("cannot remember")

        def apply(remember, transaction):
            return apply_transactional_memory_review(
                sink=sink, policy=MemoryReviewPolicy(may_retire=True), through_seq=5, records_count=3,
                transaction=transaction, on_remember=remember,
                on_supersede=lambda key, text: db.execute("UPDATE facts SET fact=? WHERE id=?", (text, key)),
                on_forget=lambda key: db.execute("DELETE FROM facts WHERE id=?", (key,)),
            )

        with pytest.raises(MemoryRefused, match="MEMORY_REVIEW_TRANSACTION_REQUIRED"):
            apply(fail, None)
        with pytest.raises(OSError, match="cannot remember"):
            apply(fail, db)
        assert db.execute("SELECT * FROM facts ORDER BY id").fetchall() == [
            ("city", "Bengaluru"), ("old", "Coffee")
        ]
        result = apply(lambda text: db.execute("INSERT INTO facts VALUES ('flower', ?)", (text,)), db)
        assert result.checkpoint_seq == 5
        assert db.execute("SELECT * FROM facts ORDER BY id").fetchall() == [
            ("city", "Mumbai"), ("flower", "Marigold")
        ]


def test_review_requires_all_handlers_before_first_write() -> None:
    sink = MemoryReviewSink(known_ids=frozenset({"city"}))
    sink.forget("city")
    sink.remember("Bengaluru")
    writes = []
    with pytest.raises(MemoryRefused, match="MEMORY_REVIEW_HANDLER_REQUIRED"):
        apply_transactional_memory_review(
            sink=sink, policy=MemoryReviewPolicy(may_retire=True),
            through_seq=8, records_count=2, on_forget=writes.append,
        )
    assert not writes


def test_chat_recall_waits_for_deletion_and_never_returns_unsettled_facts() -> None:
    node = PersonalIntelligenceNode(owner_id="owner_test", model=DeterministicCiDoubleModel())
    assert node.filter_chat_memory_recall(["Bengaluru"]) == ["Bengaluru"]
    attempts = 0

    def deferred_forget():
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise OSError("store unavailable")
        node.record_chat_memory_transition(previous_markdown="- City: Bengaluru", next_markdown=None)

    node.write_barrier.schedule_pending(deferred_forget)
    with pytest.raises(OSError, match="store unavailable"):
        node.filter_chat_memory_recall(["Bengaluru"])
    assert node.write_barrier.has_pending_writes and node.write_barrier.committed_seq == 0
    assert node.filter_chat_memory_recall(["Bengaluru", "Mumbai"]) == ["Mumbai"]
    assert node.write_barrier.committed_seq == 1
