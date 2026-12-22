# SPDX-License-Identifier: Apache-2.0
"""Focused security & contract tests for encrypted Blobs, Personal Wiki supersession, and PKM CAS."""

from __future__ import annotations

import pytest

from hussh_memory_core.custody import CustodyRefused, OwnerKeyCustody
from hussh_memory_core.memory import (
    AdditiveOnlyReviewSink,
    EncryptedBlobStore,
    EncryptedDeletionFenceStore,
    EncryptedPkmStore,
    EncryptedWikiLibrary,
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

    applied_sup: list[tuple[str, str]] = []
    applied_fgt: list[str] = []
    applied_rem: list[str] = []
    full_res = apply_transactional_memory_review(
        sink=full_sink,
        policy=MemoryReviewPolicy(may_retire=True, authority="binding_scope"),
        through_seq=21,
        records_count=4,
        on_supersede=lambda oid, txt: applied_sup.append((oid, txt)),
        on_forget=applied_fgt.append,
        on_remember=applied_rem.append,
    )
    assert full_res.outcome == "applied"
    assert full_res.checkpoint_seq == 21
    assert full_res.written == 2
    assert applied_sup == [("mem_city", "Owner moved to Mumbai.")]
    assert applied_fgt == ["mem_old"]
    assert applied_rem == ["Owner works on local models."]
