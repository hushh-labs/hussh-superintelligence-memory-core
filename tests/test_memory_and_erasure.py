# SPDX-License-Identifier: Apache-2.0
"""Focused security & contract tests for encrypted Blobs, Personal Wiki supersession, and PKM CAS."""

from __future__ import annotations

import pytest

from hussh_memory_core.custody import CustodyRefused, OwnerKeyCustody
from hussh_memory_core.memory import (
    EncryptedBlobStore,
    EncryptedPkmStore,
    EncryptedWikiLibrary,
    InMemoryCasStore,
    MemoryRefused,
    WikiSourceRef,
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
