# SPDX-License-Identifier: Apache-2.0
"""Adversarial hardening tests: raw-blob redaction, durable tombstones, reclassification, keyring, and offline/desktop profiles."""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path

import pytest

from hussh_memory_core import (
    AirGapNetworkGuard,
    CustodyRefused,
    DeterministicCiDoubleModel,
    FileSystemCasStore,
    InMemoryCasStore,
    KeywordBaselineRetriever,
    MemoryRefused,
    OfflineNetworkBlocked,
    OwnerKeyCustody,
    PersonalIntelligenceNode,
    RecencyPriorityDigestRanker,
    RetrievalBenchmarkCase,
    WikiSourceRef,
    evaluate_retriever_baseline,
    run_completely_offline_profile,
    run_desktop_local_model_profile,
    run_dual_runtime_profiles,
)
from hussh_memory_core.cli import main as cli_main
from hussh_memory_core.memory import EncryptedBlobStore, EncryptedWikiLibrary, mint_prefixed_id

SYNTH_KEY = "AI" + "za" + "fake0" * 7
SYNTH_CARD = "4111 1111 1111 1111"
SYNTH_HANDLE = "one_secret_" + "ref:" + "fake0000" * 4


def _src(seed: str, observed_at: str = "2026-12-20T10:00:00+00:00") -> WikiSourceRef:
    return WikiSourceRef(
        source_id=mint_prefixed_id("wsr", seed.encode("utf-8")),
        kind="owner_direct",
        ref_id=seed,
        observed_at=observed_at,
    )


def test_raw_blob_recall_redacts_secrets_rows_and_blocks_oracle_queries() -> None:
    custody = OwnerKeyCustody(owner_id="owner_redaction")
    store = InMemoryCasStore()
    blobs = EncryptedBlobStore(custody=custody, store=store)
    wiki = EncryptedWikiLibrary(custody=custody, store=store, blob_store=blobs)

    blobs.put_blob(
        origin="connector:mail_gateway",
        filename="statement.csv",
        payload=(f"merchant,note,card,api_key\nSolaris Cafe,Morning receipt,{SYNTH_CARD},{SYNTH_KEY}\n"),
        media_type="text/csv",
        observed_at="2026-12-20T10:00:00+00:00",
    )
    blobs.put_blob(
        origin="files",
        filename="vault_export.txt",
        payload=f"Handle {SYNTH_HANDLE} stays private.",
        media_type="text/plain",
        tags=("sensitive_blob",),
        observed_at="2026-12-20T10:05:00+00:00",
    )

    hits = wiki.recall("Solaris Cafe")
    assert len(hits) == 1
    assert hits[0]["kind"] == "blob_object"
    serialized = json.dumps(hits[0])
    assert SYNTH_KEY not in serialized
    assert SYNTH_CARD not in serialized
    assert "[REDACTED_SECRET]" in hits[0]["excerpt"]
    assert hits[0]["redacted_secret_spans"] >= 2
    assert hits[0]["structured_rows"][0]["card"] == "[REDACTED_SECRET]"
    assert hits[0]["structured_rows"][0]["api_key"] == "[REDACTED_SECRET]"

    # Secret-oracle probing and `sensitive_blob` recall must both return zero matches.
    assert wiki.recall(SYNTH_KEY) == []
    assert wiki.recall("4111") == []
    assert wiki.recall("Handle") == []

    marker = "[REDACTED_SECRET]"
    hidden = "cobalt" + str(2345)
    handle = "HFG:" + "a" * 10 + "." + "z" * 24
    pem = "-----BEGIN " + "PRIVATE KEY-----"
    for name, payload in (
        ("ledger.tsv", f"note\taccess_token\nOrchard\t{hidden}"),
        ("ledger.csv", f"note,password\nOrchard,{hidden} suffix"),
        ("ledger.json", json.dumps([{"note": "Orchard"}] * 10 + [{"Password": hidden, "pin": 7654}])),
        (f"{handle}.txt", f'Orchard "password": "{hidden}" {handle} {pem}\n{hidden}'),
    ):
        blobs.put_blob(origin="files", filename=name, payload=payload)
    results = wiki.recall("Orchard")
    assert len(results) == 4
    for hit in results:
        assert marker in hit["excerpt"]
        assert all(value not in json.dumps(hit) for value in (hidden, "suffix", "7654", handle))
        assert len(hit["structured_rows"]) <= 10
    for query in (hidden, "7654", "z" * 24, marker, "REDACTED_SECRET"):
        assert wiki.recall(query) == []
    blobs.put_blob(origin="files", filename="sample.json", payload=json.dumps({"password": "changeme"}))
    assert "changeme" in wiki.recall("changeme")[0]["excerpt"]
    blobs.put_blob(
        origin="files",
        filename="table",
        media_type="text/tab-separated-values; charset=utf-8",
        payload=f"note\tpwd\nApricot\t{hidden}",
    )
    apricot = wiki.recall("Apricot")[0]
    assert apricot["redacted_secret_spans"] and hidden not in json.dumps(apricot)

    page, claim, _ = wiki.upsert_claim(
        folder="notes",
        title="Archive",
        topic_key="inventory",
        statement="Keep receipts.",
        sources=(_src("old"),),
    )
    legacy = claim.model_copy(update={"statement": f"Keep receipts. {handle}", "structured_value": {"pwd": hidden}})
    wiki._save_head(page.model_copy(update={"title": f"Archive {handle}", "claims": (legacy,)}))
    assert wiki.recall(hidden) == [] and wiki.recall("z" * 24) == []
    recalled = wiki.recall("Archive")[0]
    assert marker in recalled["statement"] and recalled["structured_value"]["pwd"] == marker
    assert marker in wiki.hot_digest() and handle not in wiki.hot_digest()


def test_durable_blob_and_pkm_tombstones_survive_restart_and_block_stale_snapshot_resurrection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    owner_id = "owner_durable_erasure"
    master_key = OwnerKeyCustody.deterministic_for_tests(owner_id, passphrase="erasure-seed").master_key
    model = DeterministicCiDoubleModel()

    node = PersonalIntelligenceNode.open_in_cas(
        owner_id=owner_id,
        master_key=master_key,
        store=FileSystemCasStore(tmp_path),
        model=model,
    )
    erased_blob = node.blobs.put_blob(
        origin="files",
        filename="old_passport.txt",
        payload="Temporary scan of passport renewal receipt.",
        media_type="text/plain",
    )
    live_blob = node.blobs.put_blob(
        origin="files",
        filename="hiking_list.txt",
        payload="Pack headlamp and water filter.",
        media_type="text/plain",
    )
    node.pkm.put_document(
        domain="career",
        item_path="employment.old_offer",
        value="Legacy offer memo",
        source_refs=(_src("pkm-old"),),
    )
    node.pkm.put_document(
        domain="prefs",
        item_path="travel.seat",
        value="window",
        source_refs=(_src("pkm-live"),),
    )

    # Capture a Tuesday keyring snapshot and raw ciphertexts BEFORE erasure.
    pre_erasure_snapshot = node.custody.export_keyring_snapshot()
    blob_path = f"blobs/{erased_blob.blob_id}.hce"
    pkm_path = "pkm/career/employment.old_offer.hce"
    retained_blob_ct = node.store.raw_bytes_for_audit(blob_path)
    retained_pkm_ct = node.store.raw_bytes_for_audit(pkm_path)
    assert retained_blob_ct is not None and retained_pkm_ct is not None

    # Erase both items.
    other = EncryptedBlobStore(
        custody=OwnerKeyCustody.open_or_create_in_cas(owner_id=owner_id, master_key=master_key, store=node.store),
        store=node.store,
    )
    with monkeypatch.context() as m:
        m.setattr(node.store, "put_if_generation", lambda *args: None)
        with pytest.raises(MemoryRefused, match="BLOB_TOMBSTONE_CONFLICT"):
            node.blobs.forget_blob(erased_blob.blob_id)
    assert node.blobs.get_blob(erased_blob.blob_id).descriptor == erased_blob
    blob_tb = node.blobs.forget_blob(erased_blob.blob_id)
    assert blob_tb.target_kind == "blob"
    _, absent = node.store.get_with_generation(blob_path)
    assert node.store.put_if_generation(blob_path, retained_blob_ct, absent) is not None
    with pytest.raises(MemoryRefused, match="BLOB_TOMBSTONED"):
        other.get_blob(erased_blob.blob_id)
    assert erased_blob not in other.list_blobs()
    with pytest.raises(MemoryRefused, match="BLOB_TOMBSTONED"):
        other.put_blob(
            origin="files", filename=erased_blob.filename, payload="Temporary scan of passport renewal receipt."
        )
    assert other.forget_blob(erased_blob.blob_id) == blob_tb
    assert node.pkm.forget_document("career", "employment.old_offer") == 1
    assert node.blobs.is_tombstoned(erased_blob.blob_id)
    assert node.pkm.is_tombstoned("career", "employment.old_offer")

    # Cold reopen strictly from disk + master_key: both tombstones survive and all objects stay HCE1.
    reopened = PersonalIntelligenceNode.open_in_cas(
        owner_id=owner_id,
        master_key=master_key,
        store=FileSystemCasStore(tmp_path),
        model=model,
    )
    assert reopened.blobs.is_tombstoned(erased_blob.blob_id)
    assert reopened.pkm.is_tombstoned("career", "employment.old_offer")
    assert len(reopened.blobs.tombstones()) == 1
    assert len(reopened.pkm.tombstones()) == 1
    assert reopened.blobs.get_blob(live_blob.blob_id).text == "Pack headlamp and water filter."
    assert reopened.pkm.get_document_optional("prefs", "travel.seat") is not None
    assert reopened.maintenance.run_maintenance_lint().healthy

    # Stale Tuesday snapshot replay against CAS store must block resurrection while keeping live keys open.
    stale_custody = OwnerKeyCustody.restore_keyring_snapshot(master_key, pre_erasure_snapshot)
    node_from_stale = PersonalIntelligenceNode(
        owner_id=owner_id,
        model=model,
        custody=stale_custody,
        store=FileSystemCasStore(tmp_path),
    )
    with pytest.raises(CustodyRefused) as blob_exc:
        node_from_stale.custody.open(
            namespace="blobs",
            item_id=erased_blob.blob_id,
            object_path=blob_path,
            blob=retained_blob_ct,
        )
    assert blob_exc.value.code == "CUSTODY_KEY_ERASED"

    with pytest.raises(CustodyRefused) as pkm_exc:
        node_from_stale.custody.open(
            namespace="pkm",
            item_id="pkm:career:employment.old_offer",
            object_path=pkm_path,
            blob=retained_pkm_ct,
        )
    assert pkm_exc.value.code == "CUSTODY_KEY_ERASED"

    # Negative control: live un-erased items remain readable.
    assert node_from_stale.blobs.get_blob(live_blob.blob_id).text == "Pack headlamp and water filter."
    assert node_from_stale.pkm.get_document_optional("prefs", "travel.seat").value == "window"  # type: ignore[union-attr]

    page, _, _ = reopened.wiki.upsert_claim(
        folder="notes",
        title="Draft",
        topic_key="draft",
        statement="Bring a map.",
        sources=(_src("map"),),
    )
    peer = PersonalIntelligenceNode.open_in_cas(owner_id=owner_id, master_key=master_key, store=node.store, model=model)
    assert peer.wiki.get_page(page.page_id) == page
    head = f"wiki/heads/{page.page_id}.hce"
    delete = node.store.delete

    def interrupted(path: str) -> bool:
        if path == head:
            raise OSError("interrupted")
        return delete(path)

    with monkeypatch.context() as m:
        m.setattr(reopened.store, "delete", interrupted)
        with pytest.raises(OSError, match="interrupted"):
            reopened.wiki.forget_page(page.page_id)
    assert node.store.raw_bytes_for_audit(head) is not None
    assert peer.wiki.get_page_optional(page.page_id) is None
    assert peer.blobs.is_tombstoned(page.compiled_blob_id)
    assert peer.wiki.forget_page(page.page_id).shredded_key_slots == 2
    assert node.store.raw_bytes_for_audit(head) is None


def test_keyring_write_ahead_rollback_and_epoch_downgrade_refusal(tmp_path: Path) -> None:
    owner_id = "owner_keyring_epoch"
    master_key = OwnerKeyCustody.deterministic_for_tests(owner_id, passphrase="epoch-seed").master_key
    cas = FileSystemCasStore(tmp_path)

    custody = OwnerKeyCustody.open_or_create_in_cas(owner_id=owner_id, master_key=master_key, store=cas)
    custody.seal(
        namespace="blobs", item_id="blb_0000000000000001", object_path="blobs/blb_0000000000000001.hce", plaintext=b"ok"
    )
    early_epoch = custody.keyring_epoch
    early_snap = custody.export_keyring_snapshot()
    other = OwnerKeyCustody.open_or_create_in_cas(owner_id=owner_id, master_key=master_key, store=cas)

    saved = custody.seal(
        namespace="blobs",
        item_id="blb_0000000000000002",
        object_path="blobs/blb_0000000000000002.hce",
        plaintext=b"ok2",
    )
    assert custody.keyring_epoch > early_epoch
    with pytest.raises(CustodyRefused) as stale_write:
        other.seal(namespace="blobs", item_id="other", object_path="other", plaintext=b"later")
    assert stale_write.value.code == "CUSTODY_KEYRING_ROLLBACK_REFUSED"
    assert other.keyring_epoch == early_epoch
    reopened = OwnerKeyCustody.open_or_create_in_cas(owner_id=owner_id, master_key=master_key, store=cas)
    assert (
        reopened.open(
            namespace="blobs", item_id="blb_0000000000000002", object_path="blobs/blb_0000000000000002.hce", blob=saved
        )
        == b"ok2"
    )

    # Attempting to overwrite the newer CAS keyring with an older-epoch snapshot fails closed.
    stale = OwnerKeyCustody.restore_keyring_snapshot(master_key, early_snap)
    with pytest.raises(CustodyRefused) as exc:
        stale.save_keyring_to_cas(cas)
    assert exc.value.code == "CUSTODY_KEYRING_ROLLBACK_REFUSED"

    # Write-ahead safety: if CAS keyring commit fails during mint, no dangling in-memory DEK remains.
    failing_cas = InMemoryCasStore()
    orig_put = failing_cas.put_if_generation

    def _fail_keyring(path: str, payload: bytes, expected: object) -> object:
        if path == "custody/keyring.hce":
            return None
        return orig_put(path, payload, expected)  # type: ignore[arg-type]

    failing_cas.put_if_generation = _fail_keyring  # type: ignore[method-assign]
    wa_custody = OwnerKeyCustody(owner_id=owner_id, master_key=master_key)
    wa_custody.bind_cas_keyring(failing_cas)
    with pytest.raises(CustodyRefused) as wa_exc:
        wa_custody.seal(
            namespace="blobs",
            item_id="blb_0000000000000003",
            object_path="blobs/blb_0000000000000003.hce",
            plaintext=b"nope",
        )
    assert wa_custody.keyring_epoch == 0
    assert wa_exc.value.code == "CUSTODY_KEYRING_CAS_CONFLICT"
    assert ("blb_0000000000000003", 0) not in wa_custody._item_deks


def test_atomic_reclassify_to_private_preserves_sibling_and_enforces_grant_pin(tmp_path: Path) -> None:
    owner_id = "owner_reclassify"
    master_key = OwnerKeyCustody.deterministic_for_tests(owner_id, passphrase="reclass-seed").master_key
    model = DeterministicCiDoubleModel()
    node = PersonalIntelligenceNode.open_in_cas(
        owner_id=owner_id,
        master_key=master_key,
        store=FileSystemCasStore(tmp_path),
        model=model,
    )

    rev1, c1, _ = node.wiki.upsert_claim(
        folder="personal",
        title="Owner Profile",
        topic_key="favorite_tea",
        statement="Owner drinks Darjeeling first flush tea.",
        sources=(_src("tea"),),
        structured_value="Darjeeling first flush tea",
        target_domain="prefs",
        target_item_path="dietary.tea",
        observed_at="2026-12-20T09:00:00+00:00",
    )
    node.pkm.project_wiki_claim(page_id=rev1.page_id, page_revision=rev1.revision, claim=c1)

    rev2, c2, _ = node.wiki.upsert_claim(
        folder="personal",
        title="Owner Profile",
        topic_key="medical_followup",
        statement="Scheduled for oncology MRI follow-up in January.",
        sources=(_src("mri"),),
        structured_value="oncology MRI follow-up in January",
        target_domain="prefs",
        target_item_path="notes.mri_followup",
        observed_at="2026-12-20T09:05:00+00:00",
    )
    node.pkm.project_wiki_claim(page_id=rev2.page_id, page_revision=rev2.revision, claim=c2)
    node.pkm.project_wiki_claim(page_id=rev2.page_id, page_revision=rev2.revision, claim=c2)
    before = node.pkm.projection_receipts()

    # Pin prefs with an active grant -> reclassification must fail closed with zero partial mutation.
    crt, _, _ = node.data_door.approve_grant(
        requester_id="verifier.tea.example",
        scopes=("prefs.dietary.restrictions",),
        purpose="Pin prefs domain",
        ttl_seconds=600,
    )
    with pytest.raises(MemoryRefused) as pinned_exc:
        node.reclassify_to_private(domain="prefs", item_path="notes.mri_followup")
    assert pinned_exc.value.code == "PKM_GRANT_PINNED"
    assert node.pkm.projection_receipts() == before
    assert "oncology" in node.wiki.hot_digest().lower()

    node.data_door.revoke_grant(crt.grant_id)
    receipt = node.reclassify_to_private(domain="prefs", item_path="notes.mri_followup")
    assert receipt.local_only is True
    assert receipt.exposure_eligibility is False
    assert receipt.owner_recallable is True
    assert c2.claim_id in receipt.retracted_claim_ids
    projections = node.pkm.projection_receipts()
    assert projections[0] == before[0]
    assert len(projections) == 3
    for target in projections[1:]:
        assert target.state == "private_candidate" and not target.exposure_eligibility
        assert target.document_revision == receipt.pkm_revision
        with pytest.raises(MemoryRefused, match="PKM_CANDIDATE_CHANGED_OR_PRIVATE"):
            node.pkm.confirm_private_candidate(target.receipt_id)

    # Reopen from disk and assert isolation + intact ordinary sibling.
    reopened = PersonalIntelligenceNode.open_in_cas(
        owner_id=owner_id,
        master_key=master_key,
        store=FileSystemCasStore(tmp_path),
        model=model,
    )
    assert "oncology" not in reopened.wiki.hot_digest().lower()
    assert reopened.wiki.recall("oncology") == []
    assert "darjeeling" in reopened.wiki.hot_digest().lower()
    sibling = reopened.pkm.get_document_optional("prefs", "dietary.tea")
    priv = reopened.pkm.get_document_optional("prefs", "notes.mri_followup")
    assert sibling is not None and sibling.exposure_eligibility is True
    assert priv is not None and priv.local_only is True and priv.exposure_eligibility is False
    owner_hits = reopened.recall_owner_facts("oncology", verify_owner=lambda uid: uid == owner_id)
    assert any("oncology" in str(h["value"]).lower() for h in owner_hits)


def test_hot_digest_recency_and_pinned_ranker_beat_alphabetical_overflow() -> None:
    custody = OwnerKeyCustody(owner_id="owner_digest_rank")
    store = InMemoryCasStore()
    blobs = EncryptedBlobStore(custody=custody, store=store)
    ranker = RecencyPriorityDigestRanker(pinned_folders=frozenset({" /Critical_Medical/ "}))
    wiki = EncryptedWikiLibrary(custody=custody, store=store, blob_store=blobs, digest_ranker=ranker)

    for idx in range(20):
        wiki.upsert_claim(
            folder=f"alpha_{idx:02d}",
            title=f"Old Log {idx:02d}",
            topic_key=f"old_item_{idx:02d}",
            statement=f"Old archive line {idx:02d}: " + ("archive text " * 35),
            sources=(_src(f"old-{idx}"),),
            observed_at=f"2026-01-{(idx % 28) + 1:02d}T00:00:00+00:00",
        )
    wiki.upsert_claim(
        folder="critical_medical/records",
        title="Pinned Emergency Info",
        topic_key="blood_type",
        statement="Blood type is O-negative.",
        sources=(_src("pinned"),),
        observed_at="2026-02-01T00:00:00+00:00",
    )
    wiki.upsert_claim(
        folder="critical_medical_archive",
        title="Latest Travel Plan",
        topic_key="upcoming_flight",
        statement="Flying to Tokyo on 2027-01-15.",
        sources=(_src("recent"),),
        observed_at="2026-12-28T20:00:00+00:00",
    )

    pages = wiki.list_pages()
    oldest = min(pages, key=lambda page: page.updated_at)
    by_id = RecencyPriorityDigestRanker(pinned_page_ids=frozenset({f" {oldest.page_id} "}))
    assert by_id.rank_pages(pages)[0] == oldest
    hot = wiki.hot_digest()
    assert len(hot) <= 8_000
    assert "O-negative" in hot
    assert "Tokyo" in hot
    assert hot.index("O-negative") < hot.index("Tokyo")

    # Pluggable Retriever benchmark scorecard verification.
    report = evaluate_retriever_baseline(
        retriever=KeywordBaselineRetriever(),
        pages=wiki.list_pages(),
        blobs=[],
        cases=(
            RetrievalBenchmarkCase(case_id="blood", query="blood type", expected_substrings=("O-negative",)),
            RetrievalBenchmarkCase(case_id="flight", query="Tokyo flight", expected_substrings=("Tokyo",)),
        ),
    )
    assert report.recall_at_k == 1.0
    assert report.mrr == 1.0
    assert report.secret_leak_count == 0


def test_air_gap_guard_and_dual_runtime_profiles_cli() -> None:
    guard = AirGapNetworkGuard()
    with guard.enforce():
        with pytest.raises(OfflineNetworkBlocked):
            urllib.request.urlopen("https://example.invalid/", timeout=1.0)
    assert len(guard.egress_attempts) == 1

    desktop = run_desktop_local_model_profile()
    assert desktop["passed"] is True
    assert all(desktop["checks"].values())

    offline = run_completely_offline_profile()
    assert offline["passed"] is True
    assert offline["network_egress_attempts"] == 0
    assert all(offline["checks"].values())

    combined = run_dual_runtime_profiles()
    assert combined["all_profiles_passed"] is True
    assert cli_main(["profiles-bench", "--profile", "both"]) == 0
