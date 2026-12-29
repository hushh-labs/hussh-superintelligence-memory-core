# SPDX-License-Identifier: Apache-2.0
"""Regression coverage for owner review, erasure and scoped memory delivery."""

import json
from io import BytesIO

import pytest

from hussh_memory_core.cli import main
from hussh_memory_core.custody import CustodyRefused, OwnerKeyCustody
from hussh_memory_core.harness import conformance
from hussh_memory_core.memory import (
    FileSystemCasStore,
    MemoryRefused,
    NON_EXTERNALIZABLE_DOMAINS,
    WikiSourceRef,
    mint_prefixed_id,
)
from hussh_memory_core.pchp import PchpRefused
from hussh_memory_core.pchp.scope_registry import HostWriter, MEMORY_WRITER
from hussh_memory_core.runtime import DeterministicCiDoubleModel, PersonalIntelligenceNode
from hussh_memory_core.runtime.local_model import LmStudioLoopbackModel, LocalModelRefused


SCOPE = "story.career.current_employer"
OTHER = "story.career.start_date"
PATH = "employment.current_employer"
MESSAGE = "I am vegetarian."


def node(**kwargs):
    return PersonalIntelligenceNode(owner_id="example", model=DeterministicCiDoubleModel(), **kwargs)


def source():
    return WikiSourceRef(
        source_id=mint_prefixed_id("wsr", b"fixture"),
        kind="owner_direct",
        ref_id="example",
        observed_at="2026-12-22T10:00:00+00:00",
    )


def claim(n, value="Example", src=None):
    page, c, _ = n.wiki.upsert_claim(
        folder="career",
        title="Work",
        topic_key="current_employer",
        statement=value,
        sources=[src or source()],
        target_domain="career",
        target_item_path=PATH,
    )
    return dict(page_id=page.page_id, page_revision=page.revision, claim=c)


def grant(n):
    return n.data_door.approve_grant(requester_id="example", scopes=(SCOPE, OTHER), purpose="test")


def write(n, **changes):
    fields = dict(domain="career", item_path=PATH, source_refs=[source()], value="Example")
    return n.pkm.put_document(**(fields | changes))


def test_pending_before_approval_and_private_sources():
    n = node()
    msg = MESSAGE + "\nMy base salary is 240000 USD per year."
    result = n.process_memory_message(message=msg)
    assert len(result.outcomes) == 2
    assert all(o.pending_confirmation and not o.committed and not o.wiki_claim_id for o in result.outcomes)
    assert not n.wiki.list_pages() and not n.pkm.list_documents()
    assert not n.wiki.recall("salary", include_historical=True)
    assert n.blobs.list_blobs()  # encrypted provenance is independent of final commit
    result = n.process_memory_message(message=msg, confirm=lambda p: p.local_only_sensitive)
    assert result.outcomes[0].pending_confirmation and result.outcomes[1].committed
    (doc,) = n.pkm.list_documents()
    assert doc.local_only and not doc.exposure_eligibility and doc.writer_authority == "memory_agent"
    assert not n.wiki.list_pages() and not n.wiki.hot_digest()


def test_sticky_approval_stale_receipt_and_owner_promotion():
    n = node()
    first = claim(n)
    a = n.pkm.project_wiki_claim(**first, active_recipient_count=1)
    b = n.pkm.project_wiki_claim(**first, active_recipient_count=1)
    c = n.pkm.project_wiki_claim(**claim(n, "Updated"))
    assert all(r.state == "private_candidate" and not r.exposure_eligibility for r in (a, b, c))
    for old in (a, b):
        with pytest.raises(MemoryRefused):
            n.pkm.confirm_private_candidate(old.receipt_id)
    assert n.pkm.confirm_private_candidate(c.receipt_id).exposure_eligibility
    assert n.pkm.get_document_optional("career", PATH).exposure_eligibility
    with pytest.raises(MemoryRefused):
        n.pkm.confirm_private_candidate(c.receipt_id)
    d = n.pkm.project_wiki_claim(**claim(n, "Changed again"), active_recipient_count=1)
    assert not d.exposure_eligibility
    assert not write(n, value="New").exposure_eligibility


def reopen(n, path):
    restored = OwnerKeyCustody.restore_keyring_snapshot(
        n.custody.master_key, n.custody.export_keyring_snapshot()
    )
    return node(custody=restored, store=FileSystemCasStore(path))


def snapshot(n):
    return {k: n.store.get_with_generation(k) for k in n.store.list_keys()}


def test_reopen_forget_and_repeat(tmp_path):
    n = node(store=FileSystemCasStore(tmp_path))
    c = claim(n)
    n.pkm.project_wiki_claim(**c)
    n = reopen(n, tmp_path)
    ids = dict(page_id=c["page_id"], claim_id=c["claim"].claim_id)
    assert n.maintenance.propagate_forget(**ids).outcomes == ("tombstoned_claim", "stale_pkm_projection")
    doc = n.pkm.get_document_optional("career", PATH)
    assert doc.projection_state == "stale" and not doc.exposure_eligibility
    (marker,) = n.wiki.tombstones()
    n = reopen(n, tmp_path)
    before = snapshot(n)
    with pytest.raises(MemoryRefused, match="WIKI_PROJECTION_INELIGIBLE"):
        n.pkm.project_wiki_claim(**c)
    assert n.wiki.retract_claim(**ids) == marker
    assert n.maintenance.propagate_forget(**ids).outcomes == ("not_found",)
    assert before == snapshot(n)
    assert n.wiki.tombstones() == [marker]
    assert not n.wiki.recall("Example", include_historical=True)
    assert all(v[0].startswith(b"HCE1") for v in before.values())
    page_marker = n.wiki.forget_page(c["page_id"])
    n = reopen(n, tmp_path)
    assert page_marker in n.wiki.tombstones()
    assert n.wiki.forget_page(c["page_id"]) == page_marker
    assert n.maintenance.propagate_forget(**ids).outcomes == ("not_found",)


def test_preflight_shared_source_and_missing_targets():
    n = node()
    b = n.blobs.put_blob(origin="files", filename="test.txt", payload="Example")
    src = source().model_copy(update={"kind": "blob_object", "ref_id": b.blob_id})
    c = claim(n, src=src)
    n.pkm.project_wiki_claim(**c)
    args = dict(blob_id=b.blob_id, page_id=c["page_id"], claim_id=c["claim"].claim_id)
    before = snapshot(n)
    bad = args | {"page_id": mint_prefixed_id("wpg", b"absent")}
    assert n.maintenance.propagate_forget(**bad).outcomes == ("not_found",)
    assert n.maintenance.propagate_forget(**args, pinned_domains=frozenset({"career"})).outcomes == (
        "grant_pinned_protected",
    )
    crt, _, _ = grant(n)
    assert n.maintenance.propagate_forget(**args).grant_pinned
    assert n.maintenance.propagate_forget(blob_id=b.blob_id).grant_pinned
    assert before == snapshot(n) and n.blobs.get_blob(b.blob_id).text == "Example"
    n.data_door.revoke_grant(crt.grant_id)
    assert n.maintenance.propagate_forget(**args).outcomes == (
        "shredded_blob",
        "tombstoned_claim",
        "stale_pkm_projection",
    )
    assert n.maintenance.propagate_forget(**args).outcomes == ("not_found",)


def test_specialist_conflict_receipt():
    n = node()
    doc = write(n, domain="prefs", item_path="dietary.restrictions", writer_authority="specialist")
    (out,) = n.process_memory_message(message=MESSAGE, confirm=lambda p: True).outcomes
    assert out.wiki_claim_id and not out.committed and out.projection_state == "conflicted"
    assert out.refusal == "specialist_disagreement" and n.pkm.list_documents() == [doc]


def test_budget_blocks_even_if_all_checks_pass(monkeypatch, capsys):
    monkeypatch.setattr(conformance, "current_peak_rss_mb", lambda: 4000.0)
    assert main(["conformance"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["gates_passed"] == 20 and not report["all_conformance_checks_passed"]
    assert not report["telemetry"]["track_a_memory_budget"]["within_hard_ceiling"]


def test_catalog_on_direct_and_agent_write_delete():
    n = node()
    path = "identity_profile.name"
    writer = HostWriter(
        "agent_chat_kyc_owner_confirmed", "owner_confirmed", frozenset({"information_request_id"})
    )
    for kwargs in (
        {},
        {"writer_authority": "specialist"},
        {"writer": HostWriter("agent_chat_kyc_owner_confirmed", "owner_confirmed")},
        {"writer": HostWriter("pkm_upgrade_orchestrator", "owner_confirmed")},
    ):
        with pytest.raises(MemoryRefused):
            write(n, domain="identity", item_path=path, **kwargs)
    doc = write(n, domain="identity", item_path=path, writer=writer)
    assert not doc.exposure_eligibility
    with pytest.raises(MemoryRefused):
        n.pkm.forget_document("identity", path)
    n.model = n.memory_agents.model = DeterministicCiDoubleModel(
        scripted_by_schema={
            "pkm_structure": {
                "primary_json_path": path,
                "target_entity_scope": "identity_profile",
                "structure_decision": {"action": "extend_domain", "target_domain": "identity"},
            },
        }
    )
    (o,) = n.process_memory_message(message=MESSAGE, confirm=lambda p: True, reserved_branches=()).outcomes
    assert o.refusal == "PKM_RESERVED_BRANCH_WRITER_FORBIDDEN" and not o.committed
    n.memory_agents.model = DeterministicCiDoubleModel(
        scripted_by_schema={
            "memory_merge": {
                "merge_mode": "delete_entity",
                "target_domain": "identity",
                "target_entity_path": path,
            },
        }
    )
    (o,) = n.process_memory_message(message=MESSAGE, confirm=lambda p: True).outcomes
    assert o.refusal and not o.committed and n.pkm.list_documents() == [doc]
    assert n.pkm.forget_document("identity", path, writer=writer) == 1


def test_deletion_needs_confirmation():
    n = node()
    write(n)
    n.memory_agents.model = DeterministicCiDoubleModel(
        scripted_by_schema={
            "memory_merge": {
                "merge_mode": "delete_entity",
                "target_domain": "career",
                "target_entity_path": PATH,
            },
        }
    )
    (proposal,) = n.process_memory_message(message="Forget my current employer.").outcomes
    assert proposal.pending_confirmation and n.pkm.list_documents()
    (result,) = n.process_memory_message(
        message="Forget my current employer.", confirm=lambda p: p.pkm_target == "career." + PATH
    ).outcomes
    assert result.forgotten_items == 1 and not n.pkm.list_documents()


@pytest.mark.parametrize("domain", sorted(NON_EXTERNALIZABLE_DOMAINS))
def test_all_internal_domains_private_even_on_authorized_direct_writes(domain):
    n = node()
    # A catalogued host migration can seed every domain, but cannot make one public.
    doc = write(n, domain=domain, writer=HostWriter("pkm_upgrade_orchestrator", "upgrade_claim"))
    assert not doc.exposure_eligibility and not n.pkm.list_documents(eligible_only=True)
    if domain == "financial":
        assert not write(n, domain=domain, item_path="agent_memory.example").exposure_eligibility


def test_cached_reads_bound_to_grant_thread_scopes_revision_and_eligibility():
    n = node()
    write(n)
    crt, handle, _ = grant(n)
    door = n.data_door
    args = dict(requester_id="example", dat_handle=handle, requested_scopes=(SCOPE,), idempotency_key="one")
    first = door.read_scoped(**args)
    count = len(door.ledger.entries())
    assert door.read_scoped(**args) == first and len(door.ledger.entries()) == count
    for changes, code in [
        ({"requested_scopes": ("prefs.dietary.restrictions",)}, "PCHP_SCOPE_NOT_GRANTED"),
        ({"requested_scopes": (OTHER,)}, "PCHP_IDEMPOTENCY_CONFLICT"),
        ({"thread_id": "different"}, "PCHP_IDEMPOTENCY_CONFLICT"),
    ]:
        with pytest.raises(PchpRefused) as err:
            door.read_scoped(**(args | changes))
        assert err.value.code == code
    write(n)  # same value, newer revision
    with pytest.raises(PchpRefused):
        door.read_scoped(**args)
    args["idempotency_key"] = "two"
    door.read_scoped(**args)
    write(n, exposure_eligibility=False)
    with pytest.raises(PchpRefused):
        door.read_scoped(**args)
    env, _ = door.read_scoped(**(args | {"idempotency_key": "three"}))
    assert env.missing_scopes == (SCOPE,)
    door.revoke_grant(crt.grant_id)
    with pytest.raises(PchpRefused):
        door.read_scoped(**(args | {"idempotency_key": "three"}))


def test_nested_credentials_refused_before_wiki_and_pkm():
    n = node()
    nested = {"info": [{"field": "sk-test-1234567890abcdefghijklmnop"}]}
    with pytest.raises(MemoryRefused):
        write(n, value=nested)
    with pytest.raises(MemoryRefused):
        n.wiki.upsert_claim(
            folder="career",
            title="Work",
            topic_key="job",
            statement="Safe",
            structured_value=nested,
            sources=[source()],
        )
    assert not n.pkm.list_documents() and not n.wiki.list_pages()


def test_bench_minimizes_stdout(capsys):
    assert main(["agents-bench", "--message", MESSAGE]) == 0
    out = capsys.readouterr().out
    assert MESSAGE not in out and "pkm_outcomes" not in out and json.loads(out)["pkm_counts"]["pending"] == 1
    assert main(["agents-bench", "--message", MESSAGE, "--verbose"]) == 0
    assert json.loads(capsys.readouterr().out)["pkm_outcomes"][0]["source_text"] == MESSAGE


@pytest.mark.parametrize(
    "content,finish,code",
    [
        ("", "stop", "LMSTUDIO_EMPTY_CONTENT"),
        ('{"ok":true}', "length", "LMSTUDIO_TRUNCATED"),
        ("<think>private</think>", "stop", "LMSTUDIO_EMPTY_CONTENT"),
        ("<think>unfinished", "stop", "LMSTUDIO_INVALID_JSON"),
        ("malformed", "stop", "LMSTUDIO_INVALID_JSON"),
        ('<think>private</think>\n```json\n{"ok":true}\n```', "stop", None),
    ],
)
def test_lmstudio_final_answer_only(monkeypatch, content, finish, code):
    def reply(req, timeout):
        assert json.loads(req.data)["reasoning_effort"] == "none"
        msg = {"content": content, "reasoning_content": "hidden text"}
        return BytesIO(json.dumps({"choices": [{"message": msg, "finish_reason": finish}]}).encode())

    monkeypatch.setattr("urllib.request.urlopen", reply)
    client = LmStudioLoopbackModel(model_id="qwen/qwen4-35b-a3b")
    if code:
        with pytest.raises(LocalModelRefused) as err:
            client.generate_json(system_prompt="test", user_prompt="test")
        assert err.value.code == code and "hidden" not in str(err.value)
    else:
        output = client.generate_json(system_prompt="test", user_prompt="test")
        assert json.loads(output.content) == {"ok": True}


def test_reclassification_and_raw_reingestion_cannot_publish_private_content():
    n = node()
    msg = "My base salary is 240000 USD per year."
    n.process_memory_message(message=msg, confirm=lambda p: True)
    (doc,) = n.pkm.list_documents()
    n.blobs.put_blob(origin="files", filename="owner_turn.txt", payload=msg)
    assert not n.wiki.recall("salary", include_historical=True)
    n.memory_agents.model = DeterministicCiDoubleModel(
        scripted_by_schema={
            "pkm_structure": {
                "primary_json_path": doc.item_path,
                "target_entity_scope": "compensation",
                "structure_decision": {
                    "action": "extend_domain",
                    "target_domain": doc.domain,
                    "json_paths": [doc.item_path],
                    "externalizable_paths": [doc.item_path],
                    "sensitivity_labels": {doc.item_path: "standard"},
                },
            }
        }
    )
    (result,) = n.process_memory_message(message=msg, confirm=lambda p: True).outcomes
    assert result.local_only_sensitive and result.committed
    assert not n.wiki.list_pages() and not n.pkm.list_documents(eligible_only=True)


def test_all_catalogued_memory_writers_respect_specialist_ownership():
    n = node()
    doc = write(n, writer_authority="specialist")
    writer = HostWriter("one_wiki_candidate_confirm", "owner_confirmed")
    with pytest.raises(MemoryRefused, match="PKM_SPECIALIST_CONFLICT"):
        write(n, writer=writer)
    with pytest.raises(MemoryRefused, match="PKM_SPECIALIST_CONFLICT"):
        n.pkm.forget_document("career", PATH, writer=writer)
    assert n.pkm.list_documents() == [doc]


def test_store_detects_grants_and_targeted_wiki_cannot_bypass_missing_pkm():
    n = node()
    crt, handle, _ = grant(n)
    receipt = n.pkm.project_wiki_claim(**claim(n))
    assert receipt.state == "private_candidate"
    with pytest.raises(MemoryRefused, match="PKM_GRANT_PINNED"):
        n.pkm.forget_document("career", PATH)
    n.data_door.revoke_grant(crt.grant_id)
    assert n.pkm.forget_document("career", PATH) == 1
    _, handle, _ = grant(n)
    env, _ = n.data_door.read_scoped(requester_id="example", dat_handle=handle, requested_scopes=(SCOPE,))
    assert env.missing_scopes == (SCOPE,)


def test_marker_failure_does_not_leave_eligible_projection_and_can_retry(monkeypatch):
    n = node()
    c = claim(n)
    n.pkm.project_wiki_claim(**c)
    ids = dict(page_id=c["page_id"], claim_id=c["claim"].claim_id)
    put = n.store.put_if_generation

    def fail_marker(path, sealed, expected):
        if path.startswith("wiki/tombstones/"):
            return None
        return put(path, sealed, expected)

    with monkeypatch.context() as m:
        m.setattr(n.store, "put_if_generation", fail_marker)
        with pytest.raises(MemoryRefused, match="WIKI_TOMBSTONE_CONFLICT"):
            n.wiki.retract_claim(**ids)
    assert not n.pkm.list_documents(eligible_only=True)
    rev = n.wiki.get_page(c["page_id"]).revision
    assert n.wiki.retract_claim(**ids) in n.wiki.tombstones()
    assert n.wiki.get_page(c["page_id"]).revision == rev


def test_loopback_failure_never_echoes_response(monkeypatch):
    from urllib.error import HTTPError

    def fail(req, timeout):
        raise HTTPError(req.full_url, 400, "error", {}, BytesIO(b"private content"))

    monkeypatch.setattr("urllib.request.urlopen", fail)
    with pytest.raises(LocalModelRefused) as err:
        LmStudioLoopbackModel(model_id="qwen/qwen4-35b-a3b").generate_json(
            system_prompt="test", user_prompt="test"
        )
    assert "400" in str(err.value) and "private" not in str(err.value)


def test_cached_response_rechecks_exact_generation_expiry_and_requester():
    n = node()
    write(n)
    crt, handle, _ = grant(n)
    read = n.data_door.read_scoped
    args = dict(requester_id="example", dat_handle=handle, requested_scopes=(SCOPE,), idempotency_key="one")
    read(**args)
    for changes, code in [
        ({"now_ms": crt.expires_at_ms}, "PCHP_GRANT_EXPIRED"),
        ({"requester_id": "other"}, "PCHP_REQUESTER_MISMATCH"),
    ]:
        with pytest.raises(PchpRefused) as err:
            read(**(args | changes))
        assert err.value.code == code
    # Restore identical bytes under a new object generation, keeping the logical revision.
    (key,) = n.store.list_keys("pkm/")
    sealed, version = n.store.get_with_generation(key)
    assert n.store.put_if_generation(key, sealed, version)
    with pytest.raises(PchpRefused, match="PCHP_IDEMPOTENCY_CONFLICT"):
        read(**args)


def test_forget_checks_pins_on_other_documents_sharing_a_blob():
    n = node()
    blob = n.blobs.put_blob(origin="files", filename="shared.txt", payload="Example")
    src = source().model_copy(update={"kind": "blob_object", "ref_id": blob.blob_id})
    c = claim(n, src=src)
    write(n, domain="travel", item_path="cities", source_refs=[src])
    before = snapshot(n)
    result = n.maintenance.propagate_forget(
        blob_id=blob.blob_id,
        page_id=c["page_id"],
        claim_id=c["claim"].claim_id,
        pinned_domains=frozenset({" TRAVEL "}),
    )
    assert result.grant_pinned and snapshot(n) == before


@pytest.mark.parametrize(
    "domain,path,value",
    [
        ("career", PATH, "Example employer"),
        ("career", "compensation.base_salary", "My base salary is 240000"),
        ("identity", "identity_profile.name", "Private name"),
    ],
)
def test_capture_and_blob_ingest_are_proposals_never_shareable(domain, path, value):
    n = node()
    n.model = DeterministicCiDoubleModel(
        scripted_by_schema={
            "memory_capture": {
                "folder": "career",
                "title": "Work",
                "topic_key": "current_employer",
                "statement": value,
                "structured_value": None,
                "target_domain": domain,
                "target_item_path": path,
            }
        }
    )
    direct = n.capture_memory_turn(utterance="hello", source_ref=source())
    blob = n.ingest_blob_with_claim(
        origin="files",
        filename="note.txt",
        payload=value,
        media_type="text/plain",
        topic_key="current_employer",
        utterance_summary=value,
    )
    for turn in (direct, blob):
        assert (
            turn.pending_confirmation and turn.claim is turn.page_revision is turn.projection_receipt is None
        )
        assert turn.proposal.statement == value
    assert not n.pkm.list_documents() and not n.wiki.hot_digest() and not n.wiki.recall(value)
    _, handle, _ = grant(n)
    env, _ = n.data_door.read_scoped(requester_id="example", dat_handle=handle, requested_scopes=(SCOPE,))
    assert env.missing_scopes == (SCOPE,)


def test_judge_only_extracts_proposals(monkeypatch, tmp_path, capsys):
    from hussh_memory_core.memory import EncryptedWikiLibrary

    def refuse(*args, **kwargs):
        pytest.fail("judge attempted to publish a proposal")

    monkeypatch.setattr(EncryptedWikiLibrary, "upsert_claim", refuse)
    queue = tmp_path / "queue"
    assert (
        main(["judge-issue", "--queue-dir", str(queue), "--seal-path", str(tmp_path / "review.seal.json")])
        == 0
    )
    assert (queue / "review-queue.jsonl").stat().st_size
    capsys.readouterr()


def tamper(n):
    key = n.pkm._doc_path("career", PATH)
    sealed, version = n.store.get_with_generation(key)
    assert n.store.put_if_generation(key, sealed[:-1] + bytes([sealed[-1] ^ 1]), version)


@pytest.mark.parametrize("damage", ["corrupt", "erased", "malformed"])
def test_damaged_record_isolated_across_reopen_and_owner_cleanup(tmp_path, damage):
    n = node(store=FileSystemCasStore(tmp_path))
    write(n)
    other = write(n, domain="travel", item_path="cities")
    key = n.pkm._doc_path("career", PATH)
    if damage == "erased":
        n.custody.destroy_item_key(n.pkm._doc_id("career", PATH))
    elif damage == "malformed":
        _, ver = n.store.get_with_generation(key)
        assert n.store.put_if_generation(key, b"x", ver)
    else:
        tamper(n)
    n = reopen(n, tmp_path)
    assert n.pkm.list_documents() == n.pkm.list_documents(eligible_only=True) == [other]
    with pytest.raises(MemoryRefused):
        n.pkm.forget_document("career", PATH, writer=MEMORY_WRITER)
    with pytest.raises(MemoryRefused):
        write(n)
    report = n.maintenance.run_maintenance_lint()
    assert not report.healthy and "unreadable_pkm_records:1" in report.issues
    assert n.process_memory_message(message=MESSAGE, confirm=lambda p: True).outcomes[0].committed
    n = reopen(n, tmp_path)
    assert len(n.pkm.list_documents()) == 2
    assert n.pkm.forget_document("career", PATH) == int(damage != "erased")
    assert key not in n.store.list_keys() and n.maintenance.run_maintenance_lint().healthy
    assert n.pkm.forget_document("career", PATH) == 0


def test_corruption_denies_cached_and_fresh_reads_without_wiki_fallback():
    n = node()
    write(n)
    n.wiki.upsert_claim(
        folder="career", title="Notes", topic_key="current_employer", statement="Example", sources=[source()]
    )
    crt, h, _ = grant(n)
    args = dict(dat_handle=h, requester_id="example", requested_scopes=(SCOPE,))
    assert not n.data_door.read_scoped(**args, idempotency_key="before")[0].missing_scopes
    tamper(n)
    with pytest.raises(PchpRefused, match="PCHP_IDEMPOTENCY_CONFLICT"):
        n.data_door.read_scoped(**args, idempotency_key="before")
    assert n.data_door.read_scoped(**args)[0].missing_scopes == (SCOPE,)
    with pytest.raises(MemoryRefused, match="PKM_GRANT_PINNED"):
        n.pkm.forget_document("career", PATH)
    n.data_door.revoke_grant(crt.grant_id)
    assert n.pkm.forget_document("career", PATH) == 1


def script_delete(n, domain, path):
    n.memory_agents.model = DeterministicCiDoubleModel(
        scripted_by_schema={
            "memory_merge": {
                "merge_mode": "delete_entity",
                "target_domain": domain,
                "target_entity_path": path,
            }
        }
    )


@pytest.mark.parametrize("missing", [None, ""])
def test_delete_requires_an_exact_target(missing):
    n = node()
    script_delete(n, missing, missing)
    (o,) = n.process_memory_message(
        message="forget it", confirm=lambda p: pytest.fail("unexpected review")
    ).outcomes
    assert not o.committed and o.refusal == "PKM_DELETE_TARGET_REQUIRED"


def test_bad_second_target_keeps_first_segment_receipt():
    n = node()
    calls = 0

    def structure(system, user):
        nonlocal calls
        calls += 1
        result = DeterministicCiDoubleModel()._default_structured_response("pkm_structure", user)
        if calls == 2:
            result["structure_decision"]["target_domain"] = "Bad Domain!!"
        return result

    n.memory_agents.model = DeterministicCiDoubleModel(scripted_by_schema={"pkm_structure": structure})
    first, second = n.process_memory_message(
        message=MESSAGE + "\nI prefer window seats.", confirm=lambda p: True
    ).outcomes
    assert first.committed and first.wiki_claim_id and len(n.pkm.list_documents()) == 1
    assert not second.committed and second.refusal == "PKM_INVALID_DOMAIN"


@pytest.mark.parametrize("action", ["write", "delete", "create", "private", "same_revision"])
def test_owner_edit_during_review_wins_even_for_identical_restored_bytes(action):
    n = node()
    msg = "My base salary is 240000 USD per year." if action == "private" else MESSAGE
    if action != "create":
        n.process_memory_message(message=msg, confirm=lambda p: True)
    if action == "delete":
        msg = "Forget my dietary restrictions."
        script_delete(n, "prefs", "dietary.restrictions")
    before = n.wiki.list_pages()

    def edit(proposal):
        domain, path = proposal.pkm_target.split(".", 1)
        assert proposal.target_revision == int(action != "create")
        if action == "same_revision":
            key = n.pkm._doc_path(domain, path)
            sealed, ver = n.store.get_with_generation(key)
            assert n.store.put_if_generation(key, sealed, ver)
        else:
            write(n, domain=domain, item_path=path, value="OWNER EDIT")
        return True

    (out,) = n.process_memory_message(message=msg, confirm=edit).outcomes
    assert not out.committed and out.refusal == "PKM_CAS_CONFLICT"
    assert n.wiki.list_pages() == before
    (doc,) = n.pkm.list_documents()
    assert (doc.revision == 1) if action == "same_revision" else (doc.value == "OWNER EDIT")


def test_reviewed_replacement_and_chat_deletion_retract_live_projection(tmp_path):
    n = node(store=FileSystemCasStore(tmp_path))
    for _ in range(2):
        (saved,) = n.process_memory_message(message=MESSAGE, confirm=lambda p: True).outcomes
        assert saved.committed
    n = reopen(n, tmp_path)
    script_delete(n, "prefs", "dietary.restrictions")
    (out,) = n.process_memory_message(
        message="forget that I am vegetarian", confirm=lambda p: p.forget_scope == "pkm_and_linked_claim"
    ).outcomes
    assert out.committed and out.forgotten_items == 1 and out.wiki_claim_id == saved.wiki_claim_id
    n = reopen(n, tmp_path)
    assert not n.pkm.list_documents() and not n.wiki.recall("vegetarian")
    assert "vegetarian" not in n.wiki.hot_digest().lower()
    assert any(t.target_id == saved.wiki_claim_id for t in n.wiki.tombstones())


def test_source_forget_retracts_dependent_wiki_and_blocks_reingestion(tmp_path):
    n = node(store=FileSystemCasStore(tmp_path))
    data = dict(origin="files", filename="a.txt", payload="Example")
    b = n.blobs.put_blob(**data)
    src = source().model_copy(update={"kind": "blob_object", "ref_id": b.blob_id})
    n.pkm.project_wiki_claim(**claim(n, src=src))
    res = n.maintenance.propagate_forget(blob_id=b.blob_id)
    assert res.invalidated_pkm_docs == 1 and "shredded_blob" in res.outcomes
    n = reopen(n, tmp_path)
    assert not n.pkm.list_documents(eligible_only=True) and not n.wiki.recall("Example")
    assert n.blobs.is_tombstoned(b.blob_id)
    with pytest.raises(MemoryRefused) as err:
        n.blobs.put_blob(**data)
    assert err.value.code == "BLOB_TOMBSTONED"
    with pytest.raises(CustodyRefused) as cust_err:
        n.custody.current_epoch(b.blob_id)
    assert cust_err.value.code == "CUSTODY_KEY_ERASED"


@pytest.mark.parametrize("answer", [1, "yes", None, False])
def test_confirmation_requires_literal_true(answer):
    n = node()
    (result,) = n.process_memory_message(message=MESSAGE, confirm=lambda p: answer).outcomes
    assert result.pending_confirmation and not result.committed and not n.pkm.list_documents()


def test_approval_cannot_redirect_the_proposal_by_mutation():
    n = node()

    def redirect(p):
        p.structure.candidate_payload["value"] = "redirect"
        return True

    (out,) = n.process_memory_message(message=MESSAGE, confirm=redirect).outcomes
    assert out.committed and n.pkm.list_documents()[0].value != "redirect"


def test_owner_edits_are_explicit_and_reopen_does_not_restore_grants(tmp_path):
    n = node(store=FileSystemCasStore(tmp_path))
    write(n)
    _, handle, _ = grant(n)
    assert write(n, value="Owner edit").exposure_eligibility
    assert n.data_door.active_recipient_count_for_domain("career") == 1
    r = reopen(n, tmp_path)
    assert r.data_door.active_recipient_count_for_domain("career") == 0
    with pytest.raises(PchpRefused):
        r.data_door.read_scoped(dat_handle=handle, requester_id="example", requested_scopes=(SCOPE,))


def test_erased_key_cannot_republish_an_orphaned_wiki_claim():
    n = node()
    n.process_memory_message(message=MESSAGE, confirm=lambda p: True)
    script_delete(n, "prefs", "dietary.restrictions")
    n.process_memory_message(message="forget this", confirm=lambda p: True)
    n.memory_agents.model = DeterministicCiDoubleModel()
    (result,) = n.process_memory_message(message=MESSAGE, confirm=lambda p: True).outcomes
    assert not result.committed and result.refusal == "CUSTODY_KEY_ERASED"
    assert not n.wiki.recall("vegetarian") and not n.pkm.list_documents()


def test_store_rejects_old_generation_even_outside_chat():
    n = node()
    write(n)
    _, generation = n.pkm.get_document_with_generation("career", PATH)
    updated = write(n, value="Owner edit")
    with pytest.raises(MemoryRefused, match="PKM_CAS_CONFLICT"):
        write(n, expected_generation=generation)
    with pytest.raises(MemoryRefused, match="PKM_CAS_CONFLICT"):
        n.pkm.forget_document("career", PATH, expected_generation=generation)
    assert n.pkm.list_documents() == [updated]


def test_specialist_private_target_refuses_before_review():
    n = node()
    doc = write(n, writer_authority="specialist")
    n.memory_agents.model = DeterministicCiDoubleModel(
        scripted_by_schema={
            "pkm_structure": {
                "primary_json_path": PATH,
                "target_entity_scope": "employment",
                "structure_decision": {
                    "action": "extend_domain",
                    "target_domain": "career",
                    "json_paths": [PATH],
                },
            }
        }
    )
    (result,) = n.process_memory_message(
        message=MESSAGE, confirm=lambda _: pytest.fail("invalid review")
    ).outcomes
    assert result.refusal == "PKM_SPECIALIST_CONFLICT" and not result.committed
    assert not n.wiki.list_pages() and n.pkm.list_documents() == [doc]


def test_demo_does_not_auto_publish_custom_fixture(tmp_path, capsys):
    from pathlib import Path

    public = Path(__file__).resolve().parents[1] / "datasets/public_dev/profile_01_arjun_mehta.json"
    fixture = json.loads(public.read_bytes())
    fixture["blobs"][0]["utterance_summary"] = "Private example"
    path = tmp_path / "custom.json"
    path.write_text(json.dumps(fixture))
    args = ["--store-dir", str(tmp_path / "storage")]
    assert main(["demo", *args, "--fixture", str(path)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["pending_captures"] == len(fixture["blobs"])
    assert main(["inspect", *args]) == 0
    report = json.loads(capsys.readouterr().out)
    assert not report["pkm_documents"] and "Private example" not in report["wiki_hot_digest"]


def test_exact_target_survives_topic_rename_without_retiring_unrelated_claim():
    n = node()
    original = claim(n)["claim"]
    _, other, _ = n.wiki.upsert_claim(
        folder="prefs", title="Other", topic_key=original.topic_key, statement="Independent",
        sources=[source()], target_domain="prefs", target_item_path="employment_current_employer",
    )
    _, fresh, retired = n.wiki.upsert_claim(
        folder="career", title="Work", topic_key="career." + PATH, statement="New",
        sources=[source()], target_domain="career", target_item_path=PATH,
    )
    assert list(retired) == [original.claim_id]
    assert {c.claim_id for page in n.wiki.list_pages() for c in page.claims if c.status == "active"} == {
        other.claim_id, fresh.claim_id,
    }


def test_merge_cannot_authorize_deletion_without_owner_intent():
    n = node()
    write(n)
    script_delete(n, "career", PATH)
    (out,) = n.process_memory_message(message=MESSAGE, confirm=lambda _: pytest.fail("review")).outcomes
    assert out.refusal == "PKM_DELETE_AUTHORITY_REQUIRED" and n.pkm.list_documents()
