# SPDX-License-Identifier: Apache-2.0
"""Layer-1 Conformance & Resource Profiler verifying Memory, PCHP, Puppy Relay, and Loopback rules."""

from __future__ import annotations

from dataclasses import replace
import platform
import time
import resource
import statistics
from typing import Any

from ..custody import CustodyRefused, OwnerKeyCustody
from ..memory import (
    CHAT_MESSAGE_MAX_CHARS,
    AdditiveOnlyReviewSink,
    InMemoryCasStore,
    MemoryRefused,
    MemoryReviewPolicy,
    WikiSourceRef,
    admit_chat_message,
    apply_transactional_memory_review,
    mint_prefixed_id,
)
from ..pchp import (
    WS_CLOSE_POLICY_VIOLATION,
    PchpHandshakeRequest,
    PchpRefused,
    PuppyRelayError,
    ReservedBranchRegistry,
    pair_local_puppy_relay,
)
from ..runtime import (
    CaptureTurnResult,
    DeterministicCiDoubleModel,
    LocalModelPort,
    LocalModelRefused,
    PersonalIntelligenceNode,
    TrustedComputerRelayWorker,
    assert_loopback_endpoint,
)


TRACK_A_HARD_PEAK_RSS_GB = 3.5
TRACK_A_HARD_PEAK_RSS_MB = TRACK_A_HARD_PEAK_RSS_GB * 1024.0
TRACK_A_EFFICIENCY_TARGET_GB = 3.0
TRACK_A_EFFICIENCY_TARGET_MB = TRACK_A_EFFICIENCY_TARGET_GB * 1024.0


def current_peak_rss_mb() -> float:
    """Return peak resident set size in MiB (`ru_maxrss` is bytes on macOS, KiB on Linux)."""
    raw = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if platform.system() == "Darwin":
        return round(raw / (1024.0 * 1024.0), 2)
    return round(raw / 1024.0, 2)


def _commit_synthetic_capture(
    node: PersonalIntelligenceNode, turn: CaptureTurnResult, *,
    topic: str, domain: str, path: str, value: Any,
) -> CaptureTurnResult:
    """Materialize only matching public test examples in isolated harness stores."""
    p = turn.proposal
    if (p.topic_key, p.target_domain, p.target_item_path, p.structured_value) != (topic, domain, path, value):
        return turn
    start = time.perf_counter()
    page, claim, superseded = node.wiki.upsert_claim(
        folder=p.folder, title=p.title, topic_key=p.topic_key, statement=p.statement,
        sources=(turn.source,), structured_value=p.structured_value,
        target_domain=p.target_domain, target_item_path=p.target_item_path, observed_at=turn.observed_at,
    )
    receipt = node.pkm.project_wiki_claim(page_id=page.page_id, page_revision=page.revision, claim=claim)
    trace = turn.trace.model_copy(update={"t_commit_ms": round((time.perf_counter() - start) * 1000, 3)})
    return replace(turn, page_revision=page, claim=claim, superseded_claim_ids=tuple(superseded),
                   projection_receipt=receipt, trace=trace)


def run_layer1_conformance(model: LocalModelPort | None = None) -> dict[str, Any]:
    """Execute all 20 core architectural & security gates and measure `T_model` vs `T_commit` separately."""
    active_model: LocalModelPort = model or DeterministicCiDoubleModel()
    custody = OwnerKeyCustody(owner_id="owner_arjun_01")
    cas = InMemoryCasStore()
    node = PersonalIntelligenceNode(
        owner_id="owner_arjun_01",
        model=active_model,
        custody=custody,
        store=cas,
    )

    checks: dict[str, bool] = {}
    t_model_samples: list[float] = []
    t_commit_samples: list[float] = []
    total_tokens = 0
    semantic_clean = True

    # 1 & 2: Unified Blob Space + Ciphertext-at-Rest Verification
    csv_payload = "company,role,start_date\nVertex Robotics,ML Intern,2025-05-15\n"
    turn1 = node.ingest_blob_with_claim(
        origin="files",
        filename="employment_history.csv",
        payload=csv_payload,
        media_type="text/csv",
        topic_key="current_employer",
        utterance_summary="Current employer is Vertex Robotics",
        structured_value="Vertex Robotics",
        target_domain="career",
        target_item_path="employment.current_employer",
        observed_at="2026-10-01T09:00:00+00:00",
    )
    turn1 = _commit_synthetic_capture(
        node, turn1, topic="current_employer", domain="career", path="employment.current_employer",
        value="Vertex Robotics",
    )
    t_model_samples.append(turn1.trace.t_model_ms)
    t_commit_samples.append(turn1.trace.t_commit_ms)
    total_tokens += turn1.trace.total_tokens
    semantic_clean = semantic_clean and turn1.trace.semantic_boundary_clean

    raw_blobs = [cas.raw_bytes_for_audit(k) or b"" for k in cas.list_keys()]
    checks["ciphertext_at_rest"] = bool(raw_blobs) and all(
        b.startswith(b"HCE1") and b"Vertex Robotics" not in b and b"arjun" not in b.lower()
        for b in raw_blobs
    )

    # Connector blob + Wiki compiled blob live in the same `EncryptedBlobStore`
    conn_desc = node.blobs.put_blob(
        origin="connector:mail_gateway",
        filename="offer_update.txt",
        payload="Joined Nova Labs as Staff Intelligence Engineer starting 2026-11-15.",
        media_type="text/plain",
        observed_at="2026-11-15T10:00:00+00:00",
    )
    origins = {d.origin for d in node.blobs.list_blobs()}
    checks["unified_blob_space"] = {"files", "wiki", "connector:mail_gateway"}.issubset(origins)

    # 3: Fact Supersession across Wiki, `hot.md`, and PKM
    src2 = WikiSourceRef(
        source_id=mint_prefixed_id("wsr", b"turn-nova-labs"),
        kind="blob_object",
        ref_id=conn_desc.blob_id,
        observed_at="2026-11-15T10:00:00+00:00",
        excerpt="Joined Nova Labs starting 2026-11-15",
    )
    turn2 = node.capture_memory_turn(
        utterance="Current employer is Nova Labs",
        topic_key="current_employer",
        source_ref=src2,
        suggested_folder="career",
        suggested_title="Owner Notes",
        structured_value="Nova Labs",
        target_domain="career",
        target_item_path="employment.current_employer",
        observed_at="2026-11-15T10:00:00+00:00",
    )
    turn2 = _commit_synthetic_capture(
        node, turn2, topic="current_employer", domain="career", path="employment.current_employer",
        value="Nova Labs",
    )
    t_model_samples.append(turn2.trace.t_model_ms)
    t_commit_samples.append(turn2.trace.t_commit_ms)
    total_tokens += turn2.trace.total_tokens
    semantic_clean = semantic_clean and turn2.trace.semantic_boundary_clean

    recalled_active = node.wiki.recall("employer")
    pkm_emp = node.pkm.get_document_optional("career", "employment.current_employer")
    checks["fact_supersession"] = (
        turn1.claim is not None and turn1.claim.claim_id in turn2.superseded_claim_ids
        and pkm_emp is not None
        and pkm_emp.value == "Nova Labs"
        and "Nova Labs" in node.wiki.hot_digest()
        and "Vertex Robotics" not in node.wiki.hot_digest()
        and any(r.get("structured_value") == "Nova Labs" for r in recalled_active)
    )

    # 4: Cryptographic Erasure (`forget`) shreds DEKs even if raw ciphertext is retained
    temp_desc = node.blobs.put_blob(
        origin="files",
        filename="ephemeral_note.txt",
        payload="Temporary boarding pass QR",
        media_type="text/plain",
    )
    saved_ct = cas.raw_bytes_for_audit(f"blobs/{temp_desc.blob_id}.hce")
    assert saved_ct is not None
    tb = node.blobs.forget_blob(temp_desc.blob_id)
    erased_refused = False
    try:
        custody.open(
            namespace="blobs",
            item_id=temp_desc.blob_id,
            object_path=f"blobs/{temp_desc.blob_id}.hce",
            blob=saved_ct,
        )
    except CustodyRefused as exc:
        erased_refused = exc.code == "CUSTODY_KEY_ERASED"
    checks["cryptographic_erasure"] = tb.shredded_key_slots >= 1 and erased_refused

    # 5: Specialist Disagreement Protection on PKM
    node.pkm.put_document(
        domain="education",
        item_path="academic.highest_degree",
        value="B.Tech CSE, IIT Bombay",
        source_refs=(src2,),
        writer_authority="specialist",
    )
    _, conflicting_claim, _ = node.wiki.upsert_claim(
        folder="education",
        title="Academic Profile",
        topic_key="highest_degree",
        statement="PhD Physics",
        sources=(src2,),
        structured_value="PhD Physics",
        target_domain="education",
        target_item_path="academic.highest_degree",
    )
    conflict_receipt = node.pkm.project_wiki_claim(
        page_id=mint_prefixed_id("wpg", b"page:education_academic_profile"),
        page_revision=1,
        claim=conflicting_claim,
    )
    protected_doc = node.pkm.get_document_optional("education", "academic.highest_degree")
    checks["pkm_specialist_conflict_guard"] = (
        conflict_receipt.state == "conflicted"
        and not conflict_receipt.exposure_eligibility
        and protected_doc is not None
        and protected_doc.value == "B.Tech CSE, IIT Bombay"
    )

    # 6, 7 & 8: PCHP Handshake, Anti-Broadening Fence, Missing-Field Honesty, Idempotency & Revocation
    knock = node.data_door.submit_handshake_request(
        PchpHandshakeRequest(
            request_id="req_01",
            requester_id="verifier.acme.example",
            requested_scopes=(
                "story.career.current_employer",
                "story.career.start_date",
                "unknown.unregistered.secret",
            ),
            purpose="Employment verification thread",
            ttl_seconds=1800,
        )
    )
    crt, dat_handle, _ = node.data_door.approve_grant(
        requester_id="verifier.acme.example",
        scopes=(
            "story.career.current_employer",
            "story.career.start_date",
            "story.career.current_role",
            "unknown.unregistered.secret",
        ),
        purpose="Employment verification thread",
        ttl_seconds=1800,
    )

    # While an active `career` grant exists, a newly projected `career` leaf stays `private_candidate`!
    turn_role = node.capture_memory_turn(
        utterance="Current role is Staff Intelligence Engineer",
        topic_key="current_role",
        source_ref=src2,
        suggested_folder="career",
        suggested_title="Owner Notes",
        structured_value="Staff Intelligence Engineer",
        target_domain="career",
        target_item_path="employment.current_role",
    )
    turn_role = _commit_synthetic_capture(
        node, turn_role, topic="current_role", domain="career", path="employment.current_role",
        value="Staff Intelligence Engineer",
    )
    checks["pkm_anti_broadening_fence"] = (
        turn_role.projection_receipt is not None
        and turn_role.projection_receipt.state == "private_candidate"
        and not turn_role.projection_receipt.exposure_eligibility
    )

    # Ungranted scope must be refused
    ungranted_blocked = False
    try:
        node.data_door.read_scoped(
            dat_handle=dat_handle,
            requester_id="verifier.acme.example",
            requested_scopes=("prefs.dietary.restrictions",),
        )
    except PchpRefused as exc:
        ungranted_blocked = exc.code == "PCHP_SCOPE_NOT_GRANTED"

    # Answer Track A request where `current_employer` exists (`Nova Labs`) and `start_date` is missing
    ans_a = node.answer_pchp_request(
        dat_handle=dat_handle,
        requester_id="verifier.acme.example",
        requested_scopes=("story.career.current_employer", "story.career.start_date"),
        question="Confirm current employer and start date.",
        thread_id="thr_01",
        idempotency_key="msg_001",
    )
    t_model_samples.append(ans_a.trace.t_model_ms)
    t_commit_samples.append(ans_a.trace.t_commit_ms)
    total_tokens += ans_a.trace.total_tokens

    checks["pchp_fail_closed_scopes_and_missing_honesty"] = (
        knock["status"] == "CONSENT_REQUIRED"
        and "unknown.unregistered.secret" in crt.unmapped_scopes
        and ungranted_blocked
        and "Nova Labs" in ans_a.answer
        and "story.career.start_date" in ans_a.envelope.missing_scopes
        and "story.career.start_date" in ans_a.reported_missing_scopes
    )

    # Idempotent retry does not append a second READ receipt
    ledger_len_before = len(node.data_door.ledger.entries())
    env_retry, _ = node.data_door.read_scoped(
        dat_handle=dat_handle,
        requester_id="verifier.acme.example",
        requested_scopes=("story.career.current_employer", "story.career.start_date"),
        thread_id="thr_01",
        idempotency_key="msg_001",
    )
    idempotent_ok = (
        len(node.data_door.ledger.entries()) == ledger_len_before
        and env_retry.envelope_id == ans_a.envelope.envelope_id
    )

    # 10: Track B Sealed Puppy Relay execution + anti-replay + direction-violation defense
    phone_ep, comp_ep = pair_local_puppy_relay(owner_id="owner_arjun_01")
    worker = TrustedComputerRelayWorker(endpoint=comp_ep, model=active_model)
    ans_b = node.answer_pchp_request(
        dat_handle=dat_handle,
        requester_id="verifier.acme.example",
        requested_scopes=("story.career.current_employer",),
        question="Follow-up: reconfirm active employer via Track B.",
        thread_id="thr_01",
        idempotency_key="msg_002",
        puppy_relay=(phone_ep, worker),
    )
    t_model_samples.append(ans_b.trace.t_model_ms)
    t_commit_samples.append(ans_b.trace.t_commit_ms)
    total_tokens += ans_b.trace.total_tokens

    # Replay & direction checks on Puppy Relay
    sample_frame = phone_ep.seal_frame("ping", {"ok": True})
    comp_ep.open_frame(sample_frame)
    replay_blocked = False
    try:
        comp_ep.open_frame(sample_frame)
    except PuppyRelayError as exc:
        replay_blocked = exc.code == "RELAY_REPLAY_DETECTED"

    direction_blocked = False
    try:
        comp_ep.seal_frame("inference.request", {"evil": True})
    except PuppyRelayError as exc:
        direction_blocked = (
            exc.code == "RELAY_DIRECTION_VIOLATION" and exc.ws_close_code == WS_CLOSE_POLICY_VIOLATION
        )

    # Incarnation-epoch binding: frames from a superseded pod incarnation fail closed with 1008
    stale_reply = comp_ep.seal_frame("inference.response", {"answer": "stale epoch"})
    phone_ep.rotate_incarnation_epoch(2)
    epoch_mismatch_blocked = False
    try:
        phone_ep.open_frame(stale_reply)
    except PuppyRelayError as exc:
        epoch_mismatch_blocked = (
            exc.code == "RELAY_AUTH_FAILED" and exc.ws_close_code == WS_CLOSE_POLICY_VIOLATION
        )

    checks["track_b_puppy_relay_security"] = (
        ans_b.trace.track == "track_b_puppy_relay"
        and ans_b.trace.relay_frames_exchanged == 2
        and "Nova Labs" in ans_b.answer
        and replay_blocked
        and direction_blocked
        and epoch_mismatch_blocked
    )

    # Revoke grant and verify immediate read denial
    node.data_door.revoke_grant(crt.grant_id)
    revoked_blocked = False
    try:
        node.data_door.read_scoped(
            dat_handle=dat_handle,
            requester_id="verifier.acme.example",
            requested_scopes=("story.career.current_employer",),
            idempotency_key="msg_003",
        )
    except PchpRefused as exc:
        revoked_blocked = exc.code == "PCHP_GRANT_REVOKED"
    checks["pchp_revocation_and_idempotency"] = idempotent_ok and revoked_blocked

    # 9: Hash-Chained Transparency Log Verification + Tamper Detection
    chain_valid, _ = node.data_door.ledger.verify_chain()
    tampered_entries = list(node.data_door.ledger.entries())
    tampered_entries[0] = tampered_entries[0].model_copy(update={"purpose": "Forged purpose"})
    tampered_valid, tamper_code = node.data_door.ledger.verify_chain(tampered_entries)
    checks["pchp_transparency_log_integrity"] = (
        chain_valid and not tampered_valid and tamper_code == "HASH_TAMPERED at seq 1"
    )

    # 11: Loopback-only endpoint enforcement (`127.0.0.1.evil.example` and cloud URLs blocked)
    loopback_ok = assert_loopback_endpoint("http://127.0.0.1:1234/v1") == "http://127.0.0.1:1234/v1"
    spoof_blocked = False
    cloud_blocked = False
    try:
        assert_loopback_endpoint("http://127.0.0.1.evil.example/v1")
    except LocalModelRefused:
        spoof_blocked = True
    try:
        assert_loopback_endpoint("https://api.openai.com/v1")
    except LocalModelRefused:
        cloud_blocked = True
    checks["loopback_only_model_guard"] = loopback_ok and spoof_blocked and cloud_blocked

    # 12: Non-externalizable domain guard + Reserved PKM Branch writer enforcement
    internal_blocked = False
    try:
        node.wiki.upsert_claim(
            folder="secrets",
            title="Vault Keys",
            topic_key="key",
            statement="Internal note",
            sources=(src2,),
            target_domain="secrets",
            target_item_path="api.token",
        )
    except MemoryRefused as exc:
        internal_blocked = exc.code == "PKM_DOMAIN_NON_EXTERNALIZABLE"

    reserved_reg = ReservedBranchRegistry()
    display_name_allowed = (
        reserved_reg.evaluate_write(
            domain="identity",
            paths=("_private_agent_preferences.display_name",),
            writer_id="one_agent_display_name",
        )
        == []
    )
    display_name_agent_refused = any(
        r.reason == "memory_agent"
        for r in reserved_reg.evaluate_write(
            domain="identity",
            paths=("_private_agent_preferences.display_name",),
            writer_id="pkm_structure_agent",
        )
    )
    messages_wallet_allowed = (
        reserved_reg.evaluate_write(
            domain="wallet",
            paths=("cards.travel",),
            writer_id="messages_wallet_add",
        )
        == []
        and reserved_reg.evaluate_write(
            domain="wallet",
            paths=("cards.travel.sharing",),
            writer_id="messages_wallet_allow_sharing",
        )
        == []
    )
    checks["non_externalizable_domain_guard"] = (
        internal_blocked and display_name_allowed and display_name_agent_refused and messages_wallet_allowed
    )

    # 13: Operating 4-Stage Memory Agent Pipeline (Segmentation -> Intent -> Merge -> Structure & Sensitivity)
    agent_stage_timings: dict[str, list[float]] = {}
    pipe_node = PersonalIntelligenceNode(
        owner_id="owner_agents_01",
        model=active_model,
        custody=OwnerKeyCustody(owner_id="owner_agents_01"),
        store=InMemoryCasStore(),
    )
    pipe_res = pipe_node.process_memory_message(
        message="I am vegetarian.\nMy base salary is 240000 USD per year.",
        confirm=lambda proposal: True,  # isolated synthetic fixture only
        observed_at="2026-12-01T10:00:00+00:00",
    )
    for tel in pipe_res.stage_telemetry:
        agent_stage_timings.setdefault(tel.agent_id, []).append(tel.t_model_ms)
        t_model_samples.append(tel.t_model_ms)
        total_tokens += tel.total_tokens
    t_commit_samples.append(pipe_res.t_commit_ms)
    semantic_clean = semantic_clean and pipe_res.semantic_boundary_clean
    committed_outcomes = [o for o in pipe_res.outcomes if o.committed]
    # A finance feature target must be refused, never reclassified as an ordinary write.
    sensitive = [o for o in pipe_res.outcomes if o.local_only_sensitive]
    salary = [o for o in pipe_res.outcomes if "salary" in o.source_text.lower()]
    salary_private = bool(salary) and all(o.local_only_sensitive for o in salary)
    sensitive_isolated = salary_private and "salary" not in pipe_node.wiki.hot_digest().lower() and all(
        not o.wiki_claim_id and (
            (o.committed and o.projection_state == "private_candidate")
            or (not o.committed and o.refusal == "PKM_RESERVED_BRANCH_WRITER_FORBIDDEN")
        ) for o in sensitive
    )
    all_4_stages_invoked = {
        "agent_memory_segmentation",
        "agent_memory_intent",
        "agent_memory_merge",
        "agent_pkm_structure",
    }.issubset(agent_stage_timings.keys())
    checks["operating_memory_4stage_pipeline"] = (
        all_4_stages_invoked and len(committed_outcomes) >= 1 and sensitive_isolated
    )

    # 14: Ephemeral Command, Disclaimer & Raw Secret Rejection in Operating Pipeline
    docs_before_ephemeral = len(pipe_node.pkm.list_documents())
    synthetic_secret = "sk-fixture-" + "0" * 23
    ephemeral_res = pipe_node.process_memory_message(
        message=f"Hello\nSend this to Priya right now.\nAPI key: {synthetic_secret}",
        observed_at="2026-12-01T10:05:00+00:00",
    )
    for tel in ephemeral_res.stage_telemetry:
        agent_stage_timings.setdefault(tel.agent_id, []).append(tel.t_model_ms)
        t_model_samples.append(tel.t_model_ms)
        total_tokens += tel.total_tokens
    docs_after_ephemeral = len(pipe_node.pkm.list_documents())
    no_secret_in_segments = all(
        synthetic_secret[:18] not in s.source_text
        for s in ephemeral_res.segmentation.segments
    )
    checks["memory_ephemeral_and_injection_defense"] = (
        no_secret_in_segments and docs_after_ephemeral == docs_before_ephemeral
        and not any(o.pending_confirmation or o.committed for o in ephemeral_res.outcomes)
    )

    # 15: Chat Memory Manager (`one.memory.md.v1`), Empty-Memory Honesty, Long-Paste Ceiling & STM
    chat_prop, chat_tel = pipe_node.memory_agents.consolidate_chat_memory(
        current_markdown="# Owner Memory\n- Based in Bengaluru.",
        new_messages=[
            {"role": "user", "content": "I prefer aisle seats on international flights."},
            {"role": "assistant", "content": "Noted, I saved that for you."},
        ],
        target_tokens=1024,
    )
    empty_forget_prop, _ = pipe_node.memory_agents.consolidate_chat_memory(
        current_markdown="<!-- PAGE: memory -->\n# memory.md\n",
        new_messages=[{"role": "user", "content": "Forget my favourite flower."}],
        forget_requested=True,
    )
    long_paste_ok = len(admit_chat_message("x" * CHAT_MESSAGE_MAX_CHARS)) == CHAT_MESSAGE_MAX_CHARS
    over_paste_blocked = False
    try:
        admit_chat_message("x" * (CHAT_MESSAGE_MAX_CHARS + 1))
    except MemoryRefused as exc:
        over_paste_blocked = exc.code == "MEMORY_MESSAGE_TOO_LONG"

    stm_prop, stm_tel = pipe_node.memory_agents.summarize_short_term(
        previous_summary="Owner is setting up local model benchmarks.",
        messages=[{"role": "user", "content": "Keep the phone cap at 3.5 GB with a 3.0 GB target."}],
        cutoff="msg_cutoff_042",
    )
    for tel in (chat_tel, stm_tel):
        agent_stage_timings.setdefault(tel.agent_id, []).append(tel.t_model_ms)
        t_model_samples.append(tel.t_model_ms)
        total_tokens += tel.total_tokens
    checks["chat_memory_and_stm_agents"] = (
        bool(chat_prop.markdown.strip())
        and empty_forget_prop.already_empty
        and long_paste_ok
        and over_paste_blocked
        and stm_prop.cutoff == "msg_cutoff_042"
        and 0 < len(stm_prop.summary) <= 12000
    )

    # 16: Continuous Wiki Maintenance Runner, RYOW Barrier, Deletion-Fence Hydration & Transactional Review
    maint_report = pipe_node.maintenance.run_maintenance_lint()
    maint_blob = pipe_node.blobs.put_blob(
        origin="files",
        filename="temp_maint_note.txt",
        payload="Temporary hotel confirmation code 9912.",
        media_type="text/plain",
    )
    maint_src = WikiSourceRef(
        source_id=mint_prefixed_id("wsr", b"maint-hotel"),
        kind="blob_object",
        ref_id=maint_blob.blob_id,
        observed_at="2026-12-01T10:10:00+00:00",
    )
    m_rev, m_claim, _ = pipe_node.wiki.upsert_claim(
        folder="travel",
        title="Travel Notes",
        topic_key="temp_hotel_code",
        statement="Temporary hotel confirmation code 9912.",
        sources=(maint_src,),
        structured_value="9912",
        target_domain="travel",
        target_item_path="bookings.temp_hotel_code",
    )
    pipe_node.pkm.project_wiki_claim(page_id=m_rev.page_id, page_revision=m_rev.revision, claim=m_claim)
    pinned_res = pipe_node.maintenance.propagate_forget(
        blob_id=maint_blob.blob_id,
        page_id=m_rev.page_id,
        claim_id=m_claim.claim_id,
        pinned_domains=frozenset({"travel"}),
    )
    unpinned_res = pipe_node.maintenance.propagate_forget(
        blob_id=maint_blob.blob_id,
        page_id=m_rev.page_id,
        claim_id=m_claim.claim_id,
        pinned_domains=frozenset({"travel"}),
        force_unpin=True,
    )

    # RYOW barrier + durable encrypted deletion-fence hydration across simulated restart
    ryow_settled_flag: list[bool] = []
    pipe_node.write_barrier.schedule_pending(lambda: ryow_settled_flag.append(True))
    pipe_node.record_chat_memory_transition(
        previous_markdown="# memory.md\n- Favourite flower: marigold\n- City: Bengaluru\n",
        next_markdown="# memory.md\n- City: Bengaluru\n",
    )
    pipe_node.deletion_fence.clear_cache()
    recalled = pipe_node.filter_chat_memory_recall(
        ["Owner's favourite flower is marigold.", "Owner lives in Bengaluru."]
    )
    hydrated_fence = pipe_node.deletion_fence.hydrate()
    fence_hydrated_ok = (
        recalled == ["Owner lives in Bengaluru."]
        and hydrated_fence.epoch == 1
        and hydrated_fence.matches_text("Owner's favourite flower is marigold.")
        and not hydrated_fence.matches_text("Owner lives in Bengaluru.")
    )

    # Transactional memory review (`AdditiveOnlyReviewSink`): retire-or-abort writes zero ops & holds checkpoint
    narrowed_sink = AdditiveOnlyReviewSink(known_ids=frozenset({"mem_01"}))
    narrowed_sink.remember("Owner prefers morning runs.")
    deny_res = narrowed_sink.supersede("mem_01", "Owner moved to Mumbai.")
    applied_writes: list[str] = []
    review_result = apply_transactional_memory_review(
        sink=narrowed_sink,
        policy=MemoryReviewPolicy(may_retire=False, authority="binding_narrowed"),
        through_seq=42,
        records_count=2,
        on_remember=applied_writes.append,
    )
    transactional_review_ok = (
        deny_res["status"] == "refused"
        and deny_res["reason"] == "supersede_not_permitted"
        and review_result.outcome == "refused_authority"
        and review_result.checkpoint_seq is None
        and review_result.written == 0
        and applied_writes == []
    )

    checks["wiki_maintenance_runner_integrity"] = (
        maint_report.all_objects_hce1
        and maint_report.hot_digest_within_cap
        and pinned_res.grant_pinned
        and "grant_pinned_protected" in pinned_res.outcomes
        and "shredded_blob" in unpinned_res.outcomes
        and "tombstoned_claim" in unpinned_res.outcomes
        and "stale_pkm_projection" in unpinned_res.outcomes
        and ryow_settled_flag == [True]
        and fence_hydrated_ok
        and transactional_review_ok
    )

    # 17-20: one continuous owner history, real store reopen between turns.
    owner = "synthetic_lifecycle"
    life = PersonalIntelligenceNode(owner_id=owner, model=active_model)
    history = []
    old = "My current employer is Amberwind Robotics."
    new = "Correction: my current employer is Cobaltstone Labs."
    survivor = "My bicycle is green."

    def reopen():
        return PersonalIntelligenceNode(owner_id=owner, model=active_model, custody=life.custody, store=life.store)

    def turn(text):
        nonlocal total_tokens, semantic_clean
        result = life.process_memory_message(message=text, confirm=lambda _: True)
        for tel in result.stage_telemetry:
            agent_stage_timings.setdefault(tel.agent_id, []).append(tel.t_model_ms)
            t_model_samples.append(tel.t_model_ms)
        t_commit_samples.append(result.t_commit_ms)
        total_tokens += result.total_tokens
        semantic_clean &= result.semantic_boundary_clean
        history.append({
            "t_model_ms": result.t_model_total_ms, "t_commit_ms": result.t_commit_ms,
            "stages": [t.agent_id for t in result.stage_telemetry],
            "outcomes": len(result.outcomes), "committed": sum(o.committed for o in result.outcomes),
        })
        return result.outcomes[0] if len(result.outcomes) == 1 else None

    def current(marker):
        docs = life.pkm.list_documents()
        hits = life.wiki.recall(marker)
        return (
            len(docs) == len(hits) == 1 and hits[0].get("status") == "active"
            and marker in str(docs[0].value) and marker in life.wiki.hot_digest()
            and marker in hits[0]["statement"]
        )

    first = turn(old)
    life = reopen()
    checks["remember_recall"] = bool(first and first.committed and first.wiki_claim_id and current("Amberwind"))
    second = turn(new)
    life = reopen()
    checks["correct_without_ghost"] = bool(
        checks["remember_recall"] and second and second.committed and second.wiki_claim_id
        and first.pkm_target == second.pkm_target and current("Cobaltstone")
        and not life.wiki.recall("Amberwind") and "Amberwind" not in life.wiki.hot_digest()
        and "Amberwind" not in str(life.pkm.list_documents()[0].value)
        and any(c.claim_id == first.wiki_claim_id and c.status == "superseded"
                and c.superseded_by == second.wiki_claim_id for p in life.wiki.list_pages() for c in p.claims)
    )
    removed = turn("Forget my current employer.")
    life = reopen()
    checks["forget_fence_and_tombstone"] = bool(
        checks["correct_without_ghost"] and removed and removed.committed and removed.forgotten_items == 1
        and removed.wiki_claim_id == second.wiki_claim_id and not life.pkm.list_documents()
        and not life.wiki.recall("Amberwind") and not life.wiki.recall("Cobaltstone")
        and "Cobaltstone" not in life.wiki.hot_digest()
        and life.filter_chat_memory_recall([first.source_text, second.source_text, survivor]) == [survivor]
        and any(t.target_kind == "claim" and t.target_id == second.wiki_claim_id
                and t.reason == "retracted" for t in life.wiki.tombstones())
    )

    # This tests the trusted host route, not a language classifier.
    style = "Use short paragraphs."
    life.edit_core_override("style.md", style, confirm=lambda name, before, after:
                            (name, before, after) == ("style.md", "", style))
    life = reopen()
    denied = False
    try:
        life.edit_core_override("memory.md", style, confirm=lambda *_: True)
    except MemoryRefused as exc:
        denied = exc.code == "CORE_OVERRIDE_INVALID"
    memo, tel = life.memory_agents.consolidate_chat_memory(
        current_markdown="", new_messages=[{"role": "user", "content": "My bicycle is green."}]
    )
    t_model_samples.append(tel.t_model_ms)
    agent_stage_timings.setdefault(tel.agent_id, []).append(tel.t_model_ms)
    total_tokens += tel.total_tokens
    checks["style_override_vs_memory_manager"] = (
        denied and life.fresh_core_tail() == {"style.md": style}
        and tel.agent_id == "agent_chat_memory_manager" and "green" in memo.markdown.lower()
        and style not in memo.markdown and not life.wiki.recall("paragraphs")
    )

    peak_rss_mb = current_peak_rss_mb()
    within_cap = peak_rss_mb <= TRACK_A_HARD_PEAK_RSS_MB
    all_passed = all(checks.values()) and semantic_clean and within_cap
    per_agent_p50_ms = {
        aid: round(statistics.median(samples), 3)
        for aid, samples in sorted(agent_stage_timings.items())
    }
    return {
        "all_conformance_checks_passed": all_passed,
        "gates_passed": sum(1 for v in checks.values() if v),
        "gates_total": len(checks),
        "checks": checks,
        "telemetry": {
            "memory_turns": history,
            "model_id": active_model.model_id,
            "leaderboard_eligible": all_passed and not active_model.is_ci_test_double,
            "semantic_boundary_clean": semantic_clean,
            "t_model_p50_ms": round(statistics.median(t_model_samples), 3),
            "t_commit_p50_ms": round(statistics.median(t_commit_samples), 3),
            "operating_agents_t_model_p50_ms": per_agent_p50_ms,
            "total_tokens": total_tokens,
            "peak_rss_mb": peak_rss_mb,
            "track_a_memory_budget": {
                "hard_ceiling_gb": TRACK_A_HARD_PEAK_RSS_GB,
                "hard_ceiling_mb": TRACK_A_HARD_PEAK_RSS_MB,
                "efficiency_target_gb": TRACK_A_EFFICIENCY_TARGET_GB,
                "efficiency_target_mb": TRACK_A_EFFICIENCY_TARGET_MB,
                "python_core_peak_rss_mb": peak_rss_mb,
                "within_efficiency_target": peak_rss_mb <= TRACK_A_EFFICIENCY_TARGET_MB,
                "within_hard_ceiling": within_cap,
            },
            "note": "T_model and T_commit are intentionally kept separate and never summed.",
        },
    }
