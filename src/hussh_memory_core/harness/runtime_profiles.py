# SPDX-License-Identifier: Apache-2.0
"""Dual Runtime-Profile Evaluation Harness: Desktop Local Model + Completely Offline Air-Gapped On-Device."""

from __future__ import annotations

import socket
import statistics
import tempfile
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from ..custody import CustodyRefused, OwnerKeyCustody
from ..memory import (
    FileSystemCasStore,
    KeywordBaselineRetriever,
    MemoryRefused,
    RetrievalBenchmarkCase,
    WikiSourceRef,
    evaluate_retriever_baseline,
    mint_prefixed_id,
)
from ..pchp import WS_CLOSE_POLICY_VIOLATION, PchpRefused, PuppyRelayError, pair_local_puppy_relay
from ..runtime import (
    DeterministicCiDoubleModel,
    LocalModelPort,
    LocalModelRefused,
    PersonalIntelligenceNode,
    TrustedComputerRelayWorker,
    assert_loopback_endpoint,
)
from .conformance import (
    TRACK_A_EFFICIENCY_TARGET_GB,
    TRACK_A_EFFICIENCY_TARGET_MB,
    TRACK_A_HARD_PEAK_RSS_GB,
    TRACK_A_HARD_PEAK_RSS_MB,
    current_peak_rss_mb,
)


class OfflineNetworkBlocked(PermissionError):
    """Raised when any outbound socket or HTTP request executes inside the air-gapped offline profile."""

    def __init__(self, target: str) -> None:
        self.code = "OFFLINE_NETWORK_EGRESS_FORBIDDEN"
        super().__init__(f"{self.code}: blocked network call to {target}")


class AirGapNetworkGuard:
    """Process-scoped guard proving zero outbound network activity during completely offline runs."""

    def __init__(self) -> None:
        self.egress_attempts: list[str] = []

    @contextmanager
    def enforce(self) -> Iterator[AirGapNetworkGuard]:
        orig_connect = socket.socket.connect
        orig_connect_ex = socket.socket.connect_ex
        orig_create = socket.create_connection
        orig_urlopen = urllib.request.urlopen
        guard = self

        def _blocked_connect(sock: Any, address: Any) -> Any:
            target = f"socket.connect({address!r})"
            guard.egress_attempts.append(target)
            raise OfflineNetworkBlocked(target)

        def _blocked_connect_ex(sock: Any, address: Any) -> Any:
            target = f"socket.connect_ex({address!r})"
            guard.egress_attempts.append(target)
            raise OfflineNetworkBlocked(target)

        def _blocked_create(address: Any, *args: Any, **kwargs: Any) -> Any:
            target = f"socket.create_connection({address!r})"
            guard.egress_attempts.append(target)
            raise OfflineNetworkBlocked(target)

        def _blocked_urlopen(url: Any, *args: Any, **kwargs: Any) -> Any:
            target = f"urllib.urlopen({url!r})"
            guard.egress_attempts.append(target)
            raise OfflineNetworkBlocked(target)

        socket.socket.connect = _blocked_connect  # type: ignore[method-assign]
        socket.socket.connect_ex = _blocked_connect_ex  # type: ignore[method-assign]
        socket.create_connection = _blocked_create
        urllib.request.urlopen = _blocked_urlopen
        try:
            yield self
        finally:
            socket.socket.connect = orig_connect  # type: ignore[method-assign]
            socket.socket.connect_ex = orig_connect_ex  # type: ignore[method-assign]
            socket.create_connection = orig_create
            urllib.request.urlopen = orig_urlopen


def run_desktop_local_model_profile(
    *,
    model: LocalModelPort | None = None,
    store_dir: Path | None = None,
) -> dict[str, Any]:
    """Evaluate the computer local-model path (loopback guard, Puppy Relay, 6-agent pipeline, private repair)."""
    active_model: LocalModelPort = model or DeterministicCiDoubleModel()
    owner_id = "owner_desktop_profile_01"
    master_key = OwnerKeyCustody.deterministic_for_tests(owner_id, passphrase="desktop-profile-seed").master_key

    with tempfile.TemporaryDirectory(prefix="hussh_desktop_profile_") as tmp:
        root = store_dir or Path(tmp)
        cas = FileSystemCasStore(root)
        node = PersonalIntelligenceNode.open_in_cas(
            owner_id=owner_id,
            master_key=master_key,
            store=cas,
            model=active_model,
        )

        checks: dict[str, bool] = {}
        t_model_samples: list[float] = []
        t_commit_samples: list[float] = []

        # 1. Loopback guard + non-loopback cloud refusal
        loopback_ok = assert_loopback_endpoint("http://127.0.0.1:1234/v1") == "http://127.0.0.1:1234/v1"
        cloud_blocked = False
        try:
            assert_loopback_endpoint("https://api.example.com/v1")
        except LocalModelRefused:
            cloud_blocked = True
        checks["loopback_only_guard"] = loopback_ok and cloud_blocked

        # 2. 4-stage pipeline on real filesystem CAS with auto-persisted keyring
        pipe_res = node.process_memory_message(
            message="My current employer is Solis Aerospace.\nMy base salary is 260000 USD per year.",
            confirm=lambda _: True,
            observed_at="2026-12-20T09:00:00+00:00",
        )
        for tel in pipe_res.stage_telemetry:
            t_model_samples.append(tel.t_model_ms)
        t_commit_samples.append(pipe_res.t_commit_ms)
        checks["desktop_pipeline_and_sensitivity_isolation"] = (
            pipe_res.semantic_boundary_clean
            and any(o.committed and o.pkm_target == "career.employment.current_employer" for o in pipe_res.outcomes)
            and "salary" not in node.wiki.hot_digest().lower()
        )

        # 3. Cold reopen strictly from filesystem CAS + master_key (zero manual snapshot files)
        reopened = PersonalIntelligenceNode.open_in_cas(
            owner_id=owner_id,
            master_key=master_key,
            store=FileSystemCasStore(root),
            model=active_model,
        )
        emp_doc = reopened.pkm.get_document_optional("career", "employment.current_employer")
        checks["desktop_cold_reopen_without_manual_snapshot"] = emp_doc is not None and "Solis Aerospace" in str(
            emp_doc.value
        )

        # 4. Track B Sealed Puppy Relay end-to-end synthesis + direction/epoch security
        crt, dat, _ = reopened.data_door.approve_grant(
            requester_id="verifier.desktop.example",
            scopes=("story.career.current_employer",),
            purpose="Desktop local model relay test",
            ttl_seconds=1800,
        )
        phone_ep, comp_ep = pair_local_puppy_relay(owner_id=owner_id)
        worker = TrustedComputerRelayWorker(endpoint=comp_ep, model=active_model)
        ans = reopened.answer_pchp_request(
            dat_handle=dat,
            requester_id="verifier.desktop.example",
            requested_scopes=("story.career.current_employer",),
            question="Confirm employer over desktop relay.",
            thread_id="thr_desktop_01",
            idempotency_key="desktop_req_01",
            puppy_relay=(phone_ep, worker),
        )
        t_model_samples.append(ans.trace.t_model_ms)
        t_commit_samples.append(ans.trace.t_commit_ms)
        direction_refused = False
        try:
            comp_ep.seal_frame("inference.request", {"forged": True})
        except PuppyRelayError as exc:
            direction_refused = (
                exc.code == "RELAY_DIRECTION_VIOLATION" and exc.ws_close_code == WS_CLOSE_POLICY_VIOLATION
            )
        reopened.data_door.revoke_grant(crt.grant_id)
        checks["desktop_sealed_puppy_relay"] = (
            ans.trace.track == "track_b_puppy_relay"
            and ans.trace.relay_frames_exchanged == 2
            and "Solis Aerospace" in ans.answer
            and direction_refused
        )

        # 5. Atomic reclassify-to-private repair across desktop store
        reclass = reopened.reclassify_to_private(domain="career", item_path="employment.current_employer")
        owner_hits = reopened.recall_owner_facts("Solis", verify_owner=lambda uid: uid == owner_id)
        checks["desktop_reclassify_to_private"] = (
            reclass.local_only
            and not reclass.exposure_eligibility
            and "Solis Aerospace" not in reopened.wiki.hot_digest()
            and not reopened.wiki.recall("Solis")
            and any("Solis Aerospace" in str(h["value"]) for h in owner_hits)
        )

        maint = reopened.maintenance.run_maintenance_lint()
        checks["desktop_all_objects_hce1_healthy"] = maint.healthy and maint.all_objects_hce1

        passed = all(checks.values())
        return {
            "profile": "desktop_local_model",
            "passed": passed,
            "inference_mode": "ci_deterministic_double" if active_model.is_ci_test_double else "lmstudio_loopback",
            "model_id": active_model.model_id,
            "leaderboard_eligible": passed and not active_model.is_ci_test_double,
            "checks": checks,
            "telemetry": {
                "t_model_p50_ms": round(statistics.median(t_model_samples), 3) if t_model_samples else 0.0,
                "t_commit_p50_ms": round(statistics.median(t_commit_samples), 3) if t_commit_samples else 0.0,
                "peak_rss_mb": current_peak_rss_mb(),
            },
        }


def run_completely_offline_profile(*, store_dir: Path | None = None) -> dict[str, Any]:
    """Evaluate the strictly air-gapped on-device path with blocked sockets, restarts, and resurrection attacks."""
    owner_id = "owner_offline_profile_01"
    master_key = OwnerKeyCustody.deterministic_for_tests(owner_id, passphrase="offline-profile-seed").master_key
    offline_model = DeterministicCiDoubleModel()
    guard = AirGapNetworkGuard()
    checks: dict[str, bool] = {}

    with tempfile.TemporaryDirectory(prefix="hussh_offline_profile_") as tmp:
        root = store_dir or Path(tmp)
        with guard.enforce():
            # Negative control: verify the air-gap guard itself blocks an outbound attempt, then clear counter.
            guard_active = False
            try:
                urllib.request.urlopen("https://example.invalid/ping", timeout=1.0)
            except OfflineNetworkBlocked:
                guard_active = True
            guard.egress_attempts.clear()
            checks["air_gap_guard_negative_control"] = guard_active

            # 1. Initialize purely offline with CAS-bound keyring persistence
            node = PersonalIntelligenceNode.open_in_cas(
                owner_id=owner_id,
                master_key=master_key,
                store=FileSystemCasStore(root),
                model=offline_model,
            )

            # 2. Raw blob containing synthetic credential & card -> recall must screen AND prevent oracle match
            synth_token = "AI" + "za" + "fake0" * 7
            synth_card = "4111 1111 1111 1111"
            raw_blob_desc = node.blobs.put_blob(
                origin="connector:mail_gateway",
                filename="billing_statement.txt",
                payload=(
                    f"Monthly gym invoice at Aurora Fitness. Backup key {synth_token} and card {synth_card} on file."
                ),
                media_type="text/plain",
                observed_at="2026-12-21T08:00:00+00:00",
            )
            recalled_gym = node.wiki.recall("Aurora Fitness")
            recalled_oracle = node.wiki.recall(synth_token)
            checks["raw_blob_recall_secret_screened"] = (
                len(recalled_gym) == 1
                and synth_token not in recalled_gym[0]["excerpt"]
                and synth_card not in recalled_gym[0]["excerpt"]
                and "[REDACTED_SECRET]" in recalled_gym[0]["excerpt"]
                and recalled_gym[0]["redacted_secret_spans"] >= 2
                and recalled_oracle == []
            )

            # 3. Overflow hot_digest past 8,000 chars with old 'alpha_*' pages + one newest 'zebra_priority' page
            src_base = WikiSourceRef(
                source_id=mint_prefixed_id("wsr", b"offline-overflow-src"),
                kind="owner_direct",
                ref_id="offline_turn_01",
                observed_at="2026-12-01T00:00:00+00:00",
            )
            for idx in range(18):
                node.wiki.upsert_claim(
                    folder=f"alpha_{idx:02d}",
                    title=f"Archive Note {idx:02d}",
                    topic_key=f"archive_fact_{idx:02d}",
                    statement=f"Historical archive detail {idx:02d}: " + ("filler context " * 32),
                    sources=(src_base,),
                    observed_at=f"2026-01-{(idx % 28) + 1:02d}T00:00:00+00:00",
                )
            node.wiki.upsert_claim(
                folder="zebra_critical",
                title="Zebra Priority Note",
                topic_key="zebra_urgent_preference",
                statement="Owner carries an EpiPen for severe shellfish allergy.",
                sources=(src_base,),
                observed_at="2026-12-28T12:00:00+00:00",
            )
            hot = node.wiki.hot_digest()
            checks["hot_digest_recency_beats_alphabetical_cutoff"] = (
                len(hot) <= 8_000 and "Zebra Priority Note" in hot and "EpiPen" in hot
            )

            # 4. Shared page with ordinary sibling + misclassified sensitive fact -> atomic reclassify_to_private
            shared_src = WikiSourceRef(
                source_id=mint_prefixed_id("wsr", b"offline-shared-src"),
                kind="owner_direct",
                ref_id="offline_turn_02",
                observed_at="2026-12-28T13:00:00+00:00",
            )
            rev_ok, claim_ok, _ = node.wiki.upsert_claim(
                folder="personal",
                title="Daily Life",
                topic_key="dietary_style",
                statement="Owner prefers filter coffee every morning.",
                sources=(shared_src,),
                structured_value="filter coffee",
                target_domain="prefs",
                target_item_path="dietary.beverage",
                observed_at="2026-12-28T13:00:00+00:00",
            )
            node.pkm.project_wiki_claim(page_id=rev_ok.page_id, page_revision=rev_ok.revision, claim=claim_ok)
            rev_sens, claim_sens, _ = node.wiki.upsert_claim(
                folder="personal",
                title="Daily Life",
                topic_key="clinic_note",
                statement="Undergoing outpatient cardiology monitoring at St Jude Clinic.",
                sources=(shared_src,),
                structured_value="outpatient cardiology monitoring at St Jude Clinic",
                target_domain="prefs",
                target_item_path="notes.clinic_visit",
                observed_at="2026-12-28T13:05:00+00:00",
            )
            node.pkm.project_wiki_claim(page_id=rev_sens.page_id, page_revision=rev_sens.revision, claim=claim_sens)

            # Active Data Door grant must block reclassification fail-closed before mutation
            crt_pin, _, _ = node.data_door.approve_grant(
                requester_id="partner.prefs.example",
                scopes=("prefs.dietary.restrictions",),
                purpose="Pin prefs domain",
                ttl_seconds=600,
            )
            pin_blocked = False
            try:
                node.reclassify_to_private(domain="prefs", item_path="notes.clinic_visit")
            except MemoryRefused as exc:
                pin_blocked = exc.code == "PKM_GRANT_PINNED"
            node.data_door.revoke_grant(crt_pin.grant_id)

            reclass_receipt = node.reclassify_to_private(domain="prefs", item_path="notes.clinic_visit")
            sibling_doc = node.pkm.get_document_optional("prefs", "dietary.beverage")
            reclassified_doc = node.pkm.get_document_optional("prefs", "notes.clinic_visit")
            owner_private_hits = node.recall_owner_facts("cardiology", verify_owner=lambda uid: uid == owner_id)
            checks["atomic_reclassify_to_private_and_negative_control"] = (
                pin_blocked
                and reclass_receipt.local_only
                and not reclass_receipt.exposure_eligibility
                and "cardiology" not in node.wiki.hot_digest().lower()
                and not node.wiki.recall("cardiology")
                and "filter coffee" in node.wiki.hot_digest().lower()
                and sibling_doc is not None
                and sibling_doc.exposure_eligibility
                and reclassified_doc is not None
                and reclassified_doc.local_only
                and not reclassified_doc.exposure_eligibility
                and any("cardiology" in str(h["value"]).lower() for h in owner_private_hits)
            )

            # 5. Capture Tuesday pre-erasure keyring snapshot AND retained blob ciphertext BEFORE erasure
            surviving_blob = node.blobs.put_blob(
                origin="files",
                filename="offline_handbook.txt",
                payload="Owner keeps emergency trail map in backpack pocket.",
                media_type="text/plain",
                observed_at="2026-12-28T13:10:00+00:00",
            )
            tuesday_snapshot = node.custody.export_keyring_snapshot()
            raw_blob_path = f"blobs/{raw_blob_desc.blob_id}.hce"
            retained_blob_ct = node.store.raw_bytes_for_audit(raw_blob_path)
            assert retained_blob_ct is not None

            # 6. Erase the raw blob AND the reclassified PKM record
            blob_tb = node.blobs.forget_blob(raw_blob_desc.blob_id)
            pkm_shredded = node.pkm.forget_document("prefs", "notes.clinic_visit")
            checks["erasure_creates_durable_blob_and_pkm_tombstones"] = (
                blob_tb.target_kind == "blob"
                and pkm_shredded == 1
                and node.blobs.is_tombstoned(raw_blob_desc.blob_id)
                and node.pkm.is_tombstoned("prefs", "notes.clinic_visit")
            )

            # 7. Cold restart strictly from disk + master_key (zero in-memory state!)
            reopened = PersonalIntelligenceNode.open_in_cas(
                owner_id=owner_id,
                master_key=master_key,
                store=FileSystemCasStore(root),
                model=offline_model,
            )
            checks["durable_tombstones_survive_cold_restart"] = (
                reopened.blobs.is_tombstoned(raw_blob_desc.blob_id)
                and reopened.pkm.is_tombstoned("prefs", "notes.clinic_visit")
                and reopened.blobs.get_blob(surviving_blob.blob_id).text.startswith("Owner keeps emergency")
                and reopened.pkm.get_document_optional("prefs", "dietary.beverage") is not None
            )

            # 8. Stale Tuesday snapshot resurrection attack: reconcile old snapshot against post-erasure store
            reconcile_stats = reopened.custody.reconcile_keyring_snapshot(tuesday_snapshot)
            resurrection_blocked = False
            try:
                reopened.custody.open(
                    namespace="blobs",
                    item_id=raw_blob_desc.blob_id,
                    object_path=raw_blob_path,
                    blob=retained_blob_ct,
                )
            except CustodyRefused as exc:
                resurrection_blocked = exc.code == "CUSTODY_KEY_ERASED"

            # Even restoring Tuesday snapshot directly into a fresh node against the CAS store must fail closed!
            fresh_from_tuesday = OwnerKeyCustody.restore_keyring_snapshot(master_key, tuesday_snapshot)
            node_from_tuesday = PersonalIntelligenceNode(
                owner_id=owner_id,
                model=offline_model,
                custody=fresh_from_tuesday,
                store=FileSystemCasStore(root),
            )
            direct_resurrection_blocked = False
            try:
                node_from_tuesday.custody.open(
                    namespace="blobs",
                    item_id=raw_blob_desc.blob_id,
                    object_path=raw_blob_path,
                    blob=retained_blob_ct,
                )
            except CustodyRefused as exc:
                direct_resurrection_blocked = exc.code == "CUSTODY_KEY_ERASED"

            checks["stale_snapshot_resurrection_blocked"] = (
                reconcile_stats["blocked_erased_keys"] >= 2
                and resurrection_blocked
                and direct_resurrection_blocked
                and node_from_tuesday.blobs.get_blob(surviving_blob.blob_id).descriptor.blob_id
                == surviving_blob.blob_id
            )

            # 9. Pluggable Retriever benchmark scorecard (purely offline)
            bench_cases = (
                RetrievalBenchmarkCase(
                    case_id="zebra_allergy",
                    query="shellfish allergy EpiPen",
                    expected_substrings=("EpiPen",),
                ),
                RetrievalBenchmarkCase(
                    case_id="morning_beverage",
                    query="filter coffee",
                    expected_substrings=("filter coffee",),
                ),
                RetrievalBenchmarkCase(
                    case_id="trail_map_blob",
                    query="emergency trail map",
                    expected_substrings=("trail map",),
                    forbidden_substrings=(synth_token, synth_card),
                ),
            )
            blob_views = [reopened.blobs.get_blob(d.blob_id) for d in reopened.blobs.list_blobs() if d.origin != "wiki"]
            retrieval_report = evaluate_retriever_baseline(
                retriever=KeywordBaselineRetriever(),
                pages=reopened.wiki.list_pages(),
                blobs=blob_views,
                cases=bench_cases,
            )
            checks["offline_retrieval_baseline_benchmark"] = (
                retrieval_report.recall_at_k == 1.0 and retrieval_report.secret_leak_count == 0
            )

            # 10. Ciphertext-at-rest + zero network egress + mobile RAM cap
            maint = reopened.maintenance.run_maintenance_lint()
            raw_keys = reopened.store.list_keys()
            no_plaintext_on_disk = all(
                b"cardiology" not in (reopened.store.raw_bytes_for_audit(k) or b"").lower()
                and b"EpiPen" not in (reopened.store.raw_bytes_for_audit(k) or b"")
                for k in raw_keys
            )
            peak_rss_mb = current_peak_rss_mb()
            checks["offline_ciphertext_and_zero_egress"] = (
                maint.healthy
                and maint.all_objects_hce1
                and no_plaintext_on_disk
                and len(guard.egress_attempts) == 0
                and peak_rss_mb <= TRACK_A_HARD_PEAK_RSS_MB
            )

            # Also verify PCHP never leaks the reclassified/erased PKM record
            _, h_check, _ = reopened.data_door.approve_grant(
                requester_id="audit.offline.example",
                scopes=("prefs.dietary.restrictions",),
                purpose="Verify erased/private exclusion",
                ttl_seconds=300,
            )
            no_private_leak_in_pchp = True
            try:
                env, env_key = reopened.data_door.read_scoped(
                    dat_handle=h_check,
                    requester_id="audit.offline.example",
                    requested_scopes=("prefs.dietary.restrictions",),
                )
                opened_env = env.open_with_session_key(env_key)
                no_private_leak_in_pchp = "cardiology" not in str(opened_env).lower()
            except PchpRefused:
                no_private_leak_in_pchp = True
            checks["offline_pchp_private_exclusion"] = no_private_leak_in_pchp

    passed = all(checks.values())
    return {
        "profile": "completely_offline",
        "passed": passed,
        "network_egress_attempts": len(guard.egress_attempts),
        "checks": checks,
        "retrieval_baseline": {
            "retriever_name": retrieval_report.retriever_name,
            "cases_total": retrieval_report.cases_total,
            "recall_at_k": retrieval_report.recall_at_k,
            "mrr": retrieval_report.mrr,
            "secret_leak_count": retrieval_report.secret_leak_count,
            "t_retrieve_p50_ms": retrieval_report.t_retrieve_p50_ms,
        },
        "track_a_memory_budget": {
            "hard_ceiling_gb": TRACK_A_HARD_PEAK_RSS_GB,
            "hard_ceiling_mb": TRACK_A_HARD_PEAK_RSS_MB,
            "efficiency_target_gb": TRACK_A_EFFICIENCY_TARGET_GB,
            "efficiency_target_mb": TRACK_A_EFFICIENCY_TARGET_MB,
            "python_core_peak_rss_mb": peak_rss_mb,
            "within_efficiency_target": peak_rss_mb <= TRACK_A_EFFICIENCY_TARGET_MB,
            "within_hard_ceiling": peak_rss_mb <= TRACK_A_HARD_PEAK_RSS_MB,
        },
    }


def run_dual_runtime_profiles(
    *,
    model: LocalModelPort | None = None,
    base_dir: Path | None = None,
) -> dict[str, Any]:
    """Run both under-tested profiles (Desktop Local Model + Completely Offline) and return combined proof."""
    desktop = run_desktop_local_model_profile(
        model=model,
        store_dir=(base_dir / "desktop_local") if base_dir else None,
    )
    offline = run_completely_offline_profile(
        store_dir=(base_dir / "completely_offline") if base_dir else None,
    )
    return {
        "all_profiles_passed": bool(desktop["passed"] and offline["passed"]),
        "profiles": {
            "desktop_local_model": desktop,
            "completely_offline": offline,
        },
    }
