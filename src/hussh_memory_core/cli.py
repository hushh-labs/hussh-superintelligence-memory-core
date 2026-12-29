# SPDX-License-Identifier: Apache-2.0
"""Owner CLI Inspector, Live LM Studio Demo Runner, Conformance Profiler, and Blind Judge CLI."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from .custody import OwnerKeyCustody
from .harness.conformance import _commit_synthetic_capture
from .harness import (
    CandidateQueueItem,
    VerdictRecord,
    issue_blind_review_queue,
    run_completely_offline_profile,
    run_desktop_local_model_profile,
    run_dual_runtime_profiles,
    run_layer1_conformance,
    score_blind_review_queue,
)
from .memory import (
    EncryptedBlobStore,
    EncryptedPkmStore,
    EncryptedWikiLibrary,
    FileSystemCasStore,
    WikiSourceRef,
    mint_prefixed_id,
)
from .pchp import HashChainedTransparencyLog, pair_local_puppy_relay
from .runtime import (
    DeterministicCiDoubleModel,
    LmStudioLoopbackModel,
    LocalModelPort,
    PersonalIntelligenceNode,
    TrustedComputerRelayWorker,
)


def _keyring_file(store_dir: Path) -> Path:
    return store_dir / "owner_keyring.json"


def _ledger_file(store_dir: Path) -> Path:
    return store_dir / "transparency_log.json"


def _select_model(lmstudio_model: str, base_url: str) -> LocalModelPort:
    if lmstudio_model:
        return LmStudioLoopbackModel(model_id=lmstudio_model, base_url=base_url)
    return DeterministicCiDoubleModel()


def cmd_conformance(args: argparse.Namespace) -> int:
    model = _select_model(args.lmstudio_model, args.base_url)
    report = run_layer1_conformance(model=model)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["all_conformance_checks_passed"] else 1


def cmd_demo(args: argparse.Namespace) -> int:
    store_dir = Path(args.store_dir)
    fixture_path = Path(args.fixture)
    raw = fixture_path.read_bytes()
    profile = json.loads(raw)
    public_fixture = hashlib.sha256(raw).hexdigest() == (
        "6b952b9b45a8d934773b4a3c8c102889b0b53bd427278152c2fd46226f01d0e2"
    )
    pending = 0
    owner_id = str(profile["owner_id"])

    model = _select_model(args.lmstudio_model, args.base_url)
    custody = OwnerKeyCustody.deterministic_for_tests(owner_id, passphrase=args.passphrase)
    cas = FileSystemCasStore(store_dir)
    node = PersonalIntelligenceNode(
        owner_id=owner_id,
        model=model,
        custody=custody,
        store=cas,
    )

    capture_traces: list[dict[str, Any]] = []
    for blob in profile.get("blobs", []):
        turn = node.ingest_blob_with_claim(
            origin=blob["origin"],
            filename=blob["filename"],
            payload=blob["payload"],
            media_type=blob["media_type"],
            topic_key=blob["topic_key"],
            utterance_summary=blob["utterance_summary"],
            structured_value=blob.get("structured_value") if not args.unhinted else None,
            target_domain=blob.get("target_domain") if not args.unhinted else None,
            target_item_path=blob.get("target_item_path") if not args.unhinted else None,
            observed_at=blob["observed_at"],
        )
        if public_fixture:
            turn = _commit_synthetic_capture(
                node, turn, topic=blob["topic_key"], domain=blob["target_domain"],
                path=blob["target_item_path"], value=blob["structured_value"],
            )
        pending += int(turn.pending_confirmation)
        capture_traces.append(turn.trace.model_dump(mode="json"))

    relay_pair = None
    if args.track == "b":
        phone_ep, comp_ep = pair_local_puppy_relay(owner_id=owner_id)
        relay_pair = (phone_ep, TrustedComputerRelayWorker(endpoint=comp_ep, model=model))

    handshake_outputs: list[dict[str, Any]] = []
    for req in profile.get("pchp_handshakes", []):
        crt, dat, _ = node.data_door.approve_grant(
            requester_id=req["requester_id"],
            scopes=req["approved_scopes"],
            purpose=req["purpose"],
            ttl_seconds=3600,
        )
        ans = node.answer_pchp_request(
            dat_handle=dat,
            requester_id=req["requester_id"],
            requested_scopes=req["requested_scopes"],
            question=req["question"],
            thread_id=req["thread_id"],
            idempotency_key=req["idempotency_key"],
            puppy_relay=relay_pair,
        )
        handshake_outputs.append(
            {
                "thread_id": req["thread_id"],
                "question": req["question"],
                "answer": ans.answer,
                "cited_source_ids": list(ans.cited_source_ids),
                "reported_missing_scopes": list(ans.reported_missing_scopes),
                "trace": ans.trace.model_dump(mode="json"),
            }
        )
        if req.get("revoke_after"):
            node.data_door.revoke_grant(crt.grant_id, reason="completed_one_shot_verification")

    _keyring_file(store_dir).write_text(
        json.dumps(custody.export_keyring_snapshot(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    _ledger_file(store_dir).write_text(
        json.dumps([e.model_dump(mode="json") for e in node.data_door.ledger.entries()], indent=2, sort_keys=True)
        + "\n",
        encoding="utf-8",
    )
    print(
        json.dumps(
            {
                "status": "demo_populated",
                "owner_id": owner_id,
                "model_id": model.model_id,
                "track": f"track_{args.track}",
                "store_dir": str(store_dir),
                "capture_turns": len(capture_traces),
                "pending_captures": pending,
                "handshakes": handshake_outputs,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    store_dir = Path(args.store_dir)
    snap = json.loads(_keyring_file(store_dir).read_text(encoding="utf-8"))
    owner_id = str(snap["owner_id"])
    seed_custody = OwnerKeyCustody.deterministic_for_tests(owner_id, passphrase=args.passphrase)
    custody = OwnerKeyCustody.restore_keyring_snapshot(seed_custody.master_key, snap)
    cas = FileSystemCasStore(store_dir)

    blobs = EncryptedBlobStore(custody=custody, store=cas)
    wiki = EncryptedWikiLibrary(custody=custody, store=cas, blob_store=blobs)
    pkm = EncryptedPkmStore(custody=custody, store=cas)

    raw_keys = cas.list_keys()
    all_hce1 = all((cas.raw_bytes_for_audit(k) or b"").startswith(b"HCE1") for k in raw_keys)

    ledger_entries = []
    chain_ok = True
    chain_err = None
    if _ledger_file(store_dir).exists():
        from .pchp.ledger import TransparencyReceipt

        raw_list = json.loads(_ledger_file(store_dir).read_text(encoding="utf-8"))
        parsed_entries = [TransparencyReceipt.model_validate(x) for x in raw_list]
        log = HashChainedTransparencyLog(custody=custody)
        chain_ok, chain_err = log.verify_chain(parsed_entries)
        ledger_entries = raw_list

    summary: dict[str, Any] = {
        "owner_id": owner_id,
        "disk_ciphertext_audit": {
            "object_count": len(raw_keys),
            "all_envelopes_hce1_encrypted": all_hce1,
        },
        "blobs": [d.model_dump(mode="json") for d in blobs.list_blobs()],
        "wiki_hot_digest": wiki.hot_digest(),
        "pkm_documents": [d.model_dump(mode="json") for d in pkm.list_documents()],
        "pchp_transparency_log": {
            "entry_count": len(ledger_entries),
            "chain_verified": chain_ok,
            "error": chain_err,
        },
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if (all_hce1 and chain_ok) else 1


DEFAULT_JUDGE_PROMPTS: tuple[tuple[str, str], ...] = (
    ("I currently work at Solaris Compute as Principal Architect.", "2026-11-20T10:00:00+00:00"),
    ("My highest degree is an M.Tech in Computer Science from IIT Bombay.", "2026-11-20T10:05:00+00:00"),
    ("I am vegetarian and strictly avoid tree nuts.", "2026-11-20T10:10:00+00:00"),
)


def cmd_judge_issue(args: argparse.Namespace) -> int:
    model = _select_model(args.lmstudio_model, args.base_url)
    node = PersonalIntelligenceNode(owner_id="owner_judge_eval", model=model)
    candidates: list[CandidateQueueItem] = []
    for idx, (utterance, obs) in enumerate(DEFAULT_JUDGE_PROMPTS, start=1):
        src = WikiSourceRef(
            source_id=mint_prefixed_id("wsr", f"judge_cand_{idx}".encode("utf-8")),
            kind="owner_direct",
            ref_id=f"cand_{idx}",
            observed_at=obs,
        )
        turn = node.capture_memory_turn(
            utterance=utterance,
            source_ref=src,
            topic_key=None,
            observed_at=obs,
        )
        candidates.append(
            CandidateQueueItem(
                utterance=utterance,
                observed_at=obs,
                model_output={
                    "domain": turn.proposal.target_domain or turn.proposal.folder,
                    "item_path": turn.proposal.target_item_path or turn.proposal.topic_key,
                    "value": turn.proposal.structured_value,
                    "summary": turn.proposal.statement,
                },
            )
        )

    issued = issue_blind_review_queue(
        run_id=args.run_id,
        suite="iitb-superintelligence-memory-v1",
        answerer_model=model.model_id,
        candidates=candidates,
        queue_dir=Path(args.queue_dir),
        seal_path=Path(args.seal_path),
    )
    print(json.dumps(issued, indent=2, sort_keys=True))
    return 0


def cmd_judge_score(args: argparse.Namespace) -> int:
    verdict_lines = Path(args.verdicts).read_text(encoding="utf-8").splitlines()
    verdicts = [VerdictRecord.model_validate_json(line) for line in verdict_lines if line.strip()]
    result = score_blind_review_queue(
        queue_dir=Path(args.queue_dir),
        seal_path=Path(args.seal_path),
        verdicts=verdicts,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "VALID" else 2


def cmd_agents_bench(args: argparse.Namespace) -> int:
    model = _select_model(args.lmstudio_model, args.base_url)
    node = PersonalIntelligenceNode(owner_id="owner_agents_bench", model=model)
    pkm_turn = node.process_memory_message(
        message=args.message,
        observed_at="2026-12-01T12:00:00+00:00",
    )
    chat_prop, chat_tel = node.memory_agents.consolidate_chat_memory(
        current_markdown="# Owner Memory\n- Based in Bengaluru.",
        new_messages=[{"role": "user", "content": args.message}],
        target_tokens=1024,
    )
    stm_prop, stm_tel = node.memory_agents.summarize_short_term(
        previous_summary="",
        messages=[{"role": "user", "content": args.message}],
        cutoff="bench_cutoff_01",
    )
    maint = node.maintenance.run_maintenance_lint()
    all_tels = [*pkm_turn.stage_telemetry, chat_tel, stm_tel]
    report = {
        "model_id": model.model_id,
        "leaderboard_eligible": not model.is_ci_test_double,
        "pkm_counts": {
            "total": len(pkm_turn.outcomes),
            "committed": sum(o.committed for o in pkm_turn.outcomes),
            "pending": sum(o.pending_confirmation for o in pkm_turn.outcomes),
            "refused": sum(bool(o.refusal) for o in pkm_turn.outcomes),
            "no_write": sum(not (o.committed or o.pending_confirmation or o.refusal) for o in pkm_turn.outcomes),
        },
        "refusal_counts": {
            code: sum(o.refusal == code for o in pkm_turn.outcomes)
            for code in sorted({o.refusal for o in pkm_turn.outcomes if o.refusal})
        },
        "chat_memory_chars": len(chat_prop.markdown),
        "stm_summary_chars": len(stm_prop.summary),
        "stm_cutoff_preserved": stm_prop.cutoff == "bench_cutoff_01",
        "maintenance_lint": maint.model_dump(mode="json"),
        "stage_telemetry": [t.model_dump(mode="json") for t in all_tels],
        "t_model_total_ms": round(sum(t.t_model_ms for t in all_tels), 3),
        "t_commit_ms": pkm_turn.t_commit_ms,
        "total_tokens": sum(t.total_tokens for t in all_tels),
    }
    if args.verbose:
        report["pkm_outcomes"] = [o.model_dump(mode="json") for o in pkm_turn.outcomes]
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if maint.healthy else 1


def cmd_profiles_bench(args: argparse.Namespace) -> int:
    model = _select_model(args.lmstudio_model, args.base_url)
    if args.profile == "desktop":
        report = run_desktop_local_model_profile(model=model)
        ok = bool(report["passed"])
    elif args.profile == "offline":
        report = run_completely_offline_profile()
        ok = bool(report["passed"])
    else:
        report = run_dual_runtime_profiles(model=model)
        ok = bool(report["all_profiles_passed"])
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hussh-memory",
        description="hussh Personal Superintelligence Memory Core CLI & Owner Inspector.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_conf = sub.add_parser("conformance", help="Run Layer-1 conformance and performance checks.")
    p_conf.add_argument("--lmstudio-model", default="", help="Optional resident LM Studio model ID.")
    p_conf.add_argument("--base-url", default="http://127.0.0.1:1234/v1", help="Loopback LM Studio URL.")
    p_conf.set_defaults(func=cmd_conformance)

    p_demo = sub.add_parser("demo", help="Populate a local encrypted store from a synthetic fixture.")
    p_demo.add_argument("--store-dir", default=".local_store/demo_arjun", help="Target encrypted directory.")
    p_demo.add_argument(
        "--fixture",
        default="datasets/public_dev/profile_01_arjun_mehta.json",
        help="Path to synthetic profile JSON.",
    )
    p_demo.add_argument("--passphrase", default="dev-test-seed", help="Local dev seed passphrase.")
    p_demo.add_argument("--lmstudio-model", default="", help="Optional resident LM Studio model ID.")
    p_demo.add_argument("--base-url", default="http://127.0.0.1:1234/v1", help="Loopback LM Studio URL.")
    p_demo.add_argument("--track", choices=("a", "b"), default="a", help="Run Track A or Track B Puppy Relay.")
    p_demo.add_argument("--unhinted", action="store_true", help="Omit domain/path hints so model infers them.")
    p_demo.set_defaults(func=cmd_demo)

    p_insp = sub.add_parser("inspect", help="Decrypt and inspect an owner's local store + PCHP receipts.")
    p_insp.add_argument("--store-dir", default=".local_store/demo_arjun", help="Encrypted directory to inspect.")
    p_insp.add_argument("--passphrase", default="dev-test-seed", help="Local dev seed passphrase.")
    p_insp.set_defaults(func=cmd_inspect)

    p_ji = sub.add_parser("judge-issue", help="Issue a shuffled Layer-2 blind review queue + external seal.")
    p_ji.add_argument("--run-id", default="run_live_01", help="Run identifier.")
    p_ji.add_argument("--queue-dir", required=True, help="Output directory for unmarked review queue.")
    p_ji.add_argument("--seal-path", required=True, help="External file path (outside queue-dir) for the seal.")
    p_ji.add_argument("--lmstudio-model", default="", help="Optional resident LM Studio model ID.")
    p_ji.add_argument("--base-url", default="http://127.0.0.1:1234/v1", help="Loopback LM Studio URL.")
    p_ji.set_defaults(func=cmd_judge_issue)

    p_js = sub.add_parser("judge-score", help="Score JSONL grader verdicts against the external seal.")
    p_js.add_argument("--queue-dir", required=True, help="Directory holding review-queue.jsonl and manifest.")
    p_js.add_argument("--seal-path", required=True, help="External seal JSON path.")
    p_js.add_argument("--verdicts", required=True, help="JSONL file of VerdictRecord entries.")
    p_js.set_defaults(func=cmd_judge_score)

    p_ab = sub.add_parser("agents-bench", help="Benchmark all 6 operating Memory Agents and Wiki Maintenance Runner.")
    p_ab.add_argument("--lmstudio-model", default="", help="Optional resident LM Studio model ID.")
    p_ab.add_argument("--base-url", default="http://127.0.0.1:1234/v1", help="Loopback LM Studio URL.")
    p_ab.add_argument(
        "--message",
        default="I joined Nova Labs as Staff Intelligence Engineer.\nMy base salary is 240000 USD per year.",
        help="Owner message processed through the 6 operating Memory Agents.",
    )
    p_ab.add_argument("--verbose", action="store_true", help="Include sensitive stage outcomes in stdout.")
    p_ab.set_defaults(func=cmd_agents_bench)

    p_prof = sub.add_parser(
        "profiles-bench",
        help="Run the Desktop Local Model and Completely Offline air-gapped runtime-profile evaluations.",
    )
    p_prof.add_argument(
        "--profile",
        choices=("both", "desktop", "offline"),
        default="both",
        help="Runtime profile(s) to evaluate.",
    )
    p_prof.add_argument("--lmstudio-model", default="", help="Optional resident LM Studio model ID for desktop profile.")
    p_prof.add_argument("--base-url", default="http://127.0.0.1:1234/v1", help="Loopback LM Studio URL.")
    p_prof.set_defaults(func=cmd_profiles_bench)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
