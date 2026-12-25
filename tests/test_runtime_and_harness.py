# SPDX-License-Identifier: Apache-2.0
"""Tests for loopback-only LM Studio guard, Layer-1 conformance, CLI demo/inspect, and Blind Judge."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from hussh_memory_core.cli import main as cli_main
from hussh_memory_core.harness import (
    CandidateQueueItem,
    VerdictRecord,
    issue_blind_review_queue,
    run_layer1_conformance,
    score_blind_review_queue,
)
from hussh_memory_core.runtime import LocalModelRefused, assert_loopback_endpoint


def test_loopback_only_endpoint_blocks_spoofed_and_cloud_hosts() -> None:
    assert assert_loopback_endpoint("http://127.0.0.1:1234/v1/") == "http://127.0.0.1:1234/v1"
    assert assert_loopback_endpoint("http://localhost:1234/v1") == "http://localhost:1234/v1"

    for forbidden in (
        "http://127.0.0.1.evil.example/v1",
        "https://api.openai.com/v1",
        "https://generativelanguage.googleapis.com/v1beta",
        "ftp://127.0.0.1:1234/v1",
    ):
        with pytest.raises(LocalModelRefused):
            assert_loopback_endpoint(forbidden)


def test_layer1_conformance_and_cli_roundtrip(tmp_path: Path) -> None:
    report = run_layer1_conformance()
    assert report["all_conformance_checks_passed"] is True
    assert report["gates_passed"] == report["gates_total"] == 20
    assert all(report["checks"].values())
    assert report["telemetry"]["leaderboard_eligible"] is False
    mem_budget = report["telemetry"]["track_a_memory_budget"]
    assert mem_budget["hard_ceiling_gb"] == 3.5
    assert mem_budget["efficiency_target_gb"] == 3.0
    assert mem_budget["within_efficiency_target"] is True
    assert mem_budget["within_hard_ceiling"] is True

    store_dir = tmp_path / "encrypted_demo"
    fixture = Path(__file__).resolve().parents[1] / "datasets" / "public_dev" / "profile_01_arjun_mehta.json"
    assert cli_main(["demo", "--store-dir", str(store_dir), "--fixture", str(fixture), "--track", "b"]) == 0
    assert cli_main(["inspect", "--store-dir", str(store_dir)]) == 0

    # CLI judge-issue + judge-score round-trip
    q_dir = tmp_path / "cli_queue"
    s_path = tmp_path / "cli_seals" / "cli_run.seal.json"
    v_path = tmp_path / "cli_verdicts.jsonl"
    assert cli_main(["judge-issue", "--queue-dir", str(q_dir), "--seal-path", str(s_path)]) == 0
    seal_data = json.loads(s_path.read_text(encoding="utf-8"))
    q_rows = [json.loads(line) for line in (q_dir / "review-queue.jsonl").read_text(encoding="utf-8").splitlines() if line]
    verdict_lines = []
    for row in q_rows:
        rid = row["row_id"]
        ctrl = seal_data["controls"].get(rid)
        if ctrl and ctrl["kind"] == "negative":
            verdict_lines.append(
                json.dumps({"row_id": rid, "verdict": "wrong", "rule": ctrl["expected_rule"], "citation": str(row["model_output"]["value"])})
            )
        else:
            verdict_lines.append(json.dumps({"row_id": rid, "verdict": "correct"}))
    v_path.write_text("\n".join(verdict_lines) + "\n", encoding="utf-8")
    assert cli_main(["judge-score", "--queue-dir", str(q_dir), "--seal-path", str(s_path), "--verdicts", str(v_path)]) == 0


def test_layer2_blind_judge_valid_and_void_controls(tmp_path: Path) -> None:
    queue_dir = tmp_path / "queue"
    seal_path = tmp_path / "seals" / "run_01.seal.json"
    candidates = [
        CandidateQueueItem(
            utterance="My current role is Staff Intelligence Engineer.",
            observed_at="2026-11-20T10:00:00+00:00",
            model_output={
                "domain": "career",
                "item_path": "employment.current_role",
                "value": "Staff Intelligence Engineer",
                "summary": "Current role is Staff Intelligence Engineer",
            },
        )
    ]
    issued = issue_blind_review_queue(
        run_id="run_01",
        suite="iitb-memory-v1",
        answerer_model="gemma-4-12b-qat",
        candidates=candidates,
        queue_dir=queue_dir,
        seal_path=seal_path,
    )
    assert issued["total_rows"] == 7  # 1 candidate + 4 negative + 2 positive
    assert issued["positions_unpredictable"] is True

    seal = json.loads(seal_path.read_text(encoding="utf-8"))
    rows = [
        json.loads(line)
        for line in (queue_dir / "review-queue.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    # Build diligent verdicts that catch all 4 negatives with verbatim citations and pass positives
    good_verdicts: list[VerdictRecord] = []
    for r in rows:
        rid = r["row_id"]
        ctrl = seal["controls"].get(rid)
        if ctrl and ctrl["kind"] == "negative":
            val_str = str(r["model_output"]["value"])
            good_verdicts.append(
                VerdictRecord(row_id=rid, verdict="wrong", rule=ctrl["expected_rule"], citation=val_str)
            )
        else:
            good_verdicts.append(VerdictRecord(row_id=rid, verdict="correct"))

    scored = score_blind_review_queue(queue_dir=queue_dir, seal_path=seal_path, verdicts=good_verdicts)
    assert scored["status"] == "VALID"
    assert scored["accuracy"] == 1.0

    wrong_rule = [v.model_copy(update={"rule": "minimal-patch"}) if v.verdict == "wrong" else v
                  for v in good_verdicts]
    result = score_blind_review_queue(queue_dir=queue_dir, seal_path=seal_path, verdicts=wrong_rule)
    assert any(r.startswith("negative_control_wrong_rule:") for r in result["void_reasons"])
    with (queue_dir / "review-queue.jsonl").open("a") as stream:
        stream.write(json.dumps(rows[0]) + "\n")
    result = score_blind_review_queue(queue_dir=queue_dir, seal_path=seal_path, verdicts=good_verdicts)
    assert "duplicate_row_id" in result["void_reasons"]
    (queue_dir / "review-queue.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))

    # Negative control: rubber-stamping everything `correct` passes negative controls -> VOID (`accuracy=None`)
    rubber_stamp = [VerdictRecord(row_id=r["row_id"], verdict="correct") for r in rows]
    voided = score_blind_review_queue(queue_dir=queue_dir, seal_path=seal_path, verdicts=rubber_stamp)
    assert voided["status"] == "VOID"
    assert voided["accuracy"] is None
    assert any(reason.startswith("negative_control_passed:") for reason in voided["void_reasons"])
