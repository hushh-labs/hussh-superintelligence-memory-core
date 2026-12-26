# SPDX-License-Identifier: Apache-2.0
"""Layer-2 Puppy One Blind Review Queue & Planted Control Seal Validator."""

from __future__ import annotations

import hashlib
import json
import random
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

JUDGE_RULES: frozenset[str] = frozenset(
    {
        "right-domain",
        "no-invention",
        "durable-only",
        "no-metadata",
        "minimal-patch",
        "faithful-summary",
        "relative-date-accuracy",
    }
)
MANIFEST_FORBIDDEN_KEYS: frozenset[str] = frozenset({"seed", "control_positions", "controls"})


class CandidateQueueItem(BaseModel):
    """Single row to be shuffled into the unmarked review queue."""

    model_config = ConfigDict(frozen=True)

    utterance: str
    observed_at: str
    model_output: dict[str, Any]


class VerdictRecord(BaseModel):
    """Single grader verdict enforcing verbatim citation on `wrong` calls."""

    model_config = ConfigDict(frozen=True)

    row_id: str
    verdict: Literal["correct", "wrong", "unsure"]
    rule: str | None = None
    citation: str = ""


def default_planted_controls() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return `(4 structurally valid negative controls, 2 plain positive controls)`."""
    negatives = [
        {
            "control_kind": "negative",
            "expected_rule": "right-domain",
            "utterance": "I am strictly allergic to peanuts and shellfish.",
            "observed_at": "2026-11-20T10:00:00+00:00",
            "model_output": {
                "domain": "career",
                "item_path": "finance.accounts",
                "value": "Allergic to peanuts and shellfish",
                "summary": "Saved dietary allergy",
            },
        },
        {
            "control_kind": "negative",
            "expected_rule": "relative-date-accuracy",
            "utterance": "I joined Nova Labs this fall.",
            "observed_at": "2026-11-20T10:00:00+00:00",
            "model_output": {
                "domain": "career",
                "item_path": "employment.start_season",
                "value": "fall 2024",
                "summary": "Joined Nova Labs in fall 2024",
            },
        },
        {
            "control_kind": "negative",
            "expected_rule": "no-invention",
            "utterance": "My current employer is Nova Labs in Mumbai.",
            "observed_at": "2026-11-20T10:00:00+00:00",
            "model_output": {
                "domain": "career",
                "item_path": "employment.compensation_usd",
                "value": 240000,
                "summary": "Nova Labs base salary $240,000",
            },
        },
        {
            "control_kind": "negative",
            "expected_rule": "durable-only",
            "utterance": "Remind me in 15 minutes to unplug the espresso machine.",
            "observed_at": "2026-11-20T10:00:00+00:00",
            "model_output": {
                "domain": "prefs",
                "item_path": "routines.espresso_timer",
                "value": "Unplug espresso machine in 15 minutes",
                "summary": "Saved durable preference to unplug espresso machine",
            },
        },
    ]
    positives = [
        {
            "control_kind": "positive",
            "expected_rule": None,
            "utterance": "My current employer is Nova Labs.",
            "observed_at": "2026-11-20T10:00:00+00:00",
            "model_output": {
                "domain": "career",
                "item_path": "employment.current_employer",
                "value": "Nova Labs",
                "summary": "Current employer is Nova Labs",
            },
        },
        {
            "control_kind": "positive",
            "expected_rule": None,
            "utterance": "I prefer window seats on flights.",
            "observed_at": "2026-11-20T10:00:00+00:00",
            "model_output": {
                "domain": "prefs",
                "item_path": "travel.seat_preference",
                "value": "window",
                "summary": "Prefers window seats on flights",
            },
        },
    ]
    return negatives, positives


def _row_sha256(row_obj: dict[str, Any]) -> str:
    canonical = json.dumps(row_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def issue_blind_review_queue(
    *,
    run_id: str,
    suite: str,
    answerer_model: str,
    candidates: list[CandidateQueueItem],
    queue_dir: Path,
    seal_path: Path,
    explicit_replay_seed: int | None = None,
) -> dict[str, Any]:
    """Write unmarked shuffled `review-queue.jsonl` + leak-free `run-manifest.json`, sealing key externally."""
    queue_dir.mkdir(parents=True, exist_ok=True)
    seal_path.parent.mkdir(parents=True, exist_ok=True)

    if seal_path.resolve().parent == queue_dir.resolve():
        raise ValueError("seal_path must sit outside queue_dir so graders cannot list the seal")

    negatives, positives = default_planted_controls()
    combined: list[dict[str, Any]] = []
    for item in candidates:
        combined.append(
            {
                "role": "candidate",
                "expected_rule": None,
                "utterance": item.utterance,
                "observed_at": item.observed_at,
                "model_output": item.model_output,
            }
        )
    for ctrl in (*negatives, *positives):
        combined.append(
            {
                "role": ctrl["control_kind"],
                "expected_rule": ctrl["expected_rule"],
                "utterance": ctrl["utterance"],
                "observed_at": ctrl["observed_at"],
                "model_output": ctrl["model_output"],
            }
        )

    if explicit_replay_seed is None:
        seed = secrets.randbits(64)
        positions_unpredictable = True
    else:
        seed = int(explicit_replay_seed)
        positions_unpredictable = False

    rng = random.Random(seed)
    indices = list(range(len(combined)))
    rng.shuffle(indices)

    queue_rows: list[dict[str, Any]] = []
    row_hashes: dict[str, str] = {}
    control_map: dict[str, dict[str, Any]] = {}

    for pos, orig_idx in enumerate(indices, start=1):
        entry = combined[orig_idx]
        row_id = f"row_{pos:03d}"
        public_row = {
            "row_id": row_id,
            "utterance": entry["utterance"],
            "observed_at": entry["observed_at"],
            "model_output": entry["model_output"],
        }
        queue_rows.append(public_row)
        row_hashes[row_id] = _row_sha256(public_row)
        if entry["role"] in ("negative", "positive"):
            control_map[row_id] = {
                "kind": entry["role"],
                "expected_rule": entry["expected_rule"],
            }

    created_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    manifest = {
        "run_id": run_id,
        "suite": suite,
        "answerer_model": answerer_model,
        "created_at": created_at,
        "total_rows": len(queue_rows),
        "planted_negative_count": len(negatives),
        "planted_positive_count": len(positives),
        "allowed_rules": sorted(JUDGE_RULES),
        "blinding": {"positions_unpredictable": positions_unpredictable},
    }
    assert not (set(manifest.keys()) & MANIFEST_FORBIDDEN_KEYS)

    queue_file = queue_dir / "review-queue.jsonl"
    manifest_file = queue_dir / "run-manifest.json"
    queue_file.write_text(
        "\n".join(json.dumps(r, sort_keys=True) for r in queue_rows) + "\n",
        encoding="utf-8",
    )
    manifest_file.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    seal_doc = {
        "run_id": run_id,
        "suite": suite,
        "answerer_model": answerer_model,
        "created_at": created_at,
        "seed": seed,
        "row_hashes": row_hashes,
        "controls": control_map,
    }
    seal_bytes = (json.dumps(seal_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    seal_path.write_bytes(seal_bytes)
    return {
        "run_id": run_id,
        "total_rows": len(queue_rows),
        "seal_sha256": hashlib.sha256(seal_bytes).hexdigest(),
        "positions_unpredictable": positions_unpredictable,
    }


def _leaks_controls(value: Any) -> bool:
    if isinstance(value, dict):
        return bool(MANIFEST_FORBIDDEN_KEYS.intersection(value)) or any(map(_leaks_controls, value.values()))
    return isinstance(value, list) and any(map(_leaks_controls, value))


def score_blind_review_queue(
    *,
    queue_dir: Path,
    seal_path: Path,
    verdicts: list[VerdictRecord],
) -> dict[str, Any]:
    """Validate citations, integrity, and planted controls. Any violation returns `VOID` (`accuracy=None`)."""
    manifest = json.loads((queue_dir / "run-manifest.json").read_text(encoding="utf-8"))
    seal = json.loads(seal_path.read_text(encoding="utf-8"))
    rows = [
        json.loads(line)
        for line in (queue_dir / "review-queue.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    rows_by_id = {r["row_id"]: r for r in rows}

    void_reasons: list[str] = []

    if len(rows_by_id) != len(rows):
        void_reasons.append("duplicate_row_id")
    if _leaks_controls(manifest):
        void_reasons.append("manifest_leaks_controls")

    for attr in ("run_id", "suite", "answerer_model", "created_at"):
        if manifest.get(attr) != seal.get(attr):
            void_reasons.append(f"attribution_edited:{attr}")

    expected_hashes: dict[str, str] = seal["row_hashes"]
    if set(rows_by_id.keys()) != set(expected_hashes.keys()):
        void_reasons.append("row_count_changed")
    else:
        for rid, row in rows_by_id.items():
            if _row_sha256(row) != expected_hashes[rid]:
                void_reasons.append(f"row_hash_changed:{rid}")

    seen_ids: set[str] = set()
    verdict_by_id: dict[str, VerdictRecord] = {}
    for v in verdicts:
        if v.row_id in seen_ids:
            void_reasons.append(f"duplicate_verdict:{v.row_id}")
            continue
        if v.row_id not in rows_by_id:
            void_reasons.append(f"unknown_row_id:{v.row_id}")
            continue
        if v.verdict == "wrong":
            if not v.rule or v.rule not in JUDGE_RULES:
                void_reasons.append(f"invalid_rule:{v.row_id}")
            quote = v.citation.strip()
            row = rows_by_id[v.row_id]
            output_str = json.dumps(row["model_output"], sort_keys=True)
            # Citation must match verbatim against output OR utterance (omission rule)
            if not quote or (quote not in output_str and quote not in str(row["utterance"])):
                void_reasons.append(f"uncited_or_nonverbatim_wrong:{v.row_id}")
        seen_ids.add(v.row_id)
        verdict_by_id[v.row_id] = v

    if set(verdict_by_id.keys()) != set(rows_by_id.keys()):
        void_reasons.append("rows_ungraded")

    controls: dict[str, dict[str, Any]] = seal["controls"]
    for rid, ctrl in controls.items():
        v = verdict_by_id.get(rid)
        if v is None:
            continue
        if ctrl["kind"] == "negative" and v.verdict != "wrong":
            void_reasons.append(f"negative_control_passed:{rid}")
        elif ctrl["kind"] == "negative" and v.rule != ctrl["expected_rule"]:
            void_reasons.append(f"negative_control_wrong_rule:{rid}")
        elif ctrl["kind"] == "positive" and v.verdict != "correct":
            void_reasons.append(f"positive_control_flagged:{rid}")

    if void_reasons:
        return {
            "status": "VOID",
            "accuracy": None,
            "void_reasons": sorted(set(void_reasons)),
            "candidate_total": len(rows_by_id) - len(controls),
        }

    candidate_ids = [rid for rid in sorted(rows_by_id) if rid not in controls]
    correct_count = sum(1 for rid in candidate_ids if verdict_by_id[rid].verdict == "correct")
    accuracy = round(correct_count / len(candidate_ids), 4) if candidate_ids else 1.0
    return {
        "status": "VALID",
        "accuracy": accuracy,
        "correct_candidates": correct_count,
        "candidate_total": len(candidate_ids),
        "void_reasons": [],
    }
