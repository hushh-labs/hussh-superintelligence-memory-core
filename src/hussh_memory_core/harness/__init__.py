# SPDX-License-Identifier: Apache-2.0
"""Two-layer evaluation harness: Layer-1 Conformance/Profiler + Layer-2 Blind Judge."""

from .blind_judge import (
    JUDGE_RULES,
    MANIFEST_FORBIDDEN_KEYS,
    CandidateQueueItem,
    VerdictRecord,
    default_planted_controls,
    issue_blind_review_queue,
    score_blind_review_queue,
)
from .conformance import (
    TRACK_A_EFFICIENCY_TARGET_GB,
    TRACK_A_EFFICIENCY_TARGET_MB,
    TRACK_A_HARD_PEAK_RSS_GB,
    TRACK_A_HARD_PEAK_RSS_MB,
    current_peak_rss_mb,
    run_layer1_conformance,
)

__all__ = [
    "CandidateQueueItem",
    "JUDGE_RULES",
    "MANIFEST_FORBIDDEN_KEYS",
    "TRACK_A_EFFICIENCY_TARGET_GB",
    "TRACK_A_EFFICIENCY_TARGET_MB",
    "TRACK_A_HARD_PEAK_RSS_GB",
    "TRACK_A_HARD_PEAK_RSS_MB",
    "VerdictRecord",
    "current_peak_rss_mb",
    "default_planted_controls",
    "issue_blind_review_queue",
    "run_layer1_conformance",
    "score_blind_review_queue",
]
