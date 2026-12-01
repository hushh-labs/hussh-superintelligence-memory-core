# SPDX-License-Identifier: Apache-2.0
"""On-device intelligence runtime: Loopback LM Studio port, Track A node, and Track B Puppy Relay worker."""

from .agent_loop import (
    CAPTURE_SYSTEM_PROMPT,
    SYNTHESIS_SYSTEM_PROMPT,
    CaptureTurnResult,
    ExecutionTrace,
    HandshakeAnswerResult,
    PersonalIntelligenceNode,
    TrustedComputerRelayWorker,
)
from .local_model import (
    ALLOWED_LOOPBACK_HOSTS,
    DeterministicCiDoubleModel,
    LmStudioLoopbackModel,
    LocalModelPort,
    LocalModelRefused,
    ModelTurnOutput,
    assert_loopback_endpoint,
    build_optional_adk_bridge,
)

__all__ = [
    "ALLOWED_LOOPBACK_HOSTS",
    "CAPTURE_SYSTEM_PROMPT",
    "CaptureTurnResult",
    "DeterministicCiDoubleModel",
    "ExecutionTrace",
    "HandshakeAnswerResult",
    "LmStudioLoopbackModel",
    "LocalModelPort",
    "LocalModelRefused",
    "ModelTurnOutput",
    "PersonalIntelligenceNode",
    "SYNTHESIS_SYSTEM_PROMPT",
    "TrustedComputerRelayWorker",
    "assert_loopback_endpoint",
    "build_optional_adk_bridge",
]
