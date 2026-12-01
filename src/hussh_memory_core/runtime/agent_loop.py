# SPDX-License-Identifier: Apache-2.0
"""Personal Superintelligence node orchestrating Memory, PCHP Data Door, and Track A / Track B runs."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from ..custody import OwnerKeyCustody
from ..memory import (
    CasObjectStore,
    EncryptedBlobStore,
    EncryptedPkmStore,
    EncryptedWikiLibrary,
    InMemoryCasStore,
    WikiClaim,
    WikiPageRevision,
    WikiProjectionReceipt,
    WikiSourceRef,
    mint_prefixed_id,
)
from ..pchp import (
    PchpDataDoor,
    PuppyRelayEndpoint,
    SealedEnvelope,
)
from .local_model import LocalModelPort, ModelTurnOutput

CAPTURE_SYSTEM_PROMPT = (
    "You are the on-device hussh Personal Wiki Autowriter. "
    "Extract only durable owner facts from the input JSON, never invent values, "
    "resolve relative dates against observed_at, and return strict JSON with keys: "
    "folder, title, topic_key, statement, structured_value, target_domain, target_item_path."
)

SYNTHESIS_SYSTEM_PROMPT = (
    "You are the on-device hussh Personal Superintelligence answering a PCHP-scoped request. "
    "Use ONLY the provided `facts` and `citations` inside the Sealed Envelope, report every entry in "
    "`missing_scopes` honestly without guessing, and return strict JSON with keys: "
    "answer, cited_source_ids, reported_missing_scopes."
)


class ExecutionTrace(BaseModel):
    """Auditable per-turn telemetry enforcing the Semantic Boundary and `T_model` vs `T_commit` split."""

    model_config = ConfigDict(frozen=True)

    track: Literal["track_a_phone", "track_b_puppy_relay"]
    model_id: str
    is_ci_test_double: bool
    model_invoked: bool
    t_model_ms: float
    t_commit_ms: float
    total_tokens: int
    relay_frames_exchanged: int = 0
    substituted_fields: tuple[str, ...] = ()
    skipped_stages: tuple[str, ...] = ()

    @property
    def semantic_boundary_clean(self) -> bool:
        """True only when the model actually reasoned with zero skipped stages or post-hoc overrides."""
        return self.model_invoked and not self.substituted_fields and not self.skipped_stages


@dataclass(frozen=True)
class CaptureTurnResult:
    page_revision: WikiPageRevision
    claim: WikiClaim
    superseded_claim_ids: tuple[str, ...]
    projection_receipt: WikiProjectionReceipt | None
    trace: ExecutionTrace


@dataclass(frozen=True)
class HandshakeAnswerResult:
    answer: str
    cited_source_ids: tuple[str, ...]
    reported_missing_scopes: tuple[str, ...]
    envelope: SealedEnvelope
    trace: ExecutionTrace


class TrustedComputerRelayWorker:
    """Track B desktop daemon: opens `p2d` frames, runs resident local LM Studio model, seals `d2p` reply."""

    def __init__(self, *, endpoint: PuppyRelayEndpoint, model: LocalModelPort) -> None:
        self.endpoint = endpoint
        self.model = model

    def handle_sealed_frame(self, request_frame: dict[str, Any]) -> dict[str, Any]:
        inner_type, body = self.endpoint.open_frame(request_frame)
        if inner_type != "inference.request":
            raise ValueError(f"Unsupported inner frame type {inner_type!r}")
        turn: ModelTurnOutput = self.model.generate_json(
            system_prompt=str(body["system_prompt"]),
            user_prompt=str(body["user_prompt"]),
            schema_name=str(body.get("schema_name") or "response"),
        )
        return self.endpoint.seal_frame(
            "inference.response",
            {
                "model_id": turn.model_id,
                "content": turn.content,
                "t_model_ms": turn.t_model_ms,
                "prompt_tokens": turn.prompt_tokens,
                "completion_tokens": turn.completion_tokens,
                "is_ci_test_double": turn.is_ci_test_double,
            },
        )


class PersonalIntelligenceNode:
    """Single-owner personal intelligence kernel uniting encrypted Memory, PCHP Data Door, and Runtime."""

    def __init__(
        self,
        *,
        owner_id: str,
        model: LocalModelPort,
        custody: OwnerKeyCustody | None = None,
        store: CasObjectStore | None = None,
    ) -> None:
        self.custody = custody or OwnerKeyCustody(owner_id=owner_id)
        self.store = store or InMemoryCasStore()
        self.blobs = EncryptedBlobStore(custody=self.custody, store=self.store)
        self.wiki = EncryptedWikiLibrary(custody=self.custody, store=self.store, blob_store=self.blobs)
        self.pkm = EncryptedPkmStore(custody=self.custody, store=self.store)
        self.pkm.attach_wiki_invalidation(self.wiki)
        self.data_door = PchpDataDoor(custody=self.custody, wiki=self.wiki, pkm=self.pkm)
        self.model = model

    def capture_memory_turn(
        self,
        *,
        utterance: str,
        topic_key: str,
        source_ref: WikiSourceRef,
        suggested_folder: str = "general",
        suggested_title: str = "Owner Notes",
        structured_value: Any = None,
        target_domain: str | None = None,
        target_item_path: str | None = None,
        observed_at: str | None = None,
    ) -> CaptureTurnResult:
        """Run model semantic extraction (`T_model`), then encrypted Wiki + PKM commit (`T_commit`)."""
        prompt_obj = {
            "utterance": utterance,
            "topic_key": topic_key,
            "observed_at": observed_at or source_ref.observed_at,
            "suggested_folder": suggested_folder,
            "suggested_title": suggested_title,
            "structured_value": structured_value,
            "target_domain": target_domain,
            "target_item_path": target_item_path,
        }
        turn_out = self.model.generate_json(
            system_prompt=CAPTURE_SYSTEM_PROMPT,
            user_prompt=json.dumps(prompt_obj, sort_keys=True),
            schema_name="memory_capture",
        )
        parsed = json.loads(turn_out.content)

        t_commit_start = time.perf_counter()
        rev, claim, superseded = self.wiki.upsert_claim(
            folder=str(parsed["folder"]),
            title=str(parsed["title"]),
            topic_key=str(parsed["topic_key"]),
            statement=str(parsed["statement"]),
            sources=(source_ref,),
            structured_value=parsed.get("structured_value"),
            target_domain=parsed.get("target_domain"),
            target_item_path=parsed.get("target_item_path"),
            observed_at=observed_at or source_ref.observed_at,
        )
        proj_receipt: WikiProjectionReceipt | None = None
        if claim.target_domain and claim.target_item_path:
            active_recipients = self.data_door.active_recipient_count_for_domain(claim.target_domain)
            proj_receipt = self.pkm.project_wiki_claim(
                page_id=rev.page_id,
                page_revision=rev.revision,
                claim=claim,
                active_recipient_count=active_recipients,
            )
        t_commit_ms = (time.perf_counter() - t_commit_start) * 1000.0

        trace = ExecutionTrace(
            track="track_a_phone",
            model_id=turn_out.model_id,
            is_ci_test_double=turn_out.is_ci_test_double,
            model_invoked=True,
            t_model_ms=turn_out.t_model_ms,
            t_commit_ms=round(t_commit_ms, 3),
            total_tokens=turn_out.total_tokens,
        )
        return CaptureTurnResult(
            page_revision=rev,
            claim=claim,
            superseded_claim_ids=tuple(superseded),
            projection_receipt=proj_receipt,
            trace=trace,
        )

    def answer_pchp_request(
        self,
        *,
        dat_handle: str,
        requester_id: str,
        requested_scopes: list[str] | tuple[str, ...],
        question: str,
        thread_id: str = "default",
        idempotency_key: str = "",
        puppy_relay: tuple[PuppyRelayEndpoint, TrustedComputerRelayWorker] | None = None,
    ) -> HandshakeAnswerResult:
        """Read scoped facts across PCHP Data Door (`T_commit`), then synthesize via Track A or Track B (`T_model`)."""
        t_commit_start = time.perf_counter()
        envelope, env_key = self.data_door.read_scoped(
            dat_handle=dat_handle,
            requester_id=requester_id,
            requested_scopes=requested_scopes,
            thread_id=thread_id,
            idempotency_key=idempotency_key,
        )
        opened = envelope.open_with_session_key(env_key)
        t_commit_ms = (time.perf_counter() - t_commit_start) * 1000.0

        synthesis_input = json.dumps(
            {
                "question": question,
                "thread_id": thread_id,
                "facts": opened["facts"],
                "citations": opened["citations"],
                "missing_scopes": opened["missing_scopes"],
            },
            sort_keys=True,
        )

        if puppy_relay is None:
            turn_out = self.model.generate_json(
                system_prompt=SYNTHESIS_SYSTEM_PROMPT,
                user_prompt=synthesis_input,
                schema_name="pchp_synthesis",
            )
            track: Literal["track_a_phone", "track_b_puppy_relay"] = "track_a_phone"
            frames = 0
        else:
            phone_ep, computer_worker = puppy_relay
            sealed_req = phone_ep.seal_frame(
                "inference.request",
                {
                    "system_prompt": SYNTHESIS_SYSTEM_PROMPT,
                    "user_prompt": synthesis_input,
                    "schema_name": "pchp_synthesis",
                },
            )
            sealed_resp = computer_worker.handle_sealed_frame(sealed_req)
            resp_type, resp_body = phone_ep.open_frame(sealed_resp)
            if resp_type != "inference.response":
                raise ValueError(f"Unexpected relay response type {resp_type!r}")
            turn_out = ModelTurnOutput(
                model_id=str(resp_body["model_id"]),
                content=str(resp_body["content"]),
                t_model_ms=float(resp_body["t_model_ms"]),
                prompt_tokens=int(resp_body["prompt_tokens"]),
                completion_tokens=int(resp_body["completion_tokens"]),
                is_ci_test_double=bool(resp_body.get("is_ci_test_double", False)),
            )
            track = "track_b_puppy_relay"
            frames = 2

        parsed = json.loads(turn_out.content)
        trace = ExecutionTrace(
            track=track,
            model_id=turn_out.model_id,
            is_ci_test_double=turn_out.is_ci_test_double,
            model_invoked=True,
            t_model_ms=turn_out.t_model_ms,
            t_commit_ms=round(t_commit_ms, 3),
            total_tokens=turn_out.total_tokens,
            relay_frames_exchanged=frames,
        )
        return HandshakeAnswerResult(
            answer=str(parsed["answer"]),
            cited_source_ids=tuple(str(x) for x in parsed.get("cited_source_ids", [])),
            reported_missing_scopes=tuple(str(x) for x in parsed.get("reported_missing_scopes", [])),
            envelope=envelope,
            trace=trace,
        )

    def ingest_blob_with_claim(
        self,
        *,
        origin: str,
        filename: str,
        payload: bytes | str,
        media_type: str,
        topic_key: str,
        utterance_summary: str,
        structured_value: Any = None,
        target_domain: str | None = None,
        target_item_path: str | None = None,
        observed_at: str = "2026-12-01T00:00:00+00:00",
    ) -> CaptureTurnResult:
        """Convenience pipeline ingesting a `files` or `connector:*` blob and recording a cited claim."""
        desc = self.blobs.put_blob(
            origin=origin,
            filename=filename,
            payload=payload,
            media_type=media_type,
            observed_at=observed_at,
        )
        src = WikiSourceRef(
            source_id=mint_prefixed_id("wsr", f"blob:{desc.blob_id}:{topic_key}".encode("utf-8")),
            kind="blob_object",
            ref_id=desc.blob_id,
            observed_at=observed_at,
            excerpt=utterance_summary[:160],
        )
        return self.capture_memory_turn(
            utterance=utterance_summary,
            topic_key=topic_key,
            source_ref=src,
            structured_value=structured_value,
            target_domain=target_domain,
            target_item_path=target_item_path,
            observed_at=observed_at,
        )
