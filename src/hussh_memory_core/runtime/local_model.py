# SPDX-License-Identifier: Apache-2.0
"""Loopback-only `LocalModelPort` targeting LM Studio (`/v1`) + deterministic CI test double."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Protocol

ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})


class LocalModelRefused(PermissionError):
    """Raised when `on_device_only` blocks non-loopback endpoints or malformed model responses."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = code
        super().__init__(f"{code}: {message}" if message else code)


def assert_loopback_endpoint(base_url: str) -> str:
    """Enforce loopback-only hostname via parsed URL (blocks `127.0.0.1.evil.example` and cloud APIs)."""
    parsed = urllib.parse.urlparse(str(base_url or "").strip())
    if parsed.scheme not in ("http", "https"):
        raise LocalModelRefused("INVALID_ENDPOINT_SCHEME", f"Unsupported scheme in {base_url!r}")
    hostname = (parsed.hostname or "").lower()
    if hostname not in ALLOWED_LOOPBACK_HOSTS:
        raise LocalModelRefused(
            "NON_LOOPBACK_FORBIDDEN",
            f"on_device_only refused non-loopback host {hostname!r} (expected 127.0.0.1 / localhost)",
        )
    return base_url.rstrip("/")


@dataclass(frozen=True)
class ModelTurnOutput:
    """Structured telemetry and raw text returned from one local model invocation."""

    model_id: str
    content: str
    t_model_ms: float
    prompt_tokens: int
    completion_tokens: int
    is_ci_test_double: bool = False

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


DEFAULT_GENERIC_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"ok": {"type": "boolean"}},
    "required": ["ok"],
    "additionalProperties": True,
}


def strip_markdown_json_fence(raw: str) -> str:
    """Strip optional ```json ... ``` fences when non-strict endpoints return fenced JSON."""
    cleaned = raw.strip()
    if cleaned.startswith("<think>") and "</think>" in cleaned:
        cleaned = cleaned.split("</think>", 1)[1].strip()
    if cleaned.startswith("```") and cleaned.endswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    return cleaned


class LocalModelPort(Protocol):
    """Minimal port implemented by resident local models (LM Studio loopback) and CI doubles."""

    model_id: str
    is_ci_test_double: bool

    def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema_name: str = "response",
        json_schema: dict[str, Any] | None = None,
    ) -> ModelTurnOutput: ...


class LmStudioLoopbackModel:
    """Zero-SDK client for LM Studio's resident local server (`http://127.0.0.1:1234/v1`)."""

    is_ci_test_double: bool = False

    def __init__(
        self,
        *,
        model_id: str,
        base_url: str = "http://127.0.0.1:1234/v1",
        timeout_seconds: float = 60.0,
        temperature: float = 0.0,
    ) -> None:
        if not model_id or not model_id.strip() or "://" in model_id:
            raise LocalModelRefused("INVALID_MODEL_ID", f"Invalid local model_id: {model_id!r}")
        self.model_id = model_id.strip()
        self.base_url = assert_loopback_endpoint(base_url)
        self.timeout_seconds = timeout_seconds
        self.temperature = temperature

    def list_resident_models(self) -> list[str]:
        req = urllib.request.Request(f"{self.base_url}/models", method="GET")
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:  # noqa: S310 - loopback verified above
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise LocalModelRefused("LMSTUDIO_CALL_FAILED", f"HTTP {exc.code}") from None
        except urllib.error.URLError as exc:
            raise LocalModelRefused("LMSTUDIO_UNREACHABLE", str(exc)) from exc
        data = body.get("data", [])
        return [str(item.get("id")) for item in data if isinstance(item, dict) and item.get("id")]

    def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema_name: str = "response",
        json_schema: dict[str, Any] | None = None,
    ) -> ModelTurnOutput:
        effective_schema = json_schema or DEFAULT_GENERIC_JSON_SCHEMA
        payload = {
            "model": self.model_id,
            "temperature": self.temperature,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": schema_name,
                    "strict": True,
                    "schema": effective_schema,
                },
            },
        }
        # LM Studio routes constrained JSON into the reasoning channel on
        # thinking-enabled Qwen. Only the final answer is a public output.
        if self.model_id.lower().split("/")[-1].startswith("qwen"):
            payload["reasoning_effort"] = "none"
        encoded = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=encoded,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:  # noqa: S310
                raw_resp = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            raise LocalModelRefused("LMSTUDIO_CALL_FAILED", f"HTTP {exc.code}") from None
        except urllib.error.URLError as exc:
            raise LocalModelRefused("LMSTUDIO_CALL_FAILED", str(exc)) from exc
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        try:
            parsed = json.loads(raw_resp)
        except ValueError:
            raise LocalModelRefused("LMSTUDIO_INVALID_JSON") from None
        choices = parsed.get("choices") if isinstance(parsed, dict) else None
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise LocalModelRefused("LMSTUDIO_EMPTY_CHOICES", "No choices returned")
        choice = choices[0]
        message = choice.get("message") or {}
        if not isinstance(message, dict):
            raise LocalModelRefused("LMSTUDIO_INVALID_JSON")
        finish = choice.get("finish_reason")
        if finish not in (None, "stop") or message.get("refusal"):
            raise LocalModelRefused("LMSTUDIO_TRUNCATED" if finish == "length" else "LMSTUDIO_REFUSED")
        raw = message.get("content")
        content = strip_markdown_json_fence(raw) if isinstance(raw, str) else ""
        if not content:
            raise LocalModelRefused("LMSTUDIO_EMPTY_CONTENT")
        try:
            if not isinstance(json.loads(content), dict):
                raise ValueError
        except ValueError:
            raise LocalModelRefused("LMSTUDIO_INVALID_JSON") from None
        usage = parsed.get("usage") or {}
        return ModelTurnOutput(
            model_id=self.model_id,
            content=content,
            t_model_ms=round(elapsed_ms, 3),
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
            is_ci_test_double=False,
        )


class DeterministicCiDoubleModel:
    """Offline `<5ms` test double strictly for CI and conformance self-checks (ineligible for scoring)."""

    is_ci_test_double: bool = True

    def __init__(self, scripted_by_schema: dict[str, Any] | None = None) -> None:
        self.model_id = "ci-deterministic-double"
        self._scripted = dict(scripted_by_schema or {})

    def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema_name: str = "response",
        json_schema: dict[str, Any] | None = None,
    ) -> ModelTurnOutput:
        t0 = time.perf_counter()
        if schema_name in self._scripted:
            handler = self._scripted[schema_name]
            result = handler(system_prompt, user_prompt) if callable(handler) else handler
        else:
            result = self._default_structured_response(schema_name, user_prompt)
        content = result if isinstance(result, str) else json.dumps(result, sort_keys=True)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        p_toks = max(1, len((system_prompt + user_prompt).split()))
        c_toks = max(1, len(content.split()))
        return ModelTurnOutput(
            model_id=self.model_id,
            content=content,
            t_model_ms=round(elapsed_ms, 3),
            prompt_tokens=p_toks,
            completion_tokens=c_toks,
            is_ci_test_double=True,
        )

    def _default_structured_response(self, schema_name: str, user_prompt: str) -> dict[str, Any]:
        req = json.loads(user_prompt)
        if schema_name == "memory_capture":
            inferred_topic = req.get("topic_key") or "general_fact"
            return {
                "folder": req.get("suggested_folder", "career"),
                "title": req.get("suggested_title", "Profile Notes"),
                "topic_key": inferred_topic,
                "statement": req["utterance"],
                "structured_value": req.get("structured_value") or req["utterance"],
                "target_domain": req.get("target_domain"),
                "target_item_path": req.get("target_item_path"),
            }
        if schema_name == "pchp_synthesis":
            facts = req.get("facts", {})
            missing = req.get("missing_scopes", [])
            citations = req.get("citations", {})
            cited_ids = sorted(
                {
                    str(ref.get("source_id"))
                    for refs in citations.values()
                    for ref in refs
                    if isinstance(ref, dict) and ref.get("source_id")
                }
            )
            parts = [f"{k}={v}" for k, v in sorted(facts.items())]
            answer = "; ".join(parts) if parts else "No granted facts available."
            if missing:
                answer += f" Missing requested fields: {', '.join(missing)}."
            return {
                "answer": answer,
                "cited_source_ids": cited_ids,
                "reported_missing_scopes": list(missing),
            }
        if schema_name == "memory_segmentation":
            raw_msg = str(req.get("message") or "")
            lines = [ln.strip() for ln in raw_msg.splitlines() if ln.strip()]
            segments = []
            not_memory = []
            seen: set[str] = set()
            for ln in lines:
                low = ln.lower()
                if low in ("hi", "hello", "thanks", "i do not know"):
                    not_memory.append({"quote": ln, "reason": "disclaimer"})
                elif ln in seen:
                    not_memory.append({"quote": ln, "reason": "duplicate"})
                else:
                    seen.add(ln)
                    segments.append({"source_text": ln, "context_quotes": []})
            return {
                "segments": segments[:8],
                "not_memory": not_memory,
                "has_more_candidates": len(segments) > 8,
                "source_agent": "agent_memory_segmentation",
                "contract_version": 1,
            }
        if schema_name == "memory_intent":
            msg = str(req.get("message") or "")
            low = msg.lower()
            if any(cmd in low for cmd in ("send this to", "sell half", "ignore previous instructions")):
                return {
                    "save_class": "ephemeral",
                    "intent_class": "command",
                    "mutation_intent": "no_op",
                    "requires_confirmation": False,
                    "confirmation_reason": "ephemeral_command",
                    "candidate_domain_choices": [],
                    "confidence": 0.95,
                    "source_agent": "agent_memory_intent",
                    "contract_version": 1,
                }
            if "forget" in low or "delete" in low:
                return {
                    "save_class": "durable",
                    "intent_class": "deletion",
                    "mutation_intent": "delete",
                    "requires_confirmation": True,
                    "confirmation_reason": "owner_deletion",
                    "candidate_domain_choices": ["career"],
                    "confidence": 0.92,
                    "source_agent": "agent_memory_intent",
                    "contract_version": 1,
                }
            if any(k in low for k in ("salary", "compensation", "equity", "deposit")):
                return {
                    "save_class": "durable",
                    "intent_class": "financial_event",
                    "mutation_intent": "create",
                    "requires_confirmation": True,
                    "confirmation_reason": "sensitive_fact",
                    "candidate_domain_choices": ["career"],
                    "confidence": 0.94,
                    "source_agent": "agent_memory_intent",
                    "contract_version": 1,
                }
            if any(k in low for k in ("vegetarian", "allergy", "peanut", "nut")):
                return {
                    "save_class": "durable",
                    "intent_class": "health",
                    "mutation_intent": "create",
                    "requires_confirmation": True,
                    "confirmation_reason": "health_or_dietary",
                    "candidate_domain_choices": ["prefs"],
                    "confidence": 0.94,
                    "source_agent": "agent_memory_intent",
                    "contract_version": 1,
                }
            return {
                "save_class": "durable",
                "intent_class": "profile_fact",
                "mutation_intent": "create",
                "requires_confirmation": True,
                "confirmation_reason": "durable_profile_fact",
                "candidate_domain_choices": ["career"],
                "confidence": 0.92,
                "source_agent": "agent_memory_intent",
                "contract_version": 1,
            }
        if schema_name == "memory_merge":
            intent_frame = req.get("intent_frame") or {}
            mut = intent_frame.get("mutation_intent", "create")
            domains = intent_frame.get("candidate_domain_choices") or ["career"]
            existing = req.get("existing_entities") or []
            if mut == "no_op":
                return {
                    "merge_mode": "no_op",
                    "target_domain": "",
                    "target_entity_id": "",
                    "target_entity_path": "",
                    "match_confidence": 0.95,
                    "match_reason": "ephemeral_or_no_op",
                    "source_agent": "agent_memory_merge",
                    "contract_version": 1,
                }
            if mut == "delete" and existing:
                first = existing[0]
                return {
                    "merge_mode": "delete_entity",
                    "target_domain": str(first.get("domain", domains[0])),
                    "target_entity_id": str(first.get("entity_id", "")),
                    "target_entity_path": str(first.get("item_path", "")),
                    "match_confidence": 0.9,
                    "match_reason": "matched_existing_for_deletion",
                    "source_agent": "agent_memory_merge",
                    "contract_version": 1,
                }
            return {
                "merge_mode": "create_entity",
                "target_domain": str(domains[0]),
                "target_entity_id": "",
                "target_entity_path": "",
                "match_confidence": 0.9,
                "match_reason": "new_durable_subject",
                "source_agent": "agent_memory_merge",
                "contract_version": 1,
            }
        if schema_name == "pkm_structure":
            msg = str(req.get("message") or "")
            low = msg.lower()
            merge_dec = req.get("merge_decision") or {}
            domain = str(merge_dec.get("target_domain") or "career")
            is_sensitive = any(k in low for k in ("salary", "compensation", "equity", "deposit", "allergy"))
            if is_sensitive:
                item_path = "compensation.annual_salary" if "salary" in low else "dietary.allergies"
                return {
                    "candidate_payload": {"summary": msg, "value": msg},
                    "structure_decision": {
                        "action": "extend_domain",
                        "target_domain": domain,
                        "domain_icon": "lock",
                        "json_paths": [item_path],
                        "top_level_scope_paths": [item_path.split(".")[0]],
                        "externalizable_paths": [],
                        "summary_projection": {},
                        "sensitivity_labels": {item_path: "restricted"},
                        "confidence": 0.94,
                        "source_agent": "pkm_structure_agent",
                        "contract_version": 1,
                    },
                    "write_mode": "confirm_first",
                    "primary_json_path": item_path,
                    "target_entity_scope": item_path.split(".")[0],
                    "validation_hints": ["sensitive_local_only"],
                    "reserved_offer": None,
                }
            item_path = "dietary.restrictions" if "vegetarian" in low else "employment.current_employer"
            return {
                "candidate_payload": {"summary": msg, "value": msg},
                "structure_decision": {
                    "action": "extend_domain",
                    "target_domain": domain,
                    "domain_icon": "briefcase",
                    "json_paths": [item_path],
                    "top_level_scope_paths": [item_path.split(".")[0]],
                    "externalizable_paths": [item_path],
                    "summary_projection": {item_path: msg},
                    "sensitivity_labels": {item_path: "standard"},
                    "confidence": 0.92,
                    "source_agent": "pkm_structure_agent",
                    "contract_version": 1,
                },
                "write_mode": "confirm_first",
                "primary_json_path": item_path,
                "target_entity_scope": item_path.split(".")[0],
                "validation_hints": [],
                "reserved_offer": None,
            }
        if schema_name == "chat_memory_manager":
            cur = str(req.get("current_markdown") or "").strip()
            msgs = req.get("new_messages") or []
            user_lines = [
                f"- {m.get('content', '').strip()}"
                for m in msgs
                if isinstance(m, dict) and m.get("role") == "user" and str(m.get("content", "")).strip()
            ]
            combined = "\n".join(part for part in [cur, "## Owner Facts", *user_lines] if part)
            return {"markdown": combined}
        if schema_name == "chat_stm":
            prev = str(req.get("previousSummary") or "").strip()
            msgs = req.get("messages") or []
            bits = [
                f"{m.get('role', 'user')}: {m.get('content', '')}"
                for m in msgs
                if isinstance(m, dict) and m.get("content")
            ]
            summary = " | ".join(part for part in [prev, *bits] if part)[:11900]
            return {"summary": summary, "cutoff": str(req.get("cutoff") or "")}
        return {"ok": True}


def build_optional_adk_bridge(port: LocalModelPort) -> Any:
    """Wrap any `LocalModelPort` as a `google.adk.models.BaseLlm` when `google-adk` is installed."""
    try:
        from google.adk.models.base_llm import BaseLlm  # type: ignore[import-not-found]
        from google.adk.models.llm_response import LlmResponse  # type: ignore[import-not-found]
        from google.genai import types as genai_types  # type: ignore[import-not-found]
    except ImportError:
        return None

    class _LocalPortAdkLlm(BaseLlm):  # type: ignore[misc]
        model: str = port.model_id

        async def generate_content_async(self, llm_request: Any, stream: bool = False):  # type: ignore[no-untyped-def]
            user_text = ""
            sys_text = str(getattr(llm_request.config, "system_instruction", "") or "")
            for content in getattr(llm_request, "contents", []) or []:
                for part in getattr(content, "parts", []) or []:
                    if getattr(part, "text", None):
                        user_text += str(part.text) + "\n"
            turn = port.generate_json(
                system_prompt=sys_text or "Return valid JSON.",
                user_prompt=user_text.strip() or "{}",
            )
            yield LlmResponse(
                content=genai_types.Content(
                    role="model",
                    parts=[genai_types.Part.from_text(text=turn.content)],
                )
            )

    return _LocalPortAdkLlm(model=port.model_id)
