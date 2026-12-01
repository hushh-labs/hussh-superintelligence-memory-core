# Researcher and Builder Extension Guide

[Documentation Hub](README.md) · [Previous: Evaluation Harness & Tracks](harness-and-tracks.md) · [Repository Root](../README.md)

This guide defines the exact boundary between **frozen security and harness contracts** and **open innovation seams**, so research teams and model engineers can iterate rapidly on compact local models, memory synthesis, and sensitivity routing without breaking conformance.

## 1. Frozen Security Seams vs. Open Innovation Seams

| Area | Status | What Belongs Here |
| :--- | :--- | :--- |
| **`custody.py` & `memory/`** | **Frozen** | `HCE1` AES-256-GCM envelope custody, per-item DEK shredding (`forget`), unified `EncryptedBlobStore`, global `topic_key` supersession, PKM CAS revisions, specialist conflict guard, anti-broadening fence, and non-externalizable domain guard |
| **`pchp/`** | **Frozen** | Fail-closed scope registry, `CRT`, `HFG:` `DAT` capability handles, `SealedEnvelope`, `HashChainedTransparencyLog`, and `PuppyRelayEndpoint` `X25519` anti-replay and direction enforcement |
| **`harness/` & Loopback Guard** | **Frozen** | 12-gate Layer-1 conformance, `assert_loopback_endpoint`, split `T_model` / `T_commit` timing, Track A `3.5 GB` / `3.0 GB` budget reporting, and Layer-2 blind control `VOID` scoring |
| **Model Adapter (`LocalModelPort`)** | **Open Innovation** | Quantized weights (`Q4_K_M`, `QAT`, `MLX`, `ExecuTorch`, `llama.cpp`), LoRA/QLoRA adapters, distilled checkpoints, and grammar-constrained JSON decoding (`json_schema` / `GBNF` / Outlines) |
| **Memory Synthesis & Planning (`runtime/`)** | **Open Innovation** | Multi-hop retrieval over `EncryptedBlobStore` and `EncryptedWikiLibrary`, micro-step decomposition for 3B to 4B models, conflict-resolution reasoning, and Track A / Track B sensitivity-aware routing |

> [!IMPORTANT]
> **Semantic Boundary Rule:** All semantic classification, claim extraction, domain/path derivation, and counterparty synthesis must be produced by a real model behind `LocalModelPort`. Replacing model reasoning with hardcoded regex tables, keyword routing maps, or dataset-specific lookup rules violates the Semantic Boundary (`semantic_boundary_clean = False`).

## 2. Implementing a Custom `LocalModelPort`

Any local inference runtime (LM Studio, Ollama over loopback, `llama.cpp`, Apple MLX, Android NNAPI/LiteRT, or custom Python harness) plugs in by implementing the two-method `LocalModelPort` protocol in `src/hussh_memory_core/runtime/local_model.py`:

```python
from hussh_memory_core.runtime import LocalModelPort, ModelInvocationResult

class CustomLocalModel:
    model_id: str = "my-org/compact-memory-3b-q4"
    is_ci_test_double: bool = False

    def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema_hint: dict[str, object],
        task_name: str,
    ) -> ModelInvocationResult:
        # Run local inference (zero cloud calls) with strict JSON Schema enforcement
        ...
```

### Structured JSON Schemas Used by the Core

1. **`memory_capture` (`MEMORY_CAPTURE_JSON_SCHEMA`):** Emits `{topic_key, folder, title, statement, structured_value, target_domain, target_item_path}` from raw blob or utterance input while respecting non-externalizable boundaries.
2. **`pchp_synthesis` (`PCHP_SYNTHESIS_JSON_SCHEMA`):** Emits `{answer, cited_source_ids, reported_missing_scopes}` strictly grounded in the decrypted PCHP `SealedEnvelope`, explicitly listing every missing scope rather than speculating.

## 3. High-Leverage Research Directions for Local Models

1. **Grammar-Constrained Decoding on 3B to 4B Models:** Pairing `json_schema` or `GBNF` constrained decoding with 4-bit quantized 3B to 4B checkpoints eliminates dropped nested PKM fields while staying under the `<= 3.0 GB` sustained Track A efficiency target.
2. **Temporal Normalization & Supersession Accuracy:** Training compact adapters on relative dates (`"next Friday"`, `"last quarter"`) anchored against `observed_at` ISO timestamps directly improves Layer-2 `relative-date-accuracy` and `durable-only` scores.
3. **Sensitivity-Aware Track A / Track B Routing:** Keeping high-sensitivity domains strictly on-phone while routing complex multi-document synthesis over the Sealed Puppy Relay (`X25519 + AES-256-GCM`) balances privacy custody with reasoning depth.

## 4. Pre-Submission Verification Checklist

Run these three commands locally before sharing benchmarks or pull requests:

```bash
# 1. Full unit and negative-control test suite
pytest -q

# 2. Layer-1 12-gate conformance against your actual resident local model
hussh-memory conformance --lmstudio-model <your-model-id>

# 3. Unhinted end-to-end encrypted demo + ciphertext & transparency-log audit
hussh-memory demo --store-dir .local_store/verify --lmstudio-model <your-model-id> --track b --unhinted
hussh-memory inspect --store-dir .local_store/verify
```

Confirm in the JSON output that:
- `all_conformance_checks_passed` is `true`
- `telemetry.leaderboard_eligible` is `true`
- `telemetry.semantic_boundary_clean` is `true`
- `disk_ciphertext_audit.all_envelopes_hce1_encrypted` is `true`
- `pchp_transparency_log.chain_verified` is `true`
