# Researcher and Builder Extension Guide

[Documentation Hub](README.md) · [Previous: Evaluation Harness & Tracks](harness-and-tracks.md) · [Repository Root](../README.md)

**Status:** `Live` · **Intent:** How-To + Reference

This guide defines the exact boundary between **frozen security and harness contracts** and **open innovation seams**, so research teams and model engineers can innovate on compact local models, LoRA distillation, grammar-constrained decoding, and decomposed vs. fused memory agents while keeping the same stages, output fields and safety rules as hussh One. Test a change against the product before you use it there.

## 1. Frozen Security Seams vs. Open Innovation Seams

| Area | Status | What Belongs Here |
| :--- | :--- | :--- |
| **`custody.py` & `memory/`** | **Frozen** | `HCE1` AES-256-GCM envelope custody, per-item DEK shredding (`forget`), unified `EncryptedBlobStore`, global `topic_key` supersession, PKM CAS revisions, specialist conflict guard, anti-broadening fence, non-externalizable domains, and `WikiMaintenanceRunner` 5-outcome forget propagation |
| **`pchp/`** | **Frozen** | Fail-closed scope registry, `CRT`, `HFG:` `DAT` capability handles, `SealedEnvelope`, `HashChainedTransparencyLog`, and `PuppyRelayEndpoint` `X25519` anti-replay and direction enforcement |
| **`harness/` & Loopback Guard** | **Frozen** | 20-gate Layer-1 conformance, `assert_loopback_endpoint`, per-agent `T_model` / `T_commit` split, Track A `3.5 GB` / `3.0 GB` budget reporting, and Layer-2 blind control `VOID` scoring |
| **Typed Agent Contracts (`agents/contracts.py`)** | **Frozen Schema** | The 6 canonical output schemas (`SegmentationOutput`, `IntentOutput`, `MergeOutput`, `PkmStructureOutput`, `ChatMemoryProposal`, `ShortTermSummary`) ensuring drop-in production harvestability |
| **Model Adapter (`LocalModelPort`)** | **Open Innovation** | Quantized weights (`Q4_K_M`, `QAT`, `MLX`, `ExecuTorch`, `llama.cpp`), LoRA/QLoRA adapters, distilled checkpoints, and grammar-constrained JSON decoding (`json_schema` / `GBNF` / Outlines) |
| **Agent Execution Strategy (`MemoryPipelinePort`)** | **Open Innovation** | Shared KV-prefix caching across the 6 operating agents, stage-specific LoRA hot-swapping, or **fused 1- or 2-pass distilled checkpoints** emitting the exact same typed contracts, plus Track A / Track B sensitivity-aware routing |

> [!IMPORTANT]
> **Semantic Boundary Rule:** All semantic classification, claim segmentation, merge resolution, sensitivity labeling, and counterparty synthesis must be produced by a real model behind `LocalModelPort` or `MemoryPipelinePort`. Replacing model reasoning with hardcoded regex tables, keyword routing maps, or dataset lookup rules violates the Semantic Boundary (`semantic_boundary_clean = False`).

## 2. Two Plug-In Interfaces

### Option A: Plug In Any Local Inference Runtime (`LocalModelPort`)

Implement `LocalModelPort` in `src/hussh_memory_core/runtime/local_model.py` to run the entire 6-agent operating pipeline and PCHP synthesis over LM Studio, `llama.cpp`, Apple MLX, Android LiteRT/NNAPI, or custom PyTorch/ExecuTorch runners:

```python
from hussh_memory_core.runtime import LocalModelPort, ModelTurnOutput

class CustomLocalModel:
    model_id: str = "my-org/compact-memory-3b-q4"
    is_ci_test_double: bool = False

    def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        schema_name: str = "response",
        json_schema: dict[str, object] | None = None,
    ) -> ModelTurnOutput:
        # Execute local inference (zero cloud calls) with strict JSON Schema enforcement
        ...
```

### Option B: Plug In a Fused or Distilled Multi-Stage Pipeline (`MemoryPipelinePort`)

To test whether a distilled 3B to 4B model can fuse stages (for example combining `Segmentation + Intent` or `Merge + PKM Structure`) while preserving exact drop-in production contracts, implement `MemoryPipelinePort` from `src/hussh_memory_core/agents/contracts.py` returning the exact typed Pydantic outputs (`SegmentationOutput`, `IntentOutput`, `MergeOutput`, `PkmStructureOutput`, `ChatMemoryProposal`, `ShortTermSummary`).

## 3. High-Leverage Research Directions

1. **Prefix-Cached 6-Agent Execution vs. Distilled Fusion:** All four PKM stages share `pkm_memory_kernel.v3.md` as an immutable system prefix. Benchmarking KV-prefix reuse against fused LoRA distillation on `<= 3.0 GB` smartphone footprints is a prime Track A contribution.
2. **Sensitivity-Label Precision (`restricted` / `confidential`):** Training compact local models to separate sensitive facts (compensation, health, immigration, deposits) from `externalizable_paths` with near-zero false negatives directly strengthens the PCHP privacy boundary.
3. **Temporal Normalization & Supersession Fidelity:** Anchoring relative dates (`"next Friday"`, `"last quarter"`) against `observed_at` ISO timestamps directly improves Layer-2 `relative-date-accuracy` and `durable-only` blind judge scores.

## 4. Pre-Submission Verification Checklist

Run these commands locally before sharing benchmarks or pull requests:

```bash
# 1. Full unit and negative-control test suite
pytest -q

# 2. Layer-1 20-gate conformance against your actual resident local model
hussh-memory conformance --lmstudio-model <your-model-id>

# 3. Dedicated 6-agent operating memory benchmark + maintenance lint
hussh-memory agents-bench --lmstudio-model <your-model-id>

# 4. Unhinted end-to-end encrypted demo + ciphertext & transparency-log audit
hussh-memory demo --store-dir .local_store/verify --lmstudio-model <your-model-id> --track b --unhinted
hussh-memory inspect --store-dir .local_store/verify
```

Confirm in the JSON output that:
- `all_conformance_checks_passed` is `true` (`gates_passed == 20`)
- `telemetry.leaderboard_eligible` is `true`
- `telemetry.semantic_boundary_clean` is `true`
- `maintenance_lint.healthy` is `true`
- `disk_ciphertext_audit.all_envelopes_hce1_encrypted` is `true`
- `pchp_transparency_log.chain_verified` is `true`
