# Operating Memory Agents and Maintenance Runner

[Documentation Hub](README.md) · [Repository Root](../README.md) · [Previous: Memory & Unified Blobs](memory-and-blobs.md) · [Next: PCHP & Sealed Puppy Relay](pchp-and-puppy-relay.md)

**Status:** `Live` · **Intent:** Explanation + Reference

Encrypted storage alone does not make a personal agent intelligent. Keeping personal information clean, accurate, sensitivity-segregated, and contradiction-free over months of unstructured owner messages and documents requires dedicated **operating memory agents** that continuously curate and maintain the store.

**hussh Superintelligence Memory Core** replicates the exact **6-agent operating memory suite** and **Continuous Wiki Maintenance Runner** operated inside [hussh One](https://github.com/hushh-labs/hushh-research), cleanly abstracted onto `LocalModelPort` and the **PCHP** consent boundary so any local model, LoRA adapter, quantized checkpoint, or decoding breakthrough discovered here drops straight back into production with zero ground-up rewrite.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/memory-architecture-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/memory-architecture-light.png" />
    <img alt="hussh 6 operating memory agents and sensitivity segregation pipeline" src="assets/brand/memory-architecture-light.png" width="100%" />
  </picture>
</p>

> [!IMPORTANT]
> **Possessing Memory Is Not Permission to Share It:** Every operating memory agent inherits the shared **PKM Memory Kernel v3** (`src/hussh_memory_core/agents/manifests/pkm_memory_kernel.v3.md`). Sensitive facts (compensation, equity, health, immigration, housing deposits) are remembered fully encrypted for the owner, tagged `restricted` or `confidential`, and held strictly local-only (`exposure_eligibility = False`) unless explicitly authorized through a PCHP consent handshake.

## 1. The 6 Operating Memory Agents (1-to-1 Contract Compatibility)

All 6 manifests live in `src/hussh_memory_core/agents/manifests/` and execute over strict `json_schema` decoding behind `LocalModelPort`:

| Stage | Agent ID & Manifest | Single Focused Responsibility | Key Typed Output Contract |
| :--- | :--- | :--- | :--- |
| **01** | `agent_memory_segmentation` (`memory_segmentation.yaml`) | Splits raw owner text or documents into exact verbatim candidate claims (up to 8 per batch), accounts for `duplicate` and `disclaimer` lines, and omits raw secrets | `segments[{source_text, context_quotes}]`, `not_memory[{quote, reason}]`, `has_more_candidates` |
| **02** | `agent_memory_intent` (`memory_intent.yaml`) | Separates `durable` personal memory from `ephemeral` live commands or `ambiguous` fragments; classifies `intent_class` and `mutation_intent` (`create`, `extend`, `correct`, `delete`, `no_op`) | `save_class`, `intent_class`, `mutation_intent`, `candidate_domain_choices`, `requires_confirmation` |
| **03** | `agent_memory_merge` (`memory_merge.yaml`) | Reconciles each durable claim against `existing_entities` by subject (never wording alone) to decide `create_entity`, `extend_entity`, `correct_entity`, `delete_entity`, or `no_op` | `merge_mode`, `target_domain`, `target_entity_id`, `target_entity_path`, `match_reason` |
| **04** | `agent_pkm_structure` (`pkm_structure.yaml`) | Projects the reconciled claim into nested NoSQL PKM JSON, explicitly tags **`sensitivity_labels`** (`restricted` / `confidential` / `standard`), lists **`externalizable_paths`**, builds a privacy-safe `summary_projection`, and respects reserved specialist branches | `candidate_payload`, `structure_decision`, `sensitivity_labels`, `externalizable_paths`, `write_mode`, `reserved_offer` |
| **05** | `agent_chat_memory_manager` (`chat_memory_manager.yaml`) | Maintains a consolidated rolling owner `memory.md` (`one.memory.md.v1`) from incremental chat messages, honoring explicit `forget` requests, ignoring unverified assistant claims, and rejecting secrets | `markdown` (complete bounded replacement document) |
| **06** | `agent_chat_stm` (`chat_stm.yaml`) | Rewrites the bounded rolling short-term conversation summary (`<= 12,000` characters) while defending against prompt injection and echoing the exact supplied `cutoff` token | `summary` (`<= 12,000` chars), `cutoff` (exact verbatim match) |

## 2. Continuous Wiki Maintenance Runner (`WikiMaintenanceRunner`)

Alongside the 6 model-backed agents, `src/hussh_memory_core/memory/maintenance.py` operates deterministic encrypted memory hygiene:

1. **Ciphertext & Digest Lint (`run_maintenance_lint`):** Verifies that 100% of stored CAS objects begin with `HCE1`, enforces the `hot.md <= 8,000` character budget, detects normalized statement-fingerprint duplicates across Wiki pages, and reports stale or `private_candidate` PKM counts.
2. **5-Outcome Cryptographic `forget` Propagation (`propagate_forget`):** Coordinates erasure across blobs, Wiki claims, and PKM projections while protecting active grant-pinned domains unless explicitly unpinned:
   - `shredded_blob` (per-item encryption key shredded and ciphertext deleted)
   - `tombstoned_claim` (`wtb_*` tombstone written to the Wiki page)
   - `stale_pkm_projection` (downstream PKM document automatically marked `stale`, `exposure_eligibility = False`)
   - `grant_pinned_protected` (preserved when pinned by an active consent grant unless `force_unpin=True`)
   - `not_found` (clean no-op audit outcome)

## 3. Decomposed Micro-Agents vs. Fused Distilled Models

On modern AI-native smartphones (`<= 3.5 GB` Peak RSS hard cap, `<= 3.0 GB` sustained target), a central open research question is whether compact 3B to 4B models achieve higher accuracy and lower latency by:

1. **Optimizing the Canonical 6-Agent Graph:** Using shared KV-cache prefixes (`pkm_memory_kernel.v3.md`), stage-specific LoRA adapters, and grammar-constrained `json_schema` decoding per stage.
2. **Distilling into a Fused Checkpoint (`MemoryPipelinePort`):** Collapsing multiple stages into 1 or 2 local passes while emitting the **exact same typed contracts** (`SegmentationOutput`, `IntentOutput`, `MergeOutput`, `PkmStructureOutput`, `ChatMemoryProposal`, `ShortTermSummary`) and passing all **16 Layer-1 conformance gates** plus the **Layer-2 Blind Judge**.

## 4. Benchmarking All 6 Operating Agents Locally

Run the dedicated operating-agent benchmark against any resident open-weight model in **LM Studio** (`http://127.0.0.1:1234/v1`):

```bash
# Offline CI plumbing check (< 1s, leaderboard_eligible = false)
hussh-memory agents-bench

# Live per-agent latency & schema benchmark against a resident local model
hussh-memory agents-bench --lmstudio-model google/gemma-4-12b
```

The command reports per-agent `t_model_ms`, token counts, schema validity, local-only sensitivity isolation (`local_only_sensitive`), `t_commit_ms`, and `WikiMaintenanceRunner` lint status separately.
