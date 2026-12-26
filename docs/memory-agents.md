# Operating Memory Agents and Maintenance Runner

[Documentation Hub](README.md) · [Repository Root](../README.md) · [Previous: Memory & Unified Blobs](memory-and-blobs.md) · [Next: PCHP & Sealed Puppy Relay](pchp-and-puppy-relay.md)

**Status:** `Live` · **Intent:** Explanation + Reference

Encrypted storage alone does not make a personal agent intelligent. Keeping personal information clean, accurate, sensitivity-segregated, and contradiction-free over months of unstructured owner messages and documents requires dedicated **operating memory agents** that continuously curate and maintain the store.

**hussh Superintelligence Memory Core** exposes six reference contracts over `LocalModelPort`. Four stages prepare per-message changes. Chat consolidation and short-term summarization run separately. The product host controls scheduling.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/memory-architecture-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/memory-architecture-light.png" />
    <img alt="hussh 6 operating memory agents and sensitivity segregation pipeline" src="assets/brand/memory-architecture-light.png" width="100%" />
  </picture>
</p>

> [!IMPORTANT]
> **Possessing Memory Is Not Permission to Share It:** Every operating memory agent inherits the shared **PKM Memory Kernel v3** (`src/hussh_memory_core/agents/manifests/pkm_memory_kernel.v3.md`). Sensitive facts (compensation, equity, health, immigration, housing deposits) are remembered fully encrypted for the owner, tagged `restricted` or `confidential`, and held strictly local-only (`exposure_eligibility = False`) unless explicitly authorized through a PCHP consent handshake.

## 1. The 6 Operating Memory Agents (Reference Contracts)

The stages, output fields and safety rules follow the agents in hussh One. The prompts are shorter and are not identical. Two product formats are outside this library: `soul_markdown_v1` bullets and `business_directory_v1` records.

All 6 manifests live in `src/hussh_memory_core/agents/manifests/` and execute over strict `json_schema` decoding behind `LocalModelPort`:

| Stage | Agent & Manifest | Responsibility & Output Contract |
| :--- | :--- | :--- |
| **01** | `agent_memory_segmentation` (`memory_segmentation.yaml`) | Splits raw owner text into exact verbatim claims (up to 8 per batch), flags duplicates/disclaimers, and drops raw secrets (`segments`, `not_memory`, `has_more_candidates`). |
| **02** | `agent_memory_intent` (`memory_intent.yaml`) | Separates `durable` memory from `ephemeral` commands or `ambiguous` fragments (`save_class`, `intent_class`, `mutation_intent`, `requires_confirmation`). |
| **03** | `agent_memory_merge` (`memory_merge.yaml`) | Reconciles each claim against `existing_entities` by subject to decide `create`, `extend`, `correct`, `delete`, or `no_op` (`merge_mode`, `target_domain`, `target_entity_path`). |
| **04** | `agent_pkm_structure` (`pkm_structure.yaml`) | Projects claims into nested PKM JSON, tags **`sensitivity_labels`** (`restricted` / `confidential` / `standard`), lists **`externalizable_paths`**, and guards specialist branches. |
| **05** | `agent_chat_memory_manager` (`chat_memory_manager.yaml`) | Proposes a replacement for the owner’s `memory.md` (`one.memory.md.v1`), honoring `forget` requests, ignoring unverified assistant claims, and rejecting secrets (`markdown`). |
| **06** | `agent_chat_stm` (`chat_stm.yaml`) | Rewrites the bounded short-term summary (`<= 12,000` chars) with prompt-injection defense and verbatim `cutoff` echo (`summary`, `cutoff`). Calls something booked or sent only when a receipt confirms it. Never copies passwords, codes, card or government ID numbers. |

### Host decisions

The single extraction API `capture_memory_turn` returns a pending `proposal` only. It lacks a sensitivity decision. `ingest_blob_with_claim` also seals its source privately. Neither operation publishes the proposal. The blind judge grades proposals without writing them. Only the isolated synthetic harness materializes matching fixture examples. The demo requires the pinned public fixture for that step and reports `pending_captures` for unmatched inputs.

The host must serialize mutations of the local store. Review captures the target revision and object generation before invoking the callback. A changed generation refuses the operation even if the content is identical. Refusals are per segment, so earlier receipts survive a later invalid target. An approved deletion covers the item and its linked active Wiki claim as shown by `forget_scope`.

The raw source is sealed before segmentation and excluded from general Wiki recall. For direct owner turns, `process_memory_message` may save a new standard fact silently only with an explicit model create, no requested confirmation, a matching externalizable path and `can_save`. Set `review_mode=True` to require review. A supplied `confirm(proposal)` must return exactly `True`. Sensitive, uncertain, existing, shared and destructive operations require review. Reserved branches cannot be authorized here.

Use `compile_text_upload` for UTF-8 text, Markdown or CSV. It runs the four operating stages on the actual content. Uploads always require review and cannot authorize deletion. Extract other formats in the host first. The legacy summary API remains proposal-only.

The trusted host calls `edit_core_override` only after selecting `identity.md`, `soul.md` or `style.md`. Confirm the exact old and new text. Each override is secret-screened, limited to 32,000 characters and stored using encrypted compare-and-swap. Read `fresh_core_tail()` on each Tier 3 assembly. Keep `memory.md` with `agent_chat_memory_manager`, record approved transitions and filter recall through the durable fence.

An approved restricted or confidential fact goes directly to private PKM if the branch permits that writer. An ordinary Wiki commit and its projection have separate results. A specialist conflict returns a Wiki claim identifier with `projection_state="conflicted"` and `committed=False`. The host must inspect the receipt. The Python result includes stage objects and owner text. Avoid logging it. The benchmark exposes aggregate counts and telemetry by default. Use `--verbose` only for disposable synthetic examples.

`recall_owner_facts(query, verify_owner=...)` returns the owner's current facts, including approved private ones. The host callback must return exactly `True` on every call, otherwise the call refuses with `OWNER_RECALL_DENIED`. Verify the live owner session there. Private values stay out of the Wiki, the digest and every outward answer, so keep the result out of logs, shared context and anything sent to another person.

Forgetting one item of a grouped record returns `forget_scope="record_part"` and always needs the owner's review. The model proposes what stays. The host accepts only a pure removal, where nothing is added, reworded or moved, and refuses it for a branch with active recipients or a specialist owner. The other items keep their values. Forgetting every item of a grouped record in one request is refused.

Before writing a page, the chat memory manager notes what the owner is doing, then gives every item a basis. Only `lasting` and `removal` may change a page. A request for one answer, a passing remark, an imagined scene and somebody else's words may not. The host puts back any page on which nothing was placed for one of those two reasons. This check covers whole pages. It cannot catch an extra line on a page that also received a real change, so review still matters.

The structure agent writes one `exposure` sentence before it labels a record: what a stranger who read it could reach, enter, find or take. Facts about physical access to the owner's space or belongings are `restricted`. The sentence is a working note and is not stored.

## 2. Continuous Wiki Maintenance, RYOW Barrier, Deletion Fences, and Transactional Review

Alongside the 6 model-backed agents, `src/hussh_memory_core/memory/maintenance.py` and `src/hussh_memory_core/memory/review.py` enforce deterministic encrypted memory hygiene and consistency:

1. **Ciphertext & Digest Lint (`run_maintenance_lint`):** Verifies that 100% of stored CAS objects begin with `HCE1`, enforces the `hot.md <= 8,000` character budget, detects normalized statement-fingerprint duplicates across Wiki pages, and reports stale or `private_candidate` PKM counts.
2. **5-Outcome Cryptographic `forget` Propagation (`propagate_forget`):** Coordinates erasure across blobs, Wiki claims, and PKM projections while protecting active grant-pinned domains unless explicitly unpinned:
   - `shredded_blob` (per-item encryption key shredded and ciphertext deleted)
   - `tombstoned_claim` (sealed, create-only `wtb_*` marker stored separately from the page)
   - `stale_pkm_projection` (downstream PKM document automatically marked `stale`, `exposure_eligibility = False`)
   - `grant_pinned_protected` (preserved when pinned by an active consent grant unless `force_unpin=True`)
   - `not_found` (clean no-op audit outcome)
3. **Read-Your-Own-Writes (RYOW) Barrier (`MemoryWriteBarrier`):** Promotes and settles any pending memory write before Turn N+1 reads stored memory so immediate follow-up turns never observe pre-commit stale facts.
4. **Durable Hash-Only Deletion Fence (`EncryptedDeletionFenceStore` / `MemoryDeletionFence`):** Records removed-fact token and value hashes (`epoch`, `token_hashes`, `value_hashes`, zero plaintext persisted) inside an `HCE1`-encrypted CAS object for the newest 128 fingerprints. The host records approved changes and filters recalled statements as described in [Chat memory deletion](memory-and-blobs.md#chat-memory-deletion).
5. **Transactional Memory Review (`AdditiveOnlyReviewSink` & `apply_transactional_memory_review`):** Both `forget` and `supersede` retire an existing record. A narrowed caller without retirement authority receives `AdditiveOnlyReviewSink`, which validates shape first (keeping malformed calls as ordinary shape refusals) and denies any well-formed retirement whole (`forget_not_permitted` / `supersede_not_permitted`). Under retire-or-abort semantics, any authority denial aborts the entire pass (writing zero additive items and holding `checkpoint_seq`) so half a correction never lands beside a stale fact. For multiple writes, pass a single rollback-capable transaction context and bind every callback to that transaction. Missing handlers and missing required transactions fail before the first write. A standalone callback must be atomic. Callback or commit failure yields no checkpoint.
6. **Empty-Memory Honesty & Long-Paste Handling:** Forgetting against an empty `memory.md` returns cleanly with `already_empty = True` without inventing prior facts or failing as an unsafe edit; pasted notes up to `CHAT_MESSAGE_MAX_CHARS = 64,000` characters are admitted safely as untrusted source material while rejecting oversized or NUL-containing inputs.

## 3. Decomposed Micro-Agents vs. Fused Distilled Models

On modern AI-native smartphones (`<= 3.5 GB` Peak RSS hard cap, `<= 3.0 GB` sustained target), a central open research question is whether compact 3B to 4B models achieve higher accuracy and lower latency by:

1. **Optimizing the Canonical 6-Agent Graph:** Using shared KV-cache prefixes (`pkm_memory_kernel.v3.md`), stage-specific LoRA adapters, and grammar-constrained `json_schema` decoding per stage.
2. **Distilling into a Fused Checkpoint (`MemoryPipelinePort`):** Collapsing multiple stages into 1 or 2 local passes while emitting the **exact same typed contracts** (`SegmentationOutput`, `IntentOutput`, `MergeOutput`, `PkmStructureOutput`, `ChatMemoryProposal`, `ShortTermSummary`) and passing all **20 Layer-1 conformance gates** plus the **Layer-2 Blind Judge**.

## 4. Benchmarking All 6 Operating Agents Locally

Run the dedicated operating-agent benchmark against any resident open-weight model in **LM Studio** (`http://127.0.0.1:1234/v1`):

```bash
# Offline CI plumbing check (< 1s, leaderboard_eligible = false)
hussh-memory agents-bench

# Live per-agent latency & schema benchmark against a resident local model
hussh-memory agents-bench --lmstudio-model google/gemma-4-12b
```

The command reports per-agent timing, token counts, schema validity, aggregate proposal counts, commit timing and lint separately. No approval callback is installed for this command.
