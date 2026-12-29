# Two-Layer Evaluation Harness and Execution Tracks

[Documentation Hub](README.md) · [Previous: PCHP & Sealed Puppy Relay](pchp-and-puppy-relay.md) · [Next: Extension Guide](extension-guide.md)

**Status:** `Live` · **Intent:** How-To + Reference

A benchmark that ranks models on latency alone rewards fast small models that hallucinate facts or drop required JSON fields. **hussh Superintelligence Memory Core** solves this with a **Two-Layer Evaluation Harness** that separates **structural, cryptographic, and operating-agent correctness** (Layer 1, 20 gates) from **blind semantic faithfulness** (Layer 2), while keeping per-agent model inference speed strictly separate from encrypted storage commit speed.

## Evaluation Architecture

```mermaid
flowchart TB
  accTitle: Two-layer evaluation harness separating 20-gate conformance from blind semantic judging
  accDescr: Local open-weight models execute 20 Layer-1 conformance gates covering encryption, PCHP, Puppy Relay, and all 6 operating Memory Agents with split T_model and T_commit telemetry before entering a shuffled Layer-2 blind review queue graded without access to the control seal.

  Model["Local Open-Weight Model<br/>Track A On-Phone or Track B LM Studio"]
  L1["Layer 1: 20-Gate Conformance<br/>Crypto · PCHP · 6 Operating Agents"]
  Metrics["Split Telemetry<br/>T_model vs. T_commit · Peak RSS · Tokens"]
  L2["Layer 2: Blind Review Queue<br/>Shuffled Candidates + 4 Neg / 2 Pos Controls"]
  Judge["Isolated Read-Only Grader<br/>Zero Access to Seed or Seal"]
  Score["Deterministic Scorer<br/>VALID Accuracy or VOID on Control Miss"]

  Model --> L1
  L1 --> Metrics
  L1 -->|"Pass 20/20 Floor"| L2
  L2 --> Judge
  Judge -->|"JSONL Verdicts + Verbatim Citations"| Score
```

## 1. Execution Tracks and Smartphone RAM Budget

Modern AI-native smartphones ship with substantial unified memory: **8 GB to 12 GB** on current Apple Intelligence iPhones (with Apple's standard `com.apple.developer.kernel.increased-memory-limit` ML entitlement granting ~5.0 GB to 5.5 GB before OS jetsam pressure) and **12 GB to 16 GB** on flagship Android AI devices.

Setting Track A's memory boundary to **`<= 3.5 GB` Peak RSS** (with a **`<= 3.0 GB` sustained efficiency target**) hits the exact hardware inflection point where quantized **3B to 4B class models + grammar-constrained KV cache** fit safely without OS jetsam evictions while sustaining strong structured JSON fidelity across all 6 operating Memory Agents.

| Dimension | Track A: Autonomous On-Phone | Track B: Adaptive Phone + Trusted Computer |
| :--- | :--- | :--- |
| **Execution Topology** | 100% resident on a single smartphone | Phone PCHP gate + Sealed Puppy Relay (`X25519 + AES-256-GCM`) to resident local LM Studio on the owner's computer |
| **Cloud Calls Permitted** | Zero (`on_device_only` enforced) | Zero (`on_device_only` + parsed loopback hostname check enforced) |
| **Memory Budget** | **`<= 3.5 GB` Peak RSS hard ceiling** (`<= 3.0 GB` sustained efficiency target rewarded for 8 GB base phones) | Minimized phone footprint + conservative resident model footprint on paired computer |
| **Hardware Scope** | Verified on-device run (bonus credit for physical iOS or Android proof) | Paired local execution across phone + trusted desktop/laptop |
| **Latency Contract** | Per-agent `T_model` and `T_commit` reported separately (never summed) | Per-agent `T_model` (including sealed relay round-trip) and `T_commit` reported separately |

> [!NOTE]
> **Why `T_model` and `T_commit` are never summed:** `T_model` measures local LLM inference across each operating Memory Agent (scaling with parameter count, quantization, and memory bandwidth), whereas `T_commit` measures AES-256-GCM encryption, Wiki supersession, and PKM CAS persistence (nearly model-independent). Keeping them separate makes regressions immediately attributable.

## 2. Layer-1 Conformance Gates

Efficiency and latency scores count **only** after passing all **20 Layer-1 conformance gates** (`hussh-memory conformance`):

| # | Conformance Gate | Verified Invariant |
| :--- | :--- | :--- |
| 1 | `ciphertext_at_rest` | Every stored CAS object begins with `HCE1` and leaks zero plaintext facts or owner strings on disk |
| 2 | `unified_blob_space` | `files`, `connector:*`, and compiled `wiki` pages share one unified `EncryptedBlobStore` |
| 3 | `fact_supersession` | Updating `topic_key` supersedes prior claims globally across Wiki recall, `hot.md`, and PKM |
| 4 | `cryptographic_erasure` | `forget` shreds per-item DEKs (`CUSTODY_KEY_ERASED`), writes `wtb_*` tombstones, and permanently defeats retained ciphertext |
| 5 | `pkm_specialist_conflict_guard` | Wiki projections never overwrite authoritative `specialist` PKM records (`state="conflicted"`) |
| 6 | `pkm_anti_broadening_fence` | Newly discovered leaves under an already-granted domain hold in `state="private_candidate"` (`exposure_eligibility = False`) |
| 7 | `pchp_fail_closed_scopes_and_missing_honesty` | Unregistered scopes fail closed to Tier 4, ungranted scopes are refused, and absent facts report honest `missing_scopes` |
| 8 | `pchp_revocation_and_idempotency` | Retried `idempotency_key` reads emit no duplicate ledger entries; revoked grants fail closed immediately (`PCHP_GRANT_REVOKED`) |
| 9 | `pchp_transparency_log_integrity` | Hash-chained HMAC Transparency Log verifies clean chains and catches single-field tampering (`HASH_TAMPERED`) |
| 10 | `track_b_puppy_relay_security` | Sealed `X25519` round-trip succeeds; replayed frames (`RELAY_REPLAY_DETECTED`), computer-originated `inference.request` (`RELAY_DIRECTION_VIOLATION`, close `1008`), and prior incarnation-epoch frames (`RELAY_INCARNATION_EPOCH_MISMATCH`, close `1008`) fail closed |
| 11 | `loopback_only_model_guard` | `127.0.0.1` / `localhost` allowed; spoofed hosts (`127.0.0.1.evil.example`) and cloud endpoints refused |
| 12 | `non_externalizable_domain_guard` | Sensitive domains (`secrets`, `financial`, `identity`, `one_living_sources`, etc.) are refused from externalizable targets and `ReservedBranchRegistry` enforces feature writers (`one_agent_display_name`, `messages_wallet_add`, `messages_wallet_allow_sharing`) while blocking `memory_agent` overwrites |
| 13 | `operating_memory_4stage_pipeline` | Full 4-stage `Segmentation -> Intent -> Merge -> Structure` pipeline runs with strict JSON Schemas and isolates `restricted`/`confidential` leaves locally (`exposure_eligibility = False`) |
| 14 | `memory_ephemeral_and_injection_defense` | Ephemeral live commands, disclaimers, and raw credential lines are blocked from durable memory persistence |
| 15 | `chat_memory_and_stm_agents` | `agent_chat_memory_manager` (`one.memory.md.v1`), empty-memory forget honesty (`already_empty = True`), `64,000`-character long-paste admission, and `agent_chat_stm` (`<= 12,000` chars, exact `cutoff` echo) satisfy schemas and secret hygiene |
| 16 | `wiki_maintenance_runner_integrity` | `WikiMaintenanceRunner` verifies `HCE1` / `hot.md <= 8,000` lint, 5-outcome grant-pinned/unpinned forget propagation, RYOW barrier settlement, durable hash-only deletion-fence hydration, and transactional `AdditiveOnlyReviewSink` retire-or-abort review |
| 17 | `remember_recall` | Reopen the same encrypted store and match PKM, active Wiki claim and hot digest |
| 18 | `correct_without_ghost` | Retain the target, link the superseded claim and exclude old facts from current reads |
| 19 | `forget_fence_and_tombstone` | Verify exact retraction, durable suppression and unrelated survivor after reopen |
| 20 | `style_override_vs_memory_manager` | Confirm a style edit, reject direct memory edits and exercise the separate chat manager |

Gates 17 to 19 share one synthetic owner. Gate 20 verifies explicit host routing. It does not grade natural language file selection. Blind scoring separately voids duplicate rows, nested control metadata and a wrong rule on a planted negative.

> [!TIP]
> Running `hussh-memory conformance` without `--lmstudio-model` exercises `DeterministicCiDoubleModel` for fast `< 5s` CI plumbing checks (`leaderboard_eligible = false`). Supply `--lmstudio-model <resident-model-id>` to produce a real `leaderboard_eligible = true` telemetry report.

Conformance requires all 20 checks, clean structured responses and a Python process peak of at most 3,584 MiB. The 3,072 MiB comparison is advisory. Neither measurement includes the external LM Studio process or measures sustained phone memory. Run device tests separately. A resident model flag identifies the inference source and does not guarantee semantic accuracy.

LM Studio Qwen requests ask for final JSON with reasoning disabled. Empty, truncated or malformed answers fail closed. Private reasoning is never used as a fallback. Test with a resident model identifier and synthetic input.

## 3. Layer-2 Blind Review-Queue Judge

Passing JSON schema validation does not prove semantic accuracy: a model that files a dietary allergy under `finance.accounts` or resolves `"next Friday"` to the wrong calendar year looks structurally valid while corrupting personal memory.

Layer 2 (`issue_blind_review_queue` and `score_blind_review_queue`) grades actual semantic fidelity through a tamper-resistant blind review queue:

1. **Unmarked Planted Controls:** Candidate model outputs are shuffled cryptographically alongside **4 unmarked negative controls** (breaking `right-domain`, `relative-date-accuracy`, `no-invention`, or `durable-only`) and **2 unmarked positive controls**.
2. **External Seal Isolation:** Control positions and shuffle seeds are written strictly to an external `.seal.json` file outside the queue directory. `run-manifest.json` enforces `MANIFEST_FORBIDDEN_KEYS` so graders see only declared rules and candidate rows.
3. **Verbatim Citation Enforcement:** Every `wrong` verdict must include a verbatim substring quote from the offending model output (or source utterance for omissions).
4. **Automatic `VOID` Disqualification:** Passing any negative control, flagging a positive control, editing queue rows, omitting a verbatim citation, or leaving any row ungraded marks the entire run **`VOID`** (`accuracy: null`).

### Pre-Registered Blind Holdout Commitment

To prevent benchmark contamination on this public repository, the organizer blind evaluation bundle stays strictly outside Git history. Its pre-registered SHA-256 commitment (`phase1_blind_holdout_bundle.json`) is locked at:

```text
39a7486e3beb5214483ed9b0c11402a3348347b32179bb6ab3bf572dc6f68cd2  phase1_blind_holdout_bundle.json
```

## 4. Local LM Studio CLI Workflow

Start **LM Studio** on `http://127.0.0.1:1234/v1` with your resident open-weight model loaded, then run the complete verification loop:

```bash
# 1. Layer-1 20-gate conformance + per-agent T_model/T_commit + Track A memory budget telemetry
hussh-memory conformance --lmstudio-model google/gemma-4-12b --base-url http://127.0.0.1:1234/v1

# 2. Dedicated 6-agent operating memory benchmark + Wiki Maintenance lint
hussh-memory agents-bench --lmstudio-model google/gemma-4-12b --base-url http://127.0.0.1:1234/v1

# 3. Unhinted Track B Sealed Puppy Relay end-to-end demo + encrypted disk inspection
hussh-memory demo --store-dir .local_store/live_demo --lmstudio-model google/gemma-4-12b --track b --unhinted
hussh-memory inspect --store-dir .local_store/live_demo

# 4. Layer-2 blind review-queue issuance & verdict scoring
hussh-memory judge-issue --queue-dir .eval_runs/queue --seal-path .eval_runs/external.seal.json --lmstudio-model google/gemma-4-12b
hussh-memory judge-score --queue-dir .eval_runs/queue --seal-path .eval_runs/external.seal.json --verdicts .eval_runs/verdicts.jsonl

# 5. Dual runtime-profile verification: Desktop Local Model + Completely Offline Air-Gapped On-Device
hussh-memory profiles-bench --profile both
hussh-memory profiles-bench --profile desktop --lmstudio-model google/gemma-4-12b --base-url http://127.0.0.1:1234/v1
hussh-memory profiles-bench --profile offline
```

## 5. Dual Runtime-Profile Verification (Desktop Local Model + Completely Offline)

Beyond the 20-gate Layer-1 conformance floor, `hussh-memory profiles-bench` exercises the two hardest local deployment topologies end to end on a real filesystem CAS store:

| Profile | Command | Verified End-to-End Guarantees |
| :--- | :--- | :--- |
| **Desktop Local Model (`desktop_local_model`)** | `hussh-memory profiles-bench --profile desktop` | Loopback-only guard (`127.0.0.1` / `localhost` / `::1`), Track B Sealed Puppy Relay (`X25519 + AES-256-GCM`), cold filesystem reopen with zero manual snapshot files, 4-stage sensitivity isolation, and atomic `reclassify_to_private` |
| **Completely Offline On-Device (`completely_offline`)** | `hussh-memory profiles-bench --profile offline` | Process-level `AirGapNetworkGuard` (with verified negative control proving outbound sockets fail closed), `0` network egress attempts, raw-blob recall secret redaction and zero-oracle probing, recency-ranked `hot_digest()` overflow survival, durable Blob/PKM tombstones across cold restart, stale pre-erasure keyring snapshot anti-resurrection defense, pluggable `RetrieverPort` Recall@K/MRR baseline, and Track A `<= 3.5 GB` Peak RSS ceiling |
