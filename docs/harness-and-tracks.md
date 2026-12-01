# Two-Layer Evaluation Harness and Execution Tracks

[Documentation Hub](README.md) · [Previous: PCHP & Sealed Puppy Relay](pchp-and-puppy-relay.md) · [Next: Extension Guide](extension-guide.md)

A benchmark that ranks models on latency alone crowns a fast small model that hallucinates facts or drops required JSON fields. **hussh Superintelligence Memory Core** solves this with a **Two-Layer Evaluation Harness** that separates **structural & cryptographic correctness** (Layer 1) from **blind semantic faithfulness** (Layer 2), while keeping model inference speed strictly separate from encrypted storage speed.

## Evaluation Architecture

```mermaid
flowchart TB
  Model["Local Open-Weight Model (Track A On-Phone or Track B LM Studio)"]
  L1["Layer 1: 12-Gate Conformance & Telemetry Profiler"]
  Metrics["Split Metrics: T_model vs. T_commit + Peak RSS + Tokens"]
  L2["Layer 2: Shuffled Blind Review Queue (Candidates + 4 Neg / 2 Pos Controls)"]
  Judge["Isolated Read-Only Grader (Zero Access to Seed or Seal)"]
  Score["Deterministic Scorer (VALID Accuracy or VOID on Control Miss)"]

  Model --> L1
  L1 --> Metrics
  L1 -->|"Pass 12/12 Floor"| L2
  L2 --> Judge
  Judge -->|"JSONL Verdicts + Verbatim Citations"| Score
```

## 1. Execution Tracks and Smartphone RAM Budget

Modern AI-native smartphones ship with substantial unified memory: **8 GB to 12 GB** on current Apple Intelligence iPhones (with Apple's standard `com.apple.developer.kernel.increased-memory-limit` ML entitlement granting ~5.0 GB to 5.5 GB before OS jetsam pressure) and **12 GB to 16 GB** on flagship Android AI devices.

Raising Track A's memory boundary to **`<= 3.5 GB` Peak RSS** (with a **`<= 3.0 GB` sustained efficiency target**) hits the exact hardware inflection point where quantized **3B to 4B class models + grammar-constrained KV cache** fit safely without OS jetsam evictions while maintaining strong structured JSON fidelity.

| Dimension | Track A: Autonomous On-Phone | Track B: Adaptive Phone + Trusted Computer |
| :--- | :--- | :--- |
| **Execution Topology** | 100% resident on a single smartphone | Phone PCHP gate + Sealed Puppy Relay (`X25519 + AES-256-GCM`) to resident local LM Studio on the owner's computer |
| **Cloud Calls Permitted** | Zero (`on_device_only` enforced) | Zero (`on_device_only` + parsed loopback hostname check enforced) |
| **Memory Budget** | **`<= 3.5 GB` Peak RSS hard ceiling** (`<= 3.0 GB` sustained efficiency target rewarded for 8 GB base phones) | Minimized phone footprint + conservative resident model footprint on paired computer |
| **Hardware Scope** | Verified on-device run (bonus credit for physical iOS or Android proof) | Paired local execution across phone + trusted desktop/laptop |
| **Latency Contract** | `T_model` and `T_commit` reported separately (never summed) | `T_model` (including sealed relay round-trip) and `T_commit` reported separately |

> [!NOTE]
> **Why `T_model` and `T_commit` are never summed:** `T_model` measures local LLM inference (which scales with parameter count, quantization, and memory bandwidth), whereas `T_commit` measures AES-256-GCM encryption, Wiki supersession, and PKM CAS persistence (which is nearly model-independent). Keeping them separate makes regressions immediately attributable.

## 2. Layer-1 Conformance Gates

Efficiency and latency scores count **only** after passing all 12 Layer-1 conformance gates (`hussh-memory conformance`):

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
| 10 | `track_b_puppy_relay_security` | Sealed `X25519` round-trip succeeds; replayed frames (`RELAY_REPLAY_DETECTED`) and computer-originated requests (`RELAY_DIRECTION_VIOLATION`) fail closed |
| 11 | `loopback_only_model_guard` | `127.0.0.1` / `localhost` allowed; spoofed hosts (`127.0.0.1.evil.example`) and cloud endpoints refused |
| 12 | `non_externalizable_domain_guard` | Sensitive domains (`secrets`, `financial`, `identity`, etc.) are refused from externalizable Wiki/PCHP targets |

> [!TIP]
> Running `hussh-memory conformance` without `--lmstudio-model` exercises `DeterministicCiDoubleModel` for fast `< 5s` unit plumbing checks (`leaderboard_eligible = false`). Supply `--lmstudio-model <resident-model-id>` to produce a real `leaderboard_eligible = true` telemetry report.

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
# 1. Layer-1 conformance + split T_model/T_commit + Track A memory budget telemetry
hussh-memory conformance --lmstudio-model google/gemma-4-12b --base-url http://127.0.0.1:1234/v1

# 2. Unhinted Track B Sealed Puppy Relay end-to-end demo + encrypted disk inspection
hussh-memory demo --store-dir .local_store/live_demo --lmstudio-model google/gemma-4-12b --track b --unhinted
hussh-memory inspect --store-dir .local_store/live_demo

# 3. Layer-2 blind review-queue issuance & verdict scoring
hussh-memory judge-issue --queue-dir .eval_runs/queue --seal-path .eval_runs/external.seal.json --lmstudio-model google/gemma-4-12b
hussh-memory judge-score --queue-dir .eval_runs/queue --seal-path .eval_runs/external.seal.json --verdicts .eval_runs/verdicts.jsonl
```
