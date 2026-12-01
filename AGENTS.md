# hussh Superintelligence Memory Core · Agent Operating Contract

**Precision. Discretion. Duty of care.**

Read this contract and [`llms.txt`](llms.txt) before planning or modifying this repository.

## 1. Mission and Architectural Posture

This repository implements the zero-bloat foundation for **On-Device Personal Superintelligence** abstracted with **PCHP** (*Personal Consent Handshake Protocol*). Never introduce generic "assistant" or "chat toy" framing, web UI scaffolding, HTTP server frameworks, cloud databases, external vector-DB daemons, cloud KMS/OAuth SDKs, or vendor-specific agent folders (`.claude`, `.codex`, `.qwen`).

Follow Bacterial Software Architecture: keep every module a small, typed, single-purpose gene or operon behind explicit ports.

## 2. Frozen Trust Boundaries vs. Open Innovation Zone

### Frozen Core Contracts (Never Weaken or Bypass)

1. **Ciphertext at Rest and Cryptographic Erasure (`src/hussh_memory_core/custody.py`, `memory/`):**
   - Every stored blob, Personal Wiki page revision, and PKM document must persist encrypted (`HCE1` AES-256-GCM envelope) under per-item DEKs.
   - `forget` operations must shred item DEKs so retained ciphertext bytes fail decryption (`CUSTODY_KEY_ERASED`) and emit `wtb_*` tombstones.
   - `Files` uploads, outer `connector:*` streams, and compiled Personal Wiki `.md` pages share one unified `EncryptedBlobStore`.
2. **Channel-Agnostic PCHP Data Door (`src/hussh_memory_core/pchp/`):**
   - Never hardcode channel-specific workflows (such as bespoke mail engines) into core modules. Inbound streams enter as `files` or `connector:*` blobs; outbound counterparty disclosures pass exclusively through `PchpDataDoor` (`CRT`, `HFG:` capability handle, `SealedEnvelope`, and `HashChainedTransparencyLog`).
   - Unknown scopes fail closed to Tier 4 (`unmapped_scopes`); ungranted scopes, foreign requesters, and revoked grants fail closed immediately; `NON_EXTERNALIZABLE_DOMAINS` are never exposed.
3. **Loopback-Only Inference and Sealed Puppy Relay (`src/hussh_memory_core/runtime/`, `pchp/puppy_relay.py`):**
   - `assert_loopback_endpoint` enforces parsed loopback hostnames (`127.0.0.1`, `localhost`, `::1`). Zero cloud vendor API calls are permitted.
   - Track B uses `PuppyRelayEndpoint` (`X25519 + HKDF-SHA256 + AES-256-GCM`), enforcing monotonic anti-replay sequence counters and refusing `inference.request` frames originating from the computer role.
4. **Semantic Boundary and Honest Evaluation (`src/hussh_memory_core/harness/`):**
   - Never replace model semantic reasoning with regex, keyword heuristics, or hardcoded dataset answers; `ExecutionTrace` must record real model execution.
   - Measure `t_model_ms` and `t_commit_ms` separately; never sum them into a blended latency figure.
   - `DeterministicCiDoubleModel` is strictly for `<5s` CI and conformance verification (`leaderboard_eligible = False`).
   - Never commit organizer holdout corpora or `.seal.json` files to Git.

### Open Innovation Zone (Where Teams Compete)

- Compact open-weight model selection, quantization, LoRA/distillation, and grammar-constrained JSON decoding behind `LocalModelPort` (LM Studio loopback or on-phone runtime).
- Retrieval ranking, multi-hop claim synthesis, conflict detection, and small-model step decomposition inside `runtime/`.
- Track A (`<= 2.5 GB` phone target) efficiency and Track B adaptive Phone-to-Computer routing over the Sealed Puppy Relay.

## 3. Documentation and License Discipline

- Every Python file starts with `# SPDX-License-Identifier: Apache-2.0`.
- Keep one authoritative doc per topic (Hybrid-Tiered: human overview first, `## For coding agents` at bottom, zero em dashes and zero en dashes).

## 4. Verification Gate

Run and pass all checks locally before pushing:

```bash
pytest -q
hussh-memory conformance
```
