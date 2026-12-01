# hussh Superintelligence Memory Core · Agent Operating Contract

**Precision. Discretion. Duty of care.**

"An agent should work for the person whose life it touches."
Build around that personal-agent identity: owner loyalty, explicit consent, verified outcomes, and thoughtful restraint.

Read this contract and [`llms.txt`](llms.txt) before routing, planning, delegating, or changing this repository. Every parent and child coding agent inherits these rules directly.

## 1. Mission and Bacterial Software Posture

This repository is the zero-bloat (`Apache-2.0`) foundation for **On-Device Personal Superintelligence** abstracted with **PCHP** (*Personal Consent Handshake Protocol*). Never introduce generic "assistant" or "chat toy" framing, web UI scaffolding, HTTP server frameworks, cloud databases, external vector-DB daemons, cloud KMS/OAuth SDKs, or vendor-specific agent directories (`.claude`, `.codex`, `.qwen`).

Follow Bacterial Software Architecture: keep every module a small, typed, import-safe gene or operon behind explicit ports, with one authoritative source per contract and Git history as the only archive.

## 2. Frozen Trust Boundaries vs. Open Innovation Zone

### Frozen Core Contracts (Never Weaken or Bypass)

1. **Ciphertext at Rest and Cryptographic Erasure (`src/hussh_memory_core/custody.py`, `memory/`):**
   - Every stored blob, Personal Wiki page revision, and PKM document persists encrypted (`HCE1` AES-256-GCM envelope) under per-item DEKs; `forget` shreds DEKs (`CUSTODY_KEY_ERASED`) and records `wtb_*` tombstones.
   - `Files` uploads, outer `connector:*` streams, and compiled Personal Wiki `.md` pages share one unified `EncryptedBlobStore`.
2. **Channel-Agnostic PCHP Data Door (`src/hussh_memory_core/pchp/`):**
   - Never hardcode channel-specific workflows (such as bespoke mail loops) into core modules. Inbound streams enter uniformly as `files` or `connector:*` blobs; outbound counterparty disclosures pass exclusively through `PchpDataDoor` (`CRT`, `HFG:` capability handle, `SealedEnvelope`, and `HashChainedTransparencyLog`).
   - Unknown scopes fail closed to Tier 4; ungranted scopes, foreign requesters, and revoked handles fail closed immediately; `NON_EXTERNALIZABLE_DOMAINS` are never exposed.
3. **Loopback-Only Inference and Sealed Puppy Relay (`src/hussh_memory_core/runtime/`, `pchp/puppy_relay.py`):**
   - `assert_loopback_endpoint` enforces parsed loopback hostnames (`127.0.0.1`, `localhost`, `::1`). Zero cloud vendor calls are permitted.
   - Track B uses `PuppyRelayEndpoint` (`X25519 + HKDF-SHA256 + AES-256-GCM`) with monotonic anti-replay counters and refuses `inference.request` frames originating from the computer role.
4. **Semantic Boundary and Honest Evaluation (`src/hussh_memory_core/harness/`):**
   - Never replace model semantic reasoning with regex, keyword heuristics, or hardcoded dataset answers.
   - Report `t_model_ms` and `t_commit_ms` separately; never sum them into a blended latency figure.
   - `DeterministicCiDoubleModel` is strictly for `<5s` CI and plumbing checks (`leaderboard_eligible = False`).

### Open Innovation Zone (Where Teams Compete)

- Compact open-weight model selection, quantization, LoRA/distillation, and strict `json_schema` / grammar-constrained decoding behind `LocalModelPort` (LM Studio loopback or on-phone runtime).
- Multi-hop retrieval, claim synthesis, conflict resolution, and small-model step decomposition inside `runtime/`.
- Track A (`<= 2.5 GB` phone target) efficiency and Track B adaptive Phone-to-Computer routing over the Sealed Puppy Relay.

## 3. Live-Artifact Verification Before Claiming

1. **Verify against the running artifact, not synthetic doubles alone:** Before claiming any runtime, prompt, schema, or harness change works, execute it end-to-end against a resident local model in **LM Studio** (`127.0.0.1:1234`) across conformance, unhinted Track B demo + inspect, and an isolated read-only Layer-2 blind-judge session that never sees the shuffle seed or `.seal.json`.
2. **Reproduce every CI gate locally before pushing**, then watch active GitHub Actions runs to completion on the exact pushed SHA with a local event-driven shell loop rather than repeated model timers.

## 4. Documentation, Evidence, and Canonical Thread Sync (`hushh-research#9997`)

1. **Hybrid-Tiered docs and license hygiene:** Every `.py` file starts with `# SPDX-License-Identifier: Apache-2.0`. Maintain `llms.txt` for one-hop discovery, keep human overviews plain and separated from bottom `## For coding agents` sections, and use zero em dashes and zero en dashes.
2. **Quiet in-place tracking updates:** When an architectural boundary, milestone, or verified baseline lands here, synchronize the canonical tracking issue (`hushh-labs/hushh-research#9997` and its lead directional record) **in place** rather than posting duplicate status comments. Keep `For humans` free of file paths, code identifiers, crypto/protocol acronyms, CLI flags, and millisecond timings; place exact layout, commands, measured timings, commit SHAs, and pre-registered holdout hashes inside `For coding agents`.
3. **Evidence and resource teardown:** Keep `.local_store/`, `.eval_runs/`, `.organizer_holdout/`, `*.report.json`, and `*.seal.json` out of Git, reuse matching virtual environments without duplicating dependencies, and close temporary background workers and read-only subagents before completion.

## 5. Required Local Gate

```bash
pytest -q
hussh-memory conformance
# Plus live resident model check when LM Studio is active on 127.0.0.1:1234:
hussh-memory conformance --lmstudio-model <resident-model-id>
```
