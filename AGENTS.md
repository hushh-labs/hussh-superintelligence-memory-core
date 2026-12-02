# hussh Superintelligence Memory Core · Internal Team Agent Operating Contract

> **Internal Engineering Scope:** This contract and the `.agents/` tree govern internal **hussh** maintainers and coding agents only. External researchers and partners should never be routed here from public `README.md` or `docs/` guides.

**Precision. Discretion. Duty of care.**

"An agent should work for the person whose life it touches."
Build around that personal-agent identity: owner loyalty, explicit consent, verified outcomes, and thoughtful restraint.

Read this contract, [`.agents/README.md`](.agents/README.md), and [`llms.txt`](llms.txt) before planning, delegating, or changing this repository. Every parent and child internal coding agent inherits these rules directly.

## 1. Mission and Bacterial Software Posture

This repository is the zero-bloat (`Apache-2.0`) reference foundation for **On-Device Personal Superintelligence** focused strictly on the **Memory Core**, **PCHP Data Door**, **Sealed Puppy Relay**, and **Two-Layer Evaluation Harness**.

Never introduce generic "assistant" or "chat toy" framing, web UI scaffolding, HTTP server frameworks, cloud databases, external vector-DB daemons, cloud KMS/OAuth SDKs, monorepo web/voice/cloud subagents, or vendor-specific agent directories (`.claude`, `.codex`, `.qwen`).

Follow Bacterial Software Architecture: keep every module a small, typed, import-safe gene or operon behind explicit ports, with one authoritative source per contract and Git history as the only archive.

## 2. Frozen Trust Boundaries vs. Open Innovation Zone

### Frozen Core Contracts (Never Weaken or Bypass)

1. **Ciphertext at Rest and Cryptographic Erasure (`src/hussh_memory_core/custody.py`, `memory/`):**
   - Every stored blob, Personal Wiki page revision, and PKM document persists encrypted (`HCE1` AES-256-GCM envelope) under per-item DEKs; `forget` shreds DEKs (`CUSTODY_KEY_ERASED`) and records `wtb_*` tombstones.
   - `Files` uploads, outer `connector:*` streams, and compiled Personal Wiki `.md` pages share one unified `EncryptedBlobStore`.
2. **Channel-Agnostic PCHP Data Door (`src/hussh_memory_core/pchp/`):**
   - Never hardcode channel-specific workflows into core modules. Inbound streams enter uniformly as `files` or `connector:*` blobs; outbound counterparty disclosures pass exclusively through `PchpDataDoor` (`CRT`, `HFG:` capability handle, `SealedEnvelope`, and `HashChainedTransparencyLog`).
   - Unknown scopes fail closed to Tier 4; ungranted scopes, foreign requesters, and revoked handles fail closed immediately; `NON_EXTERNALIZABLE_DOMAINS` are never exposed.
3. **Loopback-Only Inference and Sealed Puppy Relay (`src/hussh_memory_core/runtime/`, `pchp/puppy_relay.py`):**
   - `assert_loopback_endpoint` enforces parsed loopback hostnames (`127.0.0.1`, `localhost`, `::1`). Zero cloud vendor calls are permitted.
   - Track B uses `PuppyRelayEndpoint` (`X25519 + HKDF-SHA256 + AES-256-GCM`) with monotonic anti-replay counters and refuses `inference.request` frames originating from the computer role.
4. **Semantic Boundary and Honest Evaluation (`src/hussh_memory_core/harness/`):**
   - Never replace model semantic reasoning with regex, keyword heuristics, or hardcoded dataset answers.
   - Report `t_model_ms` and `t_commit_ms` separately; never sum them into a blended latency figure.
   - Preserve the Track A smartphone budget contract (`<= 3.5 GB` Peak RSS hard ceiling, `<= 3.0 GB` sustained efficiency target) in `conformance.py`.
   - `DeterministicCiDoubleModel` is strictly for `< 5s` CI and plumbing checks (`leaderboard_eligible = False`).

### Open Innovation Zone

- Compact open-weight model selection, quantization, LoRA/distillation, and strict `json_schema` / grammar-constrained decoding behind `LocalModelPort` (LM Studio loopback or on-phone runtime).
- Multi-hop retrieval, claim synthesis, conflict resolution, and small-model step decomposition inside `runtime/`.
- Track A (`<= 3.5 GB` hard cap / `<= 3.0 GB` sustained target) efficiency and Track B adaptive Phone-to-Computer routing over the Sealed Puppy Relay.

## 3. Internal Read-Only Subagent Fleet (`.agents/subagents/`)

Delegate independent verification evidence to the five repo-scoped read-only lanes documented in [`.agents/README.md`](.agents/README.md):

- `memory_core_architect` (Encrypted blobs, Personal Wiki supersession, `forget`, PKM CAS guards)
- `pchp_security_auditor` (PCHP Data Door, scope tiers, transparency log, Sealed Puppy Relay)
- `harness_conformance_auditor` (12-gate conformance, Track A `3.5 GB` / `3.0 GB` telemetry, Semantic Boundary)
- `local_model_judge` (Isolated blind review-queue grading with zero access to shuffle seed or `.seal.json`)
- `documentation_architect` (External Markdown purity, zero internal/agent leakage in public docs, zero em/en dashes)

All subagents are advisory and read-only. The parent owns patches, commits, and release verification.

## 4. Live-Artifact Verification Before Claiming

1. **Verify against the running artifact, not synthetic doubles alone:** Before claiming any runtime, prompt, schema, or harness change works, execute it end-to-end against a resident local model in **LM Studio** (`127.0.0.1:1234`) across conformance, unhinted Track B demo + inspect, and an isolated read-only Layer-2 blind-judge session that never sees the shuffle seed or `.seal.json`.
2. **Reproduce every CI gate locally before pushing**, then watch active GitHub Actions runs to completion on the exact pushed SHA with a local event-driven shell watcher rather than repeated model timers.

## 5. External Documentation Hygiene & Canonical Issue Sync (`hushh-research#9997`)

1. **Keep external docs distraction-free:** Public `README.md`, `docs/*.md`, and `datasets/public_dev/README.md` exist solely for human researchers and engineers. Never place `AGENTS.md` badges, `For coding agents` sections, `#9997` maintainer links, or em/en dashes inside public Markdown docs.
2. **License & evidence hygiene:** Every `.py` file starts with `# SPDX-License-Identifier: Apache-2.0`. Keep `.local_store/`, `.eval_runs/`, `.organizer_holdout/`, `*.report.json`, and `*.seal.json` out of Git, reuse matching virtual environments, and close finished temporary subagents before completion.
3. **Quiet in-place tracking sync (`hushh-research#9997`):** When an architectural boundary, memory budget, or verified baseline lands here, synchronize `hushh-labs/hushh-research#9997` (and its consolidated directional review comment) **in place** rather than posting duplicate status comments.

## 6. Required Local Gate

```bash
pytest -q
hussh-memory conformance
hussh-memory agents-bench
# Plus live resident model checks whenever LM Studio is active on 127.0.0.1:1234:
hussh-memory conformance --lmstudio-model <resident-model-id>
hussh-memory agents-bench --lmstudio-model <resident-model-id>
```
