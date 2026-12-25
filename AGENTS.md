# hussh Superintelligence Memory Core · Agent Operating Contract

> **Internal Engineering Scope:** This contract and the `.agents/` tree govern internal **hussh** maintainers and coding agents. Human-first guides live in [`README.md`](README.md) and [`docs/README.md`](docs/README.md); machine discovery lives in [`llms.txt`](llms.txt).

**Precision. Discretion. Duty of care.**

"An agent should work for the person whose life it touches."
Build around that Personal Information Agent identity: owner loyalty, explicit consent, verified outcomes, and thoughtful restraint.

## 1. Mission and Bacterial Software Posture

This repository is the focused, self-contained (`Apache-2.0`) reference foundation for **On-Device Personal Superintelligence** centered strictly on the **6 Operating Memory Agents**, **Encrypted Memory Core**, **PCHP Information Door**, **Sealed Puppy Relay**, and **Two-Layer 16-Gate Evaluation Harness**. It complements our flagship Personal Information Agent monorepo at [hushh-labs/hushh-research](https://github.com/hushh-labs/hushh-research) (`hussh One`), [hussh.si](https://www.hussh.si), and [wiki.hussh.si](https://wiki.hussh.si).

Never introduce generic chatbot or assistant framing, web UI scaffolding, HTTP server frameworks, cloud databases, external vector-DB daemons, cloud KMS/OAuth SDKs, monorepo web/voice/cloud subagents, or vendor-specific agent directories (`.claude`, `.codex`, `.qwen`).

## 2. Frozen Trust Boundaries vs. Open Innovation Zone

### Frozen Core Contracts (Never Weaken or Bypass)

1. **Ciphertext at Rest and Cryptographic Erasure (`src/hussh_memory_core/custody.py`, `memory/`):**
   - Every stored blob, Personal Wiki page revision, and PKM document persists encrypted (`HCE1` AES-256-GCM envelope) under per-item encryption keys; `forget` shreds keys (`CUSTODY_KEY_ERASED`), records `wtb_*` tombstones, and propagates 5-outcome staleness through `WikiMaintenanceRunner`.
   - `Files` uploads, outer `connector:*` streams, and compiled Personal Wiki `.md` pages share one unified `EncryptedBlobStore`.
2. **Channel-Agnostic PCHP Information Door (`src/hussh_memory_core/pchp/`):**
   - Never hardcode channel-specific workflows into core modules. Inbound streams enter uniformly as `files` or `connector:*` blobs; outbound counterparty disclosures pass exclusively through `PchpDataDoor` (`CRT`, `HFG:` capability handle, `SealedEnvelope`, and `HashChainedTransparencyLog`).
   - Unknown scopes fail closed to Tier 4; ungranted scopes, foreign requesters, and revoked handles fail closed immediately; `NON_EXTERNALIZABLE_DOMAINS` (including `kyc_connector` and `kyc_workflow`) and sensitive `restricted` / `confidential` leaves stay strictly local-only.
3. **Loopback-Only Inference, 4 Core Files Harmony, and Sealed Puppy Relay (`src/hussh_memory_core/runtime/`, `pchp/puppy_relay.py`):**
   - `assert_loopback_endpoint` enforces parsed loopback hostnames (`127.0.0.1`, `localhost`, `::1`). Zero cloud vendor calls are permitted.
   - Align host Core Files boundaries with `hussh One` (`26.12.10`): `soul.md`, `identity.md`, and `style.md` are confirmation-gated editable overrides (capped at `32,000` characters, secret-screened, loaded in the fresh Tier 3 tail with immediate invalidation on edit), while `memory.md` is curated through `agent_chat_memory_manager` behind the durable hash-only deletion fence.
   - Track B uses `PuppyRelayEndpoint` (`X25519 + HKDF-SHA256 + AES-256-GCM`) with monotonic anti-replay counters and refuses `inference.request` frames originating from the computer role (`1008`). Note that the standalone library binds the owner field as `ownerId` in canonical AAD, whereas `hussh One` Private Pods (`puppy_envelope.py`) bind that field as `hushhId` and enforce a `180s` device silence deadline plus strict tri-state capability validation.
4. **Semantic Boundary and Honest Evaluation (`src/hussh_memory_core/harness/`):**
   - Never replace model semantic reasoning with regex, keyword heuristics, or hardcoded answers.
   - Report per-agent `t_model_ms` and `t_commit_ms` separately; never sum them.
   - Preserve the Track A smartphone budget contract (`<= 3.5 GB` Peak RSS hard ceiling, `<= 3.0 GB` sustained efficiency target) and all 16 Layer-1 conformance gates.
   - `DeterministicCiDoubleModel` is strictly for `< 5s` CI checks (`leaderboard_eligible = False`).

### Open Innovation Zone

- Compact open-weight model selection, quantization, LoRA/distillation, and strict `json_schema` / grammar-constrained decoding behind `LocalModelPort`.
- Prefix-cached 6-agent execution or fused/distilled multi-stage checkpoints behind `MemoryPipelinePort` emitting the exact typed contracts (`agents/contracts.py`).
- Track A (`<= 3.5 GB` cap / `<= 3.0 GB` target) efficiency and Track B sensitivity-aware routing over the Sealed Puppy Relay.

## 3. Internal Read-Only Subagent Fleet (`.agents/subagents/`)

Delegate independent verification evidence to the five repo-scoped read-only lanes in [`.agents/README.md`](.agents/README.md):

- `memory_core_architect` (6 operating memory agents, custody, blobs, Wiki supersession, `WikiMaintenanceRunner`, PKM CAS)
- `pchp_security_auditor` (PCHP Information Door, scope tiers, transparency log, Sealed Puppy Relay)
- `harness_conformance_auditor` (16-gate conformance, Track A `3.5 GB` / `3.0 GB` telemetry, Semantic Boundary)
- `local_model_judge` (Isolated blind review-queue grading with zero access to shuffle seed or `.seal.json`)
- `documentation_architect` (2x Retina brand assets, `information`-not-`data` vocabulary, pure GFM, zero em/en dashes)

## 4. Brand, Vocabulary, Live Verification, and Issue Sync

1. **Brand and `information` vocabulary (`scripts/verify_doc_brand.py`):** Spell `hussh` lowercase in prose, capitalize `One`, use canonical `hussh.si` links, use `information` instead of `data` in human prose (preserving immutable identifiers such as `PchpDataDoor`, `data_door.py`, `datasets/`, `metadata`, `database`), keep zero `shields.io` badges on root `README.md`, keep zero em/en dashes, and ship verified 2x Retina dark/light PNGs in `docs/assets/brand/` (zero hand-coded SVGs).
2. **Verify against the running artifact:** Before claiming runtime, prompt, or schema changes work, run conformance and `agents-bench` live against a resident open-weight model in **LM Studio** (`127.0.0.1:1234`), reproduce all CI gates locally, and watch active GitHub Actions runs to green.
3. **License, DCO, PR governance, holdout, and `#9997` hygiene:** Every `.py` starts with `# SPDX-License-Identifier: Apache-2.0`. Sign every commit with DCO (`git commit -s`), land every contribution through a pull request targeting `main` (never push directly to `main`), and preserve `.github/CODEOWNERS` review coverage on governance and frozen trust seams. Keep `.local_store/`, `.eval_runs/`, `.organizer_holdout/`, `*.report.json`, and `*.seal.json` out of Git. Synchronize `hushh-labs/hushh-research#9997` in place when major baselines land.

## 5. Required Local Gate

```bash
pytest -q
python3 scripts/verify_doc_brand.py
hussh-memory conformance
hussh-memory agents-bench
# Plus live resident model checks whenever LM Studio is active on 127.0.0.1:1234:
hussh-memory conformance --lmstudio-model <resident-model-id>
hussh-memory agents-bench --lmstudio-model <resident-model-id>
```
