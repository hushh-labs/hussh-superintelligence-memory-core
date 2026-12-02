# Internal Agent Engineering Fleet (`hussh-superintelligence-memory-core`)

> **Internal Maintainers Only:** This directory organizes read-only engineering audit lanes exclusively for the internal **hussh** team maintaining the Memory Core and Two-Layer Evaluation Harness. Keep public `README.md` and `docs/` completely free of references to this directory so external researchers stay focused on the memory architecture and benchmark harness.

## Focused 5-Lane Read-Only Subagent Fleet

Web frontend, cloud infrastructure, voice, and analytics subagents belong in `hushh-research`, never here. Every lane below maps directly to one subsystem of `hussh-superintelligence-memory-core`:

| Subagent | Role | Primary Surfaces Audited |
| :--- | :--- | :--- |
| [`memory_core_architect.md`](subagents/memory_core_architect.md) | Custody, Unified Blobs, Personal Wiki Autowriter, and PKM CAS invariants | `src/hussh_memory_core/custody.py`, `src/hussh_memory_core/memory/`, `tests/test_memory_and_erasure.py` |
| [`pchp_security_auditor.md`](subagents/pchp_security_auditor.md) | PCHP Information Door (`CRT`, `HFG:` token, `SealedEnvelope`, Transparency Log) and Track B `X25519` Sealed Puppy Relay | `src/hussh_memory_core/pchp/`, `tests/test_pchp_and_puppy_relay.py` |
| [`harness_conformance_auditor.md`](subagents/harness_conformance_auditor.md) | Layer-1 12-gate conformance, Track A `3.5 GB` / `3.0 GB` budget telemetry, split `T_model` / `T_commit`, and Semantic Boundary | `src/hussh_memory_core/harness/conformance.py`, `src/hussh_memory_core/runtime/`, `tests/test_runtime_and_harness.py` |
| [`local_model_judge.md`](subagents/local_model_judge.md) | Isolated blind Layer-2 review-queue semantic grader (strictly blinded to shuffle seed and `.seal.json`) | `.eval_runs/*/review-queue.jsonl`, `.eval_runs/*/run-manifest.json` |
| [`documentation_architect.md`](subagents/documentation_architect.md) | External Markdown quality, zero internal/agent clutter in public docs, Mermaid/link integrity, zero em/en dashes | `README.md`, `docs/`, `datasets/public_dev/README.md`, `llms.txt` |

## Operating Rules

1. Every subagent runs `sandbox_mode: "read-only"` and returns evidence-backed findings; the parent session owns all patches, commits, and verification commands.
2. Never add vendor-specific directories (`.claude`, `.codex`, `.qwen`) or mirror copies of these definitions.
3. Close finished subagent sessions and clean temporary `.local_store/` or `.eval_runs/` outputs before handoff.
