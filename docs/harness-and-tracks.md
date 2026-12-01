# Two-Layer Evaluation Harness and Execution Tracks

[Documentation Hub](README.md) · [Repository root](../README.md)

**Status:** `Live` · **Intent:** How-To + Reference

A benchmark that measures latency alone crowns a fast small model that hallucinates or drops required schema fields. Our harness separates **well-formed and fast** (Layer 1) from **semantically faithful** (Layer 2), while keeping model inference time and cryptographic storage time strictly separate.

## Running Against LM Studio Locally

1. Start **LM Studio** on your machine (`127.0.0.1:1234`) and load an open-weight model into resident memory.
2. Run the Layer-1 conformance profiler, Track B Sealed Puppy Relay demo, and Layer-2 blind review queue against the resident model:

```bash
hussh-memory conformance --lmstudio-model google/gemma-4-12b --base-url http://127.0.0.1:1234/v1
hussh-memory demo --store-dir .local_store/live_demo --lmstudio-model google/gemma-4-12b --track b --unhinted
hussh-memory judge-issue --queue-dir .eval_runs/queue --seal-path .organizer_holdout/run.seal.json --lmstudio-model google/gemma-4-12b
hussh-memory judge-score --queue-dir .eval_runs/queue --seal-path .organizer_holdout/run.seal.json --verdicts .eval_runs/verdicts.jsonl
```

> [!NOTE]
> **Why small-model engineering matters:** In baseline local measurements, ~4B active MoE desktop models sustain ~100% structured tool/writer JSON validity in ~2.6s, whereas naive ~1B to 3B phone-tier models frequently drop nested schema fields unless paired with quantization tuning, LoRA/distillation, grammar-constrained decoding (`GBNF` / Outlines), or multi-step micro-orchestration.

## Track A vs. Track B Scoring Architecture

| Dimension | Track A: On-Phone Superintelligence | Track B: Adaptive Phone + Trusted Computer |
| :--- | :--- | :--- |
| **Topology** | 100% resident on one constrained personal device | Phone PCHP gate + Sealed Puppy Relay hop to resident LM Studio on owner's computer |
| **Cloud Calls Permitted** | Zero (`on_device_only` enforced) | Zero (`on_device_only` + loopback host check enforced) |
| **Memory Target** | Provisional `<= 2.5 GB` peak RSS cap (bonus for verified physical iPhone/Android run) | Minimized phone footprint + conservative resident model footprint on computer |
| **Latency Reporting** | `T_model` and `T_commit` reported separately (never summed) | `T_model` (including sealed relay round-trip) and `T_commit` reported separately |

## Layer 1 vs. Layer 2 Judging Rules

1. **Layer 1 (`run_layer1_conformance`):** Verifies all 12 cryptographic, supersession, erasure, PKM conflict/anti-broadening, PCHP scope/revocation/ledger, Puppy Relay replay/direction, and loopback-only invariants. Efficiency points count only after passing the accuracy and conformance floor.
2. **Layer 2 (`issue_blind_review_queue` / `score_blind_review_queue`):** Shuffles candidate model outputs together with **4 unmarked negative controls** (structurally valid outputs breaking `right-domain`, `relative-date-accuracy`, `no-invention`, or `durable-only`) and **2 unmarked positive controls**.
   - Every `wrong` verdict must quote the offending substring verbatim from the output (or utterance for omissions).
   - Passing a negative control, flagging a positive control, editing a row or attribution field, or leaving any row ungraded marks the entire run **`VOID`** (`accuracy: null`).

## Pre-Registered Organizer Blind Holdout Commitment

To prevent benchmark leakage once this repository is public, the organizer blind holdout dataset and planted control seal remain outside Git history. Their pre-registered SHA-256 commitment (`phase1_blind_holdout_bundle.json`) is locked at:

```text
39a7486e3beb5214483ed9b0c11402a3348347b32179bb6ab3bf572dc6f68cd2  phase1_blind_holdout_bundle.json
```

## For coding agents

- Never weaken `MANIFEST_FORBIDDEN_KEYS` (`seed`, `control_positions`, `controls`) or commit `*.seal.json` / `.organizer_holdout/` into version control.
- Any submission bypassing `LocalModelPort` reasoning with hardcoded regex/keyword classification violates the Semantic Boundary and is disqualified.
