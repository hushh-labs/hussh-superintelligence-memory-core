# hussh Superintelligence Memory Core

**Status:** `Live` starter core (`v0.1.0`, `Apache-2.0`) · [Documentation Hub](docs/README.md) · [Agent Contract](AGENTS.md) · [Machine Index](llms.txt)

> [!IMPORTANT]
> **Personal Superintelligence Principle:** An intelligence system should work exclusively for the person whose life it touches. Every personal document and fact stays encrypted on the owner's hardware, nothing crosses an external boundary without an explicit **PCHP** (*Personal Consent Handshake Protocol*) grant, and every granted read leaves a tamper-evident receipt.

**hussh Superintelligence Memory Core** is the zero-bloat reference foundation for **On-Device Personal Superintelligence**. It packages the four core building blocks needed to ingest scattered personal files and connector streams, keep evolving personal facts accurate over time, answer external counterparty requests through a fail-closed consent handshake, and evaluate local open-weight models honestly across smartphone and paired personal-computer hardware.

## Visual Architecture

```mermaid
flowchart LR
  subgraph ExternalSources["Inbound Signals"]
    Files["Owner Files<br/>(Notes, CSVs, PDFs, JSON)"]
    Connectors["Outer Connectors<br/>(Threads, Attachments, Feeds)"]
  end

  subgraph OwnerCore["Owner Encrypted Core (Zero Cloud)"]
    Blobs["Unified Encrypted Blob Store<br/>(files + connector:* + wiki)"]
    Wiki["Personal Wiki Autowriter<br/>(Supersession, Tombstones, hot.md)"]
    PKM["Schema-Flexible PKM Store<br/>(CAS Revisions, Conflict Guards)"]
    DataDoor["PCHP Data Door<br/>(CRT, HFG: DAT, Sealed Envelope, Hash-Chained Log)"]
  end

  subgraph ExecutionTracks["Local Inference Tracks"]
    TrackA["Track A: On-Phone<br/>Resident Compact Model"]
    TrackB["Track B: Sealed Puppy Relay<br/>X25519 Phone to Trusted Computer (LM Studio)"]
  end

  Counterparty["External Counterparty<br/>(Scoped Handshake Request)"]

  Files --> Blobs
  Connectors --> Blobs
  Blobs --> Wiki
  Wiki --> Blobs
  Wiki --> PKM
  Counterparty -->|"1. Handshake Knock"| DataDoor
  PKM -->|"2. Fail-Closed Scoped Read"| DataDoor
  Wiki --> DataDoor
  DataDoor --> TrackA
  DataDoor --> TrackB
  TrackA -->|"3. Cited Reply + Missing Honesty"| Counterparty
  TrackB -->|"3. Cited Reply + Missing Honesty"| Counterparty
```

## Four Irreducible Pillars (Zero Bloat)

| Pillar | What It Owns | Security & Correctness Guarantee |
| :--- | :--- | :--- |
| **[Memory & Unified Blobs](docs/memory-and-blobs.md)** | Content-addressed encrypted blobs (`files`, `connector:*`, and compiled `wiki` Markdown pages), Personal Wiki Autowriter, and schema-flexible PKM JSON documents | AES-256-GCM ciphertext at rest with per-item DEKs; `forget` shreds keys for cryptographic erasure; global `topic_key` supersession prevents stale facts |
| **[PCHP Data Door & Puppy Relay](docs/pchp-and-puppy-relay.md)** | **CRT**, **DAT** (`HFG:` capability handle), **Sealed Envelope**, **Hash-Chained Transparency Log**, and **Track B Sealed Puppy Relay** | Unknown scopes fail closed to Tier 4; ungranted scopes and revoked handles are denied immediately; pairwise pseudonyms prevent counterparty tracking |
| **Loopback Runtime (`LM Studio`)** | Strict loopback-only `LocalModelPort` (`127.0.0.1` / `localhost`) plus optional Google ADK `BaseLlm` bridge | Blocks cloud fallbacks and hostname spoofing; separates model latency (`T_model`) from cryptographic storage latency (`T_commit`) |
| **[Two-Layer Evaluation Harness](docs/harness-and-tracks.md)** | Layer-1 conformance & Peak RSS/token profiler + Layer-2 **Puppy One Blind Judge** review queue | Unmarked planted positive and negative controls void rubber-stamped or hallucinated runs; enforces the Semantic Boundary against regex/keyword shortcuts |

## Quickstart in Three Commands

```bash
# 1. Install minimal core dependencies (cryptography + pydantic) and dev test runner
pip install -e ".[dev]"

# 2. Verify all 12 core cryptographic, PCHP, Puppy Relay, and supersession conformance checks
hussh-memory conformance

# 3. Populate and inspect a local encrypted store from the synthetic public_dev fixture
hussh-memory demo --store-dir .local_store/demo_arjun
hussh-memory inspect --store-dir .local_store/demo_arjun
```

To benchmark and run the Track B Sealed Puppy Relay end-to-end against a live open-weight model running locally in **LM Studio** (`http://127.0.0.1:1234/v1`):

```bash
hussh-memory conformance --lmstudio-model google/gemma-4-12b
hussh-memory demo --store-dir .local_store/live_demo --lmstudio-model google/gemma-4-12b --track b --unhinted
hussh-memory inspect --store-dir .local_store/live_demo
```

## Two Execution Tracks

- **Track A (Autonomous On-Phone Personal Superintelligence):** Runs completely on a single constrained personal device (targeting `<= 2.5 GB` provisional resident footprint), rewarding quantization, LoRA/distillation, grammar-constrained structured decoding, and compact multi-step reasoning without sacrificing accuracy.
- **Track B (Adaptive Phone + Trusted Computer via Sealed Puppy Relay):** Pairs lightweight on-phone PCHP gating with an ephemeral `X25519 + HKDF-SHA256 + AES-256-GCM` **Puppy Relay** hop to a resident local model (such as LM Studio on the owner's personal computer), with zero cloud vendor calls, anti-replay sequence counters, and strict direction enforcement.

<details>
<summary><strong>For coding agents: frozen contracts, open innovation seams, and verification commands</strong></summary>

Read [`AGENTS.md`](AGENTS.md) and [`llms.txt`](llms.txt) before modifying any file.

- **Frozen seams (do not weaken or bypass):** `custody.py`, `memory/` encryption/CAS/tombstone contracts, `pchp/` fail-closed scope registry, `HFG:` DAT verification, hash-chained Transparency Log, `PuppyRelayEndpoint` anti-replay and direction checks, `assert_loopback_endpoint`, and `harness/` conformance and void-run rules.
- **Open innovation seams:** Local model selection, quantization, LoRA/distillation, structured output fidelity behind `LocalModelPort`, multi-step retrieval/planning orchestration inside `runtime/`, and adaptive Track A / Track B sensitivity routing.
- **Required local checks before every commit:**

```bash
pytest -q
hussh-memory conformance
```

</details>
