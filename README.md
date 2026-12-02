<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/memory-core-hero-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/brand/memory-core-hero-light.svg" />
    <img alt="hussh Superintelligence Memory Core hero banner" src="docs/assets/brand/memory-core-hero-light.svg" width="100%" />
  </picture>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-8A672B?style=flat-square&labelColor=0A0908" alt="Apache 2.0 License"/></a>
  <a href="docs/memory-agents.md"><img src="https://img.shields.io/badge/Operating_Agents-6_Memory_Agents_%2B_Maintenance-171410?style=flat-square&labelColor=0A0908" alt="6 Operating Memory Agents"/></a>
  <a href="docs/harness-and-tracks.md"><img src="https://img.shields.io/badge/Track_A_Budget-3.5_GB_Cap_%C2%B7_3.0_GB_Target-2D261C?style=flat-square&labelColor=0A0908" alt="Track A 3.5 GB Budget"/></a>
  <a href="docs/harness-and-tracks.md"><img src="https://img.shields.io/badge/Harness-16_Gates_%2B_Blind_Judge-6F5935?style=flat-square&labelColor=0A0908" alt="16-Gate Harness"/></a>
</p>

<p align="center">
  <a href="docs/README.md">Documentation Hub</a> &middot;
  <a href="docs/memory-agents.md">Operating Memory Agents</a> &middot;
  <a href="docs/memory-and-blobs.md">Memory &amp; Blobs</a> &middot;
  <a href="docs/pchp-and-puppy-relay.md">PCHP &amp; Puppy Relay</a> &middot;
  <a href="docs/harness-and-tracks.md">Evaluation Harness</a> &middot;
  <a href="docs/extension-guide.md">Extension Guide</a>
</p>

> [!IMPORTANT]
> **Possessing Memory Is Not Permission to Share It:** Every personal agent context rests on one foundation: turning messy personal files and live streams into accurate, encrypted, sensitivity-segregated memory on the owner's own hardware. Solving our **6-agent operating memory pipeline**, cryptographic erasure, and fail-closed **PCHP** consent handshakes with compact local models is the first step for personal superintelligence.

**hussh Superintelligence Memory Core** is the zero-bloat (`Apache-2.0`) Python reference core and evaluation harness for **On-Device Personal Superintelligence**. It replicates the exact operating Memory Agents, encrypted blob/PKM custody, PCHP Data Door, Track B Sealed Puppy Relay, and Two-Layer Blind Evaluation Harness used in production so local-model breakthroughs drop straight back into real personal agents without ground-up rewrites.

## System Architecture

```mermaid
flowchart LR
  accTitle: hussh Superintelligence Memory Core trust boundaries and operating memory pipeline
  accDescr: Inbound owner files and connectors enter a unified encrypted blob store, pass through 6 operating Memory Agents and a continuous Wiki Maintenance Runner into encrypted Wiki and NoSQL PKM storage, and cross external boundaries only through the fail-closed PCHP Data Door over Track A on-phone models or the Track B Sealed Puppy Relay.

  subgraph ExternalSources["Inbound Personal Signals"]
    Files["Owner Files (CSV, PDF, Notes, JSON)"]
    Connectors["Outer Connectors (Threads, Feeds, Attachments)"]
  end

  subgraph MemoryAgents["Operating Memory Agents (Kernel v3)"]
    Pipeline["4-Stage PKM Pipeline (Segment -> Intent -> Merge -> Structure & Sensitivity)"]
    Rolling["Chat Memory Manager (memory.md) & STM Summarizer (<= 12k)"]
    Maint["Wiki Maintenance Runner (Dedup, hot.md Lint, 5-Outcome Forget)"]
  end

  subgraph OwnerCore["Owner Encrypted Core (HCE1 · Zero Cloud)"]
    Blobs["Unified Encrypted Blob Store (files + connector:* + wiki)"]
    Wiki["Personal Wiki Autowriter (Supersession, Tombstones, hot.md)"]
    PKM["Schema-Flexible NoSQL PKM (CAS Revisions, Local-Only Sensitive Trees)"]
    DataDoor["PCHP Data Door (CRT, HFG: DAT, Sealed Envelope, Transparency Log)"]
  end

  subgraph ExecutionTracks["Local Inference Tracks"]
    TrackA["Track A: On-Phone Resident Model (<= 3.5 GB cap / <= 3.0 GB target)"]
    TrackB["Track B: Sealed Puppy Relay (X25519 Phone to Local LM Studio)"]
  end

  Counterparty["External Counterparty (Scoped Handshake Request)"]

  Files --> Blobs
  Connectors --> Blobs
  Blobs --> Pipeline
  Pipeline --> Wiki
  Pipeline --> PKM
  Rolling --> Blobs
  Maint --> Wiki
  Maint --> PKM
  Wiki --> Blobs
  Counterparty -->|"1. Handshake Knock"| DataDoor
  PKM -->|"2. Fail-Closed Scoped Read"| DataDoor
  Wiki --> DataDoor
  DataDoor --> TrackA
  DataDoor --> TrackB
  TrackA -->|"3. Cited Reply + Missing-Field Honesty"| Counterparty
  TrackB -->|"3. Cited Reply + Missing-Field Honesty"| Counterparty
```

## Five Core Pillars

| Pillar | What It Owns | Security & Correctness Guarantee |
| :--- | :--- | :--- |
| **[Operating Memory Agents](docs/memory-agents.md)** | Full 6-agent production suite (`memory_segmentation`, `memory_intent`, `memory_merge`, `pkm_structure`, `chat_memory_manager`, `chat_stm`) over shared Kernel v3 + `WikiMaintenanceRunner` | Explicit `sensitivity_labels` isolate restricted/confidential facts locally (`exposure_eligibility = False`); ephemeral commands, prompt injections, and raw secrets fail closed; 1-to-1 harvestable back into production |
| **[Memory & Unified Blobs](docs/memory-and-blobs.md)** | Content-addressed encrypted blobs (`files`, `connector:*`, compiled `wiki` Markdown pages), Personal Wiki Autowriter, and schema-flexible nested NoSQL PKM | Per-item `HCE1` AES-256-GCM encryption at rest; `forget` shreds DEKs for cryptographic erasure; global `topic_key` supersession eliminates stale facts across recall and `hot.md` |
| **[PCHP Data Door & Puppy Relay](docs/pchp-and-puppy-relay.md)** | Consent Receipt Tokens (**CRT**), revocable `HFG:` Data Access Tokens (**DAT**), **Sealed Envelopes**, **Hash-Chained Transparency Log**, and **Track B Sealed Puppy Relay** | Unknown scopes fail closed to Tier 4; sensitive domains stay local-only; revoked or foreign handles are refused immediately; pairwise pseudonyms prevent counterparty correlation |
| **Loopback Runtime (`LM Studio`)** | Strict loopback-only `LocalModelPort` (`127.0.0.1` / `localhost`) with strict JSON Schema decoding and optional Google ADK `BaseLlm` bridge | Blocks cloud vendor fallbacks and hostname spoofing; separates per-agent model latency (`T_model`) from cryptographic storage commit latency (`T_commit`) |
| **[Two-Layer Evaluation Harness](docs/harness-and-tracks.md)** | Layer-1 **16-gate** conformance & Peak RSS/token profiler + Layer-2 **Blind Review-Queue Judge** | Unmarked planted positive and negative controls automatically `VOID` rubber-stamped or hallucinated runs; enforces the Semantic Boundary against regex shortcuts |

## Quickstart in Three Commands

Requires **Python 3.11+**. Core runtime dependencies are strictly minimal (`cryptography` and `pydantic`).

```bash
# 1. Install the core package and test runner
pip install -e ".[dev]"

# 2. Verify all 16 cryptographic, operating memory-agent, PCHP, Puppy Relay, and loopback gates
hussh-memory conformance

# 3. Benchmark all 6 operating Memory Agents + Wiki Maintenance Runner and inspect an encrypted store
hussh-memory agents-bench
hussh-memory demo --store-dir .local_store/demo_arjun && hussh-memory inspect --store-dir .local_store/demo_arjun
```

### Run Live Against a Local Open-Weight Model (LM Studio)

Start **LM Studio** locally (`http://127.0.0.1:1234/v1`) with any resident open-weight model loaded, then run all 16 gates, per-agent benchmarking, and an unhinted Track B Sealed Puppy Relay session:

```bash
hussh-memory conformance --lmstudio-model google/gemma-4-12b
hussh-memory agents-bench --lmstudio-model google/gemma-4-12b
hussh-memory demo --store-dir .local_store/live_demo --lmstudio-model google/gemma-4-12b --track b --unhinted
hussh-memory inspect --store-dir .local_store/live_demo
```

## Two Execution Tracks

Modern AI-native smartphones (8 GB to 12 GB iOS devices with the standard `increased-memory-limit` entitlement and 12 GB to 16 GB Android flagships) comfortably support quantized 3B to 4B resident models when memory discipline is respected:

| Track | Topology | Memory Budget | Primary Research Focus |
| :--- | :--- | :--- | :--- |
| **Track A: Autonomous On-Phone** | 100% resident on a single smartphone (zero cloud calls) | **`<= 3.5 GB` Peak RSS hard ceiling** (`<= 3.0 GB` sustained efficiency target for 8 GB base phones) | Quantization, QAT/LoRA/distillation, grammar-constrained JSON decoding, decomposed vs. fused 6-agent memory execution |
| **Track B: Sealed Puppy Relay** | Lightweight on-phone PCHP gate + ephemeral `X25519 + AES-256-GCM` relay to a resident local model on the owner's computer | Minimized phone footprint + conservative resident model footprint on the paired computer | Sensitivity-aware edge routing, multi-document synthesis over larger local models, zero-cloud paired-device privacy |

## Documentation Map

| Guide | Best For |
| :--- | :--- |
| **[Documentation Hub](docs/README.md)** | Role-based reading paths and full source module map |
| **[Operating Memory Agents](docs/memory-agents.md)** | Replicating and optimizing all 6 operating Memory Agents (`Segmentation`, `Intent`, `Merge`, `PKM Structure`, `Chat Memory Manager`, `STM`) and `WikiMaintenanceRunner` |
| **[Memory, Unified Blobs & PKM](docs/memory-and-blobs.md)** | Understanding unified blob custody, `HCE1` encryption, global supersession, cryptographic `forget`, and sensitivity fences |
| **[PCHP Data Door & Puppy Relay](docs/pchp-and-puppy-relay.md)** | Understanding the consent handshake, scope tiers, transparency log verification, and `X25519` sealed relay frames |
| **[Evaluation Harness & Tracks](docs/harness-and-tracks.md)** | Running all 16 Layer-1 gates, Track A (`3.5 GB` / `3.0 GB`) & Track B benchmarks, and Layer-2 blind judging |
| **[Researcher & Builder Extension Guide](docs/extension-guide.md)** | Plugging in quantized models, LoRA adapters, or fused `MemoryPipelinePort` checkpoints without breaking frozen trust seams |
| **[Public Development Datasets](datasets/public_dev/README.md)** | Inspecting synthetic profiles and multi-blob PCHP test fixtures |

## License

Licensed under the [Apache License 2.0](LICENSE).
