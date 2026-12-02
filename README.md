<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/memory-core-hero-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/brand/memory-core-hero-light.png" />
    <img alt="hussh Memory Core: Your memory. Your custody. Your hardware." src="docs/assets/brand/memory-core-hero-light.png" width="100%" />
  </picture>
</p>

<p align="center">
  <a href="https://www.hussh.si/"><strong>hussh.si</strong></a> &nbsp;/&nbsp;
  <a href="docs/README.md">Documentation Hub</a> &nbsp;/&nbsp;
  <a href="docs/memory-agents.md">Operating Memory Agents</a> &nbsp;/&nbsp;
  <a href="docs/memory-and-blobs.md">Memory &amp; Blobs</a> &nbsp;/&nbsp;
  <a href="docs/pchp-and-puppy-relay.md">PCHP &amp; Puppy Relay</a> &nbsp;/&nbsp;
  <a href="docs/harness-and-tracks.md">Evaluation Harness</a> &nbsp;/&nbsp;
  <a href="docs/extension-guide.md">Extension Guide</a> &nbsp;/&nbsp;
  <a href="AGENTS.md">Coding Agents</a> &nbsp;/&nbsp;
  <a href="LICENSE">Apache-2.0</a>
</p>

> [!IMPORTANT]
> **Possessing memory is never permission to share it.** Every Personal Information Agent context rests on one foundation: turning messy personal files and live streams into accurate, encrypted, sensitivity-segregated memory on the owner's own hardware. Solving our **six operating memory agents**, cryptographic erasure, and fail-closed **PCHP** consent handshakes with compact local models is the first step for personal superintelligence.

**hussh Superintelligence Memory Core** is the zero-bloat (`Apache-2.0`) Python reference core and evaluation harness for **On-Device Personal Superintelligence**. It replicates the exact operating memory agents, encrypted blob and PKM custody, **PCHP Information Door**, Track B **Sealed Puppy Relay**, and **Two-Layer Blind Evaluation Harness** used in **hussh One** so local-model breakthroughs drop straight back into production without ground-up rewrites.

## Visual Map

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/memory-architecture-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/brand/memory-architecture-light.png" />
    <img alt="hussh Memory Core three-plane operating memory architecture" src="docs/assets/brand/memory-architecture-light.png" width="100%" />
  </picture>
</p>

```mermaid
flowchart LR
  accTitle: hussh Superintelligence Memory Core trust boundaries and operating memory pipeline
  accDescr: Inbound owner files and connectors enter a unified encrypted blob store, pass through 6 operating memory agents and a continuous Wiki Maintenance Runner into encrypted Wiki and NoSQL PKM storage, and cross external boundaries only through the fail-closed PCHP Information Door over Track A on-phone models or the Track B Sealed Puppy Relay.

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
    InfoDoor["PCHP Information Door (CRT, HFG: Token, Sealed Envelope, Transparency Log)"]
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
  Counterparty -->|"1. Handshake Knock"| InfoDoor
  PKM -->|"2. Fail-Closed Scoped Read"| InfoDoor
  Wiki --> InfoDoor
  InfoDoor --> TrackA
  InfoDoor --> TrackB
  TrackA -->|"3. Cited Reply + Missing-Field Honesty"| Counterparty
  TrackB -->|"3. Cited Reply + Missing-Field Honesty"| Counterparty
```

## Five Core Pillars

| Pillar | Status | What It Owns | Security & Correctness Guarantee |
| :--- | :--- | :--- | :--- |
| **[Operating Memory Agents](docs/memory-agents.md)** | `Live` | Full 6-agent production suite (`memory_segmentation`, `memory_intent`, `memory_merge`, `pkm_structure`, `chat_memory_manager`, `chat_stm`) over shared Kernel v3 + `WikiMaintenanceRunner` | Explicit `sensitivity_labels` isolate restricted and confidential facts locally (`exposure_eligibility = False`); ephemeral commands, prompt injections, and raw secrets fail closed; 1-to-1 harvestable back into **One** |
| **[Memory & Unified Blobs](docs/memory-and-blobs.md)** | `Live` | Content-addressed encrypted blobs (`files`, `connector:*`, compiled `wiki` Markdown pages), Personal Wiki Autowriter, and schema-flexible nested NoSQL PKM | Per-item `HCE1` AES-256-GCM encryption at rest; `forget` shreds per-item encryption keys for cryptographic erasure; global `topic_key` supersession eliminates stale facts across recall and `hot.md` |
| **[PCHP Information Door & Puppy Relay](docs/pchp-and-puppy-relay.md)** | `Live` | Consent Receipt Tokens (**CRT**), revocable `HFG:` Information Access Tokens, **Sealed Envelopes**, **Hash-Chained Transparency Log**, and **Track B Sealed Puppy Relay** | Unknown scopes fail closed to Tier 4; sensitive domains stay local-only; revoked or foreign handles are refused immediately; pairwise pseudonyms prevent counterparty correlation |
| **Loopback Runtime (`LM Studio`)** | `Live` | Strict loopback-only `LocalModelPort` (`127.0.0.1` / `localhost`) with strict JSON Schema decoding and optional Google ADK `BaseLlm` bridge | Blocks cloud vendor fallbacks and hostname spoofing; separates per-agent model latency (`T_model`) from cryptographic storage commit latency (`T_commit`) |
| **[Two-Layer Evaluation Harness](docs/harness-and-tracks.md)** | `Live` | Layer-1 **16-gate** conformance & Peak RSS/token profiler + Layer-2 **Blind Review-Queue Judge** | Unmarked planted positive and negative controls automatically `VOID` rubber-stamped or hallucinated runs; enforces the Semantic Boundary against regex shortcuts |

## Quickstart in Three Commands

Requires **Python 3.11+**. Core runtime dependencies are strictly minimal (`cryptography` and `pydantic`).

```bash
# 1. Install the core package and test runner
pip install -e ".[dev]"

# 2. Verify all 16 cryptographic, operating memory-agent, PCHP, Puppy Relay, and loopback gates
hussh-memory conformance

# 3. Benchmark all 6 operating memory agents + Wiki Maintenance Runner and inspect an encrypted store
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

## Ecosystem and Related Surfaces

This repository is the standalone, zero-bloat local memory and benchmarking core inside the broader **hussh** ecosystem:

| Surface | Role | Relationship to Memory Core |
| :--- | :--- | :--- |
| **[hussh One (`hushh-labs/hushh-research`)](https://github.com/hushh-labs/hushh-research)** | Flagship Personal Information Agent monorepo across Web, iOS, Android, GKE Confidential Sandbox, BYOC, and Local Puppy | Production home of the 6 operating memory agents, encrypted PKM, and PCHP protocol; local-model and decoding breakthroughs verified on this core drop directly back into **One** and **Puppy One** |
| **[hussh Platform (`hussh.si`)](https://www.hussh.si)** | Canonical public product and trust platform | Owner-facing experience for personal information custody, explicit consent, and private agent orchestration |
| **[hussh Wiki (`wiki.hussh.si`)](https://wiki.hussh.si)** | Canonical organizational and architectural knowledge base | Durable brand identity rules, architectural standards, and living records across the **hussh** ecosystem |

## Documentation Map

| Guide | Best For |
| :--- | :--- |
| **[Documentation Hub](docs/README.md)** | Role-based reading paths and full source module map |
| **[Operating Memory Agents](docs/memory-agents.md)** | Replicating and optimizing all 6 operating memory agents (`Segmentation`, `Intent`, `Merge`, `PKM Structure`, `Chat Memory Manager`, `STM`) and `WikiMaintenanceRunner` |
| **[Memory, Unified Blobs & PKM](docs/memory-and-blobs.md)** | Understanding unified blob custody, `HCE1` encryption, global supersession, cryptographic `forget`, and sensitivity fences |
| **[PCHP Information Door & Puppy Relay](docs/pchp-and-puppy-relay.md)** | Understanding the consent handshake, scope tiers, transparency log verification, and `X25519` sealed relay frames |
| **[Evaluation Harness & Tracks](docs/harness-and-tracks.md)** | Running all 16 Layer-1 gates, Track A (`3.5 GB` / `3.0 GB`) & Track B benchmarks, and Layer-2 blind judging |
| **[Researcher & Builder Extension Guide](docs/extension-guide.md)** | Plugging in quantized models, LoRA adapters, or fused `MemoryPipelinePort` checkpoints without breaking frozen trust seams |
| **[Public Development Datasets](datasets/public_dev/README.md)** | Inspecting synthetic profiles and multi-blob PCHP test fixtures |

## Working with Coding Agents

Human clarity leads on every page of this repository. Exact internal invariants, subagent lanes, and verification gates are isolated below so researchers stay focused on memory and harness engineering while internal coding agents retain one-hop rigor.

<details>
<summary><strong>For coding agents: one-hop entrypoint and mandatory gates</strong></summary>

1. Read [AGENTS.md](AGENTS.md) and [`.agents/README.md`](.agents/README.md) first; they carry the binding internal operating contract and five repo-scoped read-only audit lanes.
2. Read [llms.txt](llms.txt) for a one-hop machine discovery index of canonical guides and source modules.
3. Frozen seams (never weaken or bypass): `custody.py`, `memory/` encryption/CAS/tombstone/maintenance contracts, `pchp/` fail-closed scope registry, `HFG:` token verification, hash-chained Transparency Log, `PuppyRelayEndpoint`, `assert_loopback_endpoint`, and `harness/` 16-gate + `VOID` blind judge rules.
4. Open innovation seams: local model adapters (`LocalModelPort`), quantization/LoRA/distillation, grammar-constrained decoding, and decomposed vs. fused `MemoryPipelinePort` execution.
5. Pass every local gate before pushing (`pytest -q`, `python3 scripts/verify_doc_brand.py`, `hussh-memory conformance`, `hussh-memory agents-bench`, plus live LM Studio verification against a resident model when touching runtime, prompt, or schema code).

</details>

First-party code is licensed under [Apache-2.0](LICENSE).
