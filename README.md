# hussh Superintelligence Memory Core

**Apache-2.0 Reference Core & Two-Layer Evaluation Harness for On-Device Personal Superintelligence**

[Documentation Hub](docs/README.md) · [Memory & Unified Blobs](docs/memory-and-blobs.md) · [PCHP & Sealed Puppy Relay](docs/pchp-and-puppy-relay.md) · [Evaluation Harness & Tracks](docs/harness-and-tracks.md) · [Extension Guide](docs/extension-guide.md)

> [!IMPORTANT]
> **Why Memory Core Comes First:** Every personal agent context depends on one foundation: turning messy personal files and live streams into accurate, encrypted, sensitivity-segregated memory on the owner's own hardware. Solving durable memory updates, cryptographic erasure, and fail-closed consent handshakes with compact local models is the prerequisite for every downstream personal agent capability.

**hussh Superintelligence Memory Core** is a zero-bloat Python reference implementation and evaluation harness. It isolates the four foundational subsystems required to build, benchmark, and verify on-device personal memory systems across modern smartphones and paired personal computers, with zero cloud vendor dependencies.

## System Architecture

```mermaid
flowchart LR
  subgraph ExternalSources["Inbound Personal Signals"]
    Files["Owner Files (CSV, PDF, Notes, JSON)"]
    Connectors["Outer Connectors (Threads, Feeds, Attachments)"]
  end

  subgraph OwnerCore["Owner Encrypted Core (Zero Cloud)"]
    Blobs["Unified Encrypted Blob Store (files + connector:* + wiki)"]
    Wiki["Personal Wiki Autowriter (Supersession, Tombstones, hot.md)"]
    PKM["Schema-Flexible NoSQL PKM (CAS Revisions, Sensitivity Guards)"]
    DataDoor["PCHP Data Door (CRT, HFG: DAT, Sealed Envelope, Transparency Log)"]
  end

  subgraph ExecutionTracks["Local Inference Tracks"]
    TrackA["Track A: On-Phone Resident Model (<= 3.5 GB cap / <= 3.0 GB target)"]
    TrackB["Track B: Sealed Puppy Relay (X25519 Phone to Local LM Studio)"]
  end

  Counterparty["External Counterparty (Scoped Handshake Request)"]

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
  TrackA -->|"3. Cited Reply + Missing-Field Honesty"| Counterparty
  TrackB -->|"3. Cited Reply + Missing-Field Honesty"| Counterparty
```

## Four Core Pillars

| Pillar | What It Owns | Security & Correctness Guarantee |
| :--- | :--- | :--- |
| **[Memory & Unified Blobs](docs/memory-and-blobs.md)** | Content-addressed encrypted blobs (`files`, `connector:*`, compiled `wiki` Markdown pages), Personal Wiki Autowriter, and schema-flexible nested NoSQL PKM documents | Per-item `HCE1` AES-256-GCM encryption at rest; `forget` shreds DEKs for cryptographic erasure; global `topic_key` supersession eliminates stale facts across recall and `hot.md` |
| **[PCHP Data Door & Puppy Relay](docs/pchp-and-puppy-relay.md)** | Consent Receipt Tokens (**CRT**), revocable `HFG:` Data Access Tokens (**DAT**), **Sealed Envelopes**, **Hash-Chained Transparency Log**, and **Track B Sealed Puppy Relay** | Unknown scopes fail closed to Tier 4; sensitive domains stay local-only; revoked or foreign handles are refused immediately; pairwise pseudonyms prevent counterparty correlation |
| **Loopback Runtime (`LM Studio`)** | Strict loopback-only `LocalModelPort` (`127.0.0.1` / `localhost`) with strict JSON Schema decoding and optional Google ADK `BaseLlm` bridge | Blocks cloud vendor fallbacks and hostname spoofing; separates model inference time (`T_model`) from cryptographic storage commit time (`T_commit`) |
| **[Two-Layer Evaluation Harness](docs/harness-and-tracks.md)** | Layer-1 12-gate conformance & Peak RSS/token profiler + Layer-2 **Blind Review-Queue Judge** | Unmarked planted positive and negative controls automatically `VOID` rubber-stamped or hallucinated runs; enforces the Semantic Boundary against regex shortcuts |

## Quickstart in Three Commands

Requires **Python 3.11+**. Core runtime dependencies are strictly minimal (`cryptography` and `pydantic`).

```bash
# 1. Install the core package and test runner
pip install -e ".[dev]"

# 2. Verify all 12 cryptographic, supersession, PCHP, Puppy Relay, and loopback gates
hussh-memory conformance

# 3. Populate and inspect an encrypted local store from the public synthetic fixture
hussh-memory demo --store-dir .local_store/demo_arjun
hussh-memory inspect --store-dir .local_store/demo_arjun
```

### Run Live Against a Local Open-Weight Model (LM Studio)

Start **LM Studio** locally (`http://127.0.0.1:1234/v1`) with any resident open-weight model loaded, then run conformance, an unhinted Track B Sealed Puppy Relay session, and a Layer-2 blind review queue:

```bash
hussh-memory conformance --lmstudio-model google/gemma-4-12b
hussh-memory demo --store-dir .local_store/live_demo --lmstudio-model google/gemma-4-12b --track b --unhinted
hussh-memory inspect --store-dir .local_store/live_demo
```

## Two Execution Tracks

Modern AI-native smartphones (8 GB to 12 GB iOS devices with the standard `increased-memory-limit` entitlement and 12 GB to 16 GB Android flagships) comfortably support quantized 3B to 4B resident models when memory discipline is respected. The harness scores two complementary hardware tracks:

| Track | Topology | Memory Budget | Primary Research Focus |
| :--- | :--- | :--- | :--- |
| **Track A: Autonomous On-Phone** | 100% resident on a single smartphone (zero cloud calls) | **`<= 3.5 GB` Peak RSS hard ceiling** (`<= 3.0 GB` sustained efficiency target for 8 GB base phones) | Quantization, QAT/LoRA/distillation, grammar-constrained JSON decoding, compact multi-hop memory synthesis |
| **Track B: Sealed Puppy Relay** | Lightweight on-phone PCHP gate + ephemeral `X25519 + AES-256-GCM` relay to a resident local model on the owner's computer | Minimized phone footprint + conservative resident model footprint on the paired computer | Sensitivity-aware edge routing, multi-document synthesis over larger local models, zero-cloud paired-device privacy |

## Documentation Map

| Guide | Best For |
| :--- | :--- |
| **[Documentation Hub](docs/README.md)** | Role-based reading paths and full module map |
| **[Memory, Unified Blobs & PKM](docs/memory-and-blobs.md)** | Understanding the Autowriter, unified blob custody, global supersession, cryptographic `forget`, and sensitivity guards |
| **[PCHP Data Door & Puppy Relay](docs/pchp-and-puppy-relay.md)** | Understanding the consent handshake, scope tiers, transparency log verification, and `X25519` sealed relay frames |
| **[Evaluation Harness & Tracks](docs/harness-and-tracks.md)** | Running Layer-1 conformance, Track A (`3.5 GB` / `3.0 GB`) & Track B benchmarks, and Layer-2 blind judging |
| **[Researcher & Builder Extension Guide](docs/extension-guide.md)** | Implementing custom local models, LoRA adapters, decoders, and planners without breaking frozen trust boundaries |
| **[Public Development Datasets](datasets/public_dev/README.md)** | Inspecting synthetic profiles and multi-blob PCHP test fixtures |

## License

Licensed under the [Apache License 2.0](LICENSE).
