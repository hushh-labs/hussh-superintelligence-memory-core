<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/memory-core-hero-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/brand/memory-core-hero-light.png" />
    <img alt="hussh Memory Core: Your memory. Your custody. Your hardware." src="docs/assets/brand/memory-core-hero-light.png" width="100%" />
  </picture>
</p>

<p align="center">
  <a href="https://www.hussh.si/"><strong>hussh.si</strong></a> &nbsp;·&nbsp;
  <a href="#how-it-works">How It Works</a> &nbsp;·&nbsp;
  <a href="#choose-your-path">Choose Your Path</a> &nbsp;·&nbsp;
  <a href="#core-building-blocks">Building Blocks</a> &nbsp;·&nbsp;
  <a href="#run-it-locally">Run Locally</a> &nbsp;·&nbsp;
  <a href="docs/README.md">Docs Hub</a>
</p>

> [!IMPORTANT]
> **Possessing memory is never permission to share it.** This local reference engine seals stored payloads. The host authenticates the owner, controls key custody, approves writes and issues scoped grants. Use synthetic examples for the CLI demo. Its reproducible test key is unsuitable for private information.

**hussh Superintelligence Memory Core** (`Apache-2.0`) is the open Python memory engine and evaluation harness behind **[hussh One](https://github.com/hushh-labs/hushh-research)**. Researchers, security auditors, and model builders use it to test how compact on-device models organize personal information, protect sensitive details, and answer consent-gated requests with zero cloud calls.

## What Memory Core Builds Locally

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/memory-ecosystem-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/brand/memory-ecosystem-light.png" />
    <img alt="What hussh Memory Core builds locally: Six Operating Agents, HCE1 Local Custody, Explicit Consent Door, Offline and Desktop Harness" src="docs/assets/brand/memory-ecosystem-light.png" width="100%" />
  </picture>
</p>

## How It Works

Every piece of personal information moves through three clear custody layers on your own hardware: **Organize & Screen**, **Protect & Erase**, and **Share & Verify**.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/memory-architecture-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/brand/memory-architecture-light.png" />
    <img alt="How hussh Memory Core protects your information across Organize and Screen, Protect and Erase, and Share and Verify" src="docs/assets/brand/memory-architecture-light.png" width="100%" />
  </picture>
</p>

<details>
<summary>Technical architecture and trust boundaries (Mermaid)</summary>

```mermaid
flowchart TB
  accTitle: hussh Superintelligence Memory Core trust boundaries and operating memory pipeline
  accDescr: Inbound owner files and connectors enter a unified encrypted blob store, pass through six operating memory agents and a Wiki Maintenance Runner into encrypted Wiki and NoSQL PKM storage, and cross external boundaries only through the fail-closed PCHP Information Door over Track A on-phone models or the Track B Sealed Puppy Relay.

  Signals["1. Inbound Signals<br/>Owner Files · Outer Connectors"]
  Agents["2. Six Operating Memory Agents (Kernel v3)<br/>4-Stage PKM Pipeline · Chat Memory & STM · Wiki Maintenance"]
  Custody["3. Owner Encrypted Core (HCE1 · Zero Cloud)<br/>Unified Blobs · Personal Wiki · Local-Only Sensitive PKM"]
  Door["4. Fail-Closed PCHP Information Door<br/>CRT · HFG: Handle · Hash-Chained Ledger"]
  Tracks["5. Local Inference Tracks<br/>Track A On-Phone (<= 3.5 GB) · Track B X25519 Puppy Relay"]
  Peer["6. External Counterparty<br/>Scoped Handshake -> Cited Reply + Missing-Field Honesty"]

  Signals --> Agents --> Custody --> Door --> Tracks --> Peer
  Peer -.->|"Consent Knock"| Door
```

</details>

## Choose Your Path

| If You Are... | Recommended Starting Point |
| :--- | :--- |
| **Exploring for the first time** | Read [Core Building Blocks](#core-building-blocks) below, then browse the [Documentation Hub](docs/README.md). |
| **Tuning or benchmarking local models** | Jump to [Run It Locally](#run-it-locally), [Two Hardware Tracks](#two-hardware-tracks), and the [Extension Guide](docs/extension-guide.md). |
| **Auditing privacy, encryption & consent** | Read [Privacy & Consent Protocol](docs/pchp-and-puppy-relay.md), [Encrypted Storage](docs/memory-and-blobs.md), and the [20-Gate Suite](docs/harness-and-tracks.md). |
| **Integrating with hussh One** | Review [How This Connects to hussh One](#how-this-connects-to-hussh-one) and [Operating Memory Agents](docs/memory-agents.md). |

## Core Building Blocks

The local suite exercises these reference components with synthetic inputs. It cannot attest to the configuration of a deployed service.

| Building Block | Reference behavior |
| :--- | :--- |
| **[Six Memory Agents](docs/memory-agents.md)** | Read incoming files and chat (including long pastes up to 64,000 characters), separate lasting facts from temporary commands, merge updates behind a Read-Your-Own-Writes barrier, enforce retire-or-abort transactional review, and keep sensitive details local-only. |
| **[Encrypted Storage & Personal Wiki](docs/memory-and-blobs.md)** | Encrypt every uploaded file, connector snapshot, and compiled wiki note with its own key (`HCE1`) inside prefix-scoped object storage, hydrate durable hash-only deletion fences across restarts, and destroy the active item keys on blob or page erasure. Retire offline key copies separately. |
| **[Consent Door & Private Relay](docs/pchp-and-puppy-relay.md)** | Require explicit owner approval (**PCHP** consent handshake) before sharing specific fields, enforce reserved PKM branch writers, record authorized reads in a hash-chained ledger, and validate incarnation-bound relay frames. A device-role refusal signals `1008` to the transport owner. |
| **[Local-Only Model Runtime](docs/extension-guide.md)** | Connect strictly to a local open-weight model (`localhost` / LM Studio) with zero cloud fallbacks and measure model latency separately from storage encryption speed. |
| **[Two-Layer Evaluation Harness](docs/harness-and-tracks.md)** | Check 20 security and memory rules automatically, then grade answer accuracy with a blind judge using hidden control cases that invalidate flawed runs. |

### Custody and approval

The local library accepts owner key material or creates an ephemeral key. A managed Private Pod uses operator-managed key wrapping. In BYOC the owner controls the destination account and access policy. Migration, control-plane isolation and WebSocket closure require independent deployment evidence. See [placement boundaries](docs/pchp-and-puppy-relay.md).

`process_memory_message` seals the source first. Ordinary new facts can save silently when both model decisions allow it. Use `review_mode=True` to require review. A supplied `confirm` callback always has veto power. A pending or refused result is not a save. Restricted and confidential proposals stay out of ordinary Wiki pages. See [the host contract](docs/memory-agents.md).

## Run It Locally

Requires **Python 3.11+** (`cryptography` and `pydantic` are the only runtime dependencies). The offline check runs in under five seconds; point it at **LM Studio** (`http://127.0.0.1:1234/v1`) whenever you want to test a live local open-weight model.

```bash
# 1. Install the package and test runner
pip install -e ".[dev]"

# 2. Verify all 20 encryption, memory-agent, and consent checks
hussh-memory conformance

# 3. Benchmark all 6 memory agents, dual Desktop/Offline profiles, and inspect an encrypted store
hussh-memory agents-bench
hussh-memory profiles-bench --profile both
hussh-memory demo --store-dir .local_store/demo_arjun
hussh-memory inspect --store-dir .local_store/demo_arjun
```

The default commands use a deterministic CI double. They do not qualify a model or device. The 20 checks and the Python process peak RSS limit must pass for a successful conformance result. A separate model server and phone memory require independent measurement. Benchmark output excludes proposal contents unless you request `--verbose`.

### Test Against a Live Local Model (LM Studio)

```bash
hussh-memory conformance --lmstudio-model google/gemma-4-12b
hussh-memory agents-bench --lmstudio-model google/gemma-4-12b
hussh-memory demo --store-dir .local_store/live_demo \
  --lmstudio-model google/gemma-4-12b --track b --unhinted
hussh-memory inspect --store-dir .local_store/live_demo
```

## Two Hardware Tracks

Modern smartphones (8 GB to 12 GB iOS devices and 12 GB to 16 GB Android flagships) can run compact 3B to 4B local models directly when memory stays disciplined.

| Track | How It Runs & Research Focus |
| :--- | :--- |
| **Track A: Phone Only** | Runs 100% on one smartphone inside a **`<= 3.5 GB` Peak RSS cap** (`<= 3.0 GB` sustained target). Ideal for quantization, LoRA distillation, constrained JSON decoding, and fused memory agents. |
| **Track B: Phone + Paired PC** | Keeps consent keys on your phone and sends encrypted (`X25519`) requests to a larger local model on your personal computer with zero cloud calls. Ideal for multi-document synthesis and edge routing. |

## How This Connects to hussh One

| Surface | Role in the hussh Ecosystem |
| :--- | :--- |
| **[hussh One (`hushh-labs/hushh-research`)](https://github.com/hushh-labs/hushh-research)** | Flagship Personal Information Agent across Web, iOS, Android, gVisor Private Pods (Private Sandbox), BYOC, and Local Puppy. Local-model improvements verified here drop directly back into **One**. |
| **[hussh Platform (`hussh.si`)](https://www.hussh.si)** | Public product surface for personal information custody, explicit consent, and private agent orchestration. |
| **[hussh Wiki (`wiki.hussh.si`)](https://wiki.hussh.si)** | Canonical architectural standards, brand rules, and living records across **hussh**. |

## Deep-Dive Guides

| Guide | What You Will Learn |
| :--- | :--- |
| **[Documentation Hub](docs/README.md)** | Complete reading paths and source module layout |
| **[Operating Memory Agents](docs/memory-agents.md)** | How the 6 agents, shared memory kernel, and maintenance runner work |
| **[Memory, Unified Blobs & PKM](docs/memory-and-blobs.md)** | Per-item encryption, global supersession, cryptographic `forget`, and safety fences |
| **[PCHP Information Door & Puppy Relay](docs/pchp-and-puppy-relay.md)** | Consent handshakes, access tokens, audit ledger, and phone-to-PC relay |
| **[Evaluation Harness & Tracks](docs/harness-and-tracks.md)** | All 20 conformance checks, hardware memory budgets, and the blind judge |
| **[Researcher & Builder Extension Guide](docs/extension-guide.md)** | Frozen security seams vs. open model and pipeline innovation seams |
| **[Public Development Datasets](datasets/public_dev/README.md)** | Synthetic personal profiles and multi-document consent fixtures |

## Working with Coding Agents

<details>
<summary>For coding agents: one-hop entrypoint, frozen seams, and required gates</summary>

1. Read [AGENTS.md](AGENTS.md) and [`.agents/README.md`](.agents/README.md) first; they carry the binding internal operating contract and five repo-scoped read-only audit lanes.
2. Read [llms.txt](llms.txt) for a one-hop machine discovery index of canonical guides and source modules.
3. Frozen seams (never weaken or bypass): `custody.py`, `memory/` encryption/CAS/tombstone/maintenance contracts, `pchp/` fail-closed scope registry, `HFG:` token verification, hash-chained Transparency Log, `PuppyRelayEndpoint`, `assert_loopback_endpoint`, and `harness/` 20-gate + `VOID` blind judge rules.
4. Open innovation seams: local model adapters (`LocalModelPort`), quantization/LoRA/distillation, grammar-constrained decoding, and decomposed vs. fused `MemoryPipelinePort` execution.
5. Pass every local gate before pushing (`pytest -q`, `python3 scripts/verify_doc_brand.py`, `hussh-memory conformance`, `hussh-memory agents-bench`, `hussh-memory profiles-bench --profile both`, plus live LM Studio verification against a resident model when touching runtime, prompt, or schema code).

</details>

First-party code is licensed under [Apache-2.0](LICENSE).
