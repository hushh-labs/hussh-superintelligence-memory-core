<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/docs-hub-hero-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/docs-hub-hero-light.png" />
    <img alt="hussh Memory Docs: Start from zero. Build on local custody." src="assets/brand/docs-hub-hero-light.png" width="100%" />
  </picture>
</p>

# Documentation Hub

[Repository Root](../README.md) · [hussh One Monorepo](https://github.com/hushh-labs/hushh-research) · [hussh.si](https://www.hussh.si) · [wiki.hussh.si](https://wiki.hussh.si)

**Status:** `Live` (`v0.1.0`, `Apache-2.0`)

Welcome to the **hussh Superintelligence Memory Core** documentation. Every guide here focuses strictly on the operating memory agents, encrypted storage primitives, PCHP consent cryptography, local model runtime, and two-layer evaluation harness.

## Choose Your Reading Path

| If You Are... | Start Here | Then Read |
| :--- | :--- | :--- |
| **Evaluating the architecture** | [Repository Overview](../README.md) | [Operating Memory Agents](memory-agents.md) -> [Memory, Unified Blobs & PKM](memory-and-blobs.md) -> [PCHP & Puppy Relay](pchp-and-puppy-relay.md) |
| **Tuning or benchmarking local models** | [Operating Memory Agents](memory-agents.md) | [Evaluation Harness & Tracks](harness-and-tracks.md) -> [Extension Guide](extension-guide.md) -> [Public Dev Datasets](../datasets/public_dev/README.md) |
| **Auditing privacy, encryption & consent** | [PCHP Information Door & Puppy Relay](pchp-and-puppy-relay.md) | [Memory, Unified Blobs & PKM](memory-and-blobs.md) -> [20-Gate Conformance Matrix](harness-and-tracks.md#2-layer-1-conformance-gates) |

## Complete Guide Index

| Guide | Status | Purpose | What It Covers |
| :--- | :--- | :--- | :--- |
| **[Operating Memory Agents](memory-agents.md)** | `Live` | Core Agent Suite & Maintenance | Shared PKM Memory Kernel v3, all 6 operating agent manifests (`Segmentation`, `Intent`, `Merge`, `PKM Structure & Sensitivity`, `Chat Memory Manager`, `Conversation STM`), `WikiMaintenanceRunner` 5-outcome forget propagation, and `agents-bench` |
| **[Memory, Unified Blobs & PKM](memory-and-blobs.md)** | `Live` | Storage & Custody Spec | Unified encrypted blob layer (`files`, `connector:*`, `wiki`), `HCE1` per-item AES-256-GCM custody, Personal Wiki Autowriter, global `topic_key` supersession, `hot.md`, cryptographic `forget`, nested NoSQL PKM CAS projections, and sensitivity fences |
| **[PCHP Information Door & Puppy Relay](pchp-and-puppy-relay.md)** | `Live` | Protocol & Security Spec | Channel-agnostic PCHP handshake (`CRT`, `HFG:` Information Access Token, `SealedEnvelope`, `HashChainedTransparencyLog`), fail-closed Tier 1 to Tier 4 scopes, pairwise pseudonyms, idempotency, revocation, and Track B `X25519` Sealed Puppy Relay framing |
| **[Evaluation Harness & Tracks](harness-and-tracks.md)** | `Live` | Benchmarking & Judging Manual | Track A (`<= 3.5 GB` cap / `<= 3.0 GB` target) vs. Track B hardware budgets, separate per-agent `T_model` / `T_commit` timing, all 20 Layer-1 conformance gates, Layer-2 blind review-queue judge, CLI reference, and pre-registered holdout SHA-256 |
| **[Researcher & Builder Extension Guide](extension-guide.md)** | `Live` | Integration & Optimization Guide | Frozen trust seams vs. open innovation seams, `LocalModelPort` and `MemoryPipelinePort` (decomposed vs. fused local checkpoints), JSON Schemas, and pre-submission checklist |
| **[Public Development Datasets](../datasets/public_dev/README.md)** | `Live` | Fixture Reference | Synthetic multi-blob personal profile fixtures and PCHP counterparty handshake threads for local iteration |

## Source Layout at a Glance

```text
src/hussh_memory_core/
├── agents/
│   ├── manifests/      # Shared pkm_memory_kernel.v3.md + 6 canonical operating agent YAML manifests
│   ├── contracts.py    # Typed Pydantic contracts, strict JSON Schemas, manifest loader, MemoryPipelinePort
│   └── pipeline.py     # OperatingMemoryAgentPipeline (4-stage PKM + Chat Memory + STM)
├── custody.py          # HCE1 per-item HKDF-SHA256 + AES-256-GCM custody, write-ahead CAS keyring, and O(1) key shredding
├── memory/
│   ├── cas.py          # In-memory and filesystem compare-and-swap object stores
│   ├── contracts.py    # Typed schemas, prefixed IDs, non-externalizable domains, secret sanitizer
│   ├── secret_patterns.py # Shared write-boundary credential, card, Aadhaar, and IBAN span detector
│   ├── core_files.py   # Encrypted Core Files (soul.md, identity.md, style.md, memory.md) overrides and review
│   ├── blobs.py        # Unified EncryptedBlobStore (files, connector:*, wiki) + durable CAS blob tombstones
│   ├── retrieval.py    # Pluggable RetrieverPort, DigestRankerPort, raw-blob secret screening, and Recall@K evals
│   ├── wiki.py         # Personal Wiki Autowriter, global supersession, recency-ranked hot.md, durable tombstones
│   ├── pkm.py          # Schema-flexible nested NoSQL PKM store, CAS revisions, durable tombstones, private downgrade
│   ├── review.py       # RYOW write barrier, encrypted deletion-fence hydration, AdditiveOnlyReviewSink, long-paste & empty-memory contracts
│   └── maintenance.py  # WikiMaintenanceRunner: dedup, hot.md lint, 5-outcome forget propagation
├── pchp/
│   ├── scope_registry.py # Sensitivity tier registry (fail-closed Tier 4) + Reserved PKM Branch writer enforcement (v1)
│   ├── ledger.py       # Hash-chained HMAC Transparency Log with tamper verification
│   ├── data_door.py    # PchpDataDoor (CRT, HFG: token, SealedEnvelope, revocation, idempotency)
│   └── puppy_relay.py  # Track B X25519 + HKDF-SHA256 + AES-256-GCM relay with incarnation-epoch binding & 1008 device refusal
├── runtime/
│   ├── local_model.py  # Loopback-only LocalModelPort, LM Studio JSON Schema client, optional ADK bridge
│   ├── telemetry_adapter.py # Zero-PII structured telemetry adapter aligned with hussh One memory events
│   └── agent_loop.py   # PersonalIntelligenceNode uniting Memory Agents, atomic reclassify_to_private, Custody, and PCHP
├── harness/
│   ├── conformance.py  # 20-gate Layer-1 conformance, Peak RSS / Track A budget, per-agent T_model/T_commit
│   ├── runtime_profiles.py # Dual Desktop Local Model + Completely Offline air-gapped runtime-profile harness
│   └── blind_judge.py  # Layer-2 shuffled blind review queue, planted controls, VOID scoring rules
└── cli.py              # hussh-memory CLI (conformance, agents-bench, profiles-bench, demo, inspect, judge-issue, judge-score)
```
