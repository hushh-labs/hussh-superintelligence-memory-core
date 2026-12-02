# Documentation Hub

[Repository Root](../README.md)

Welcome to the **hussh Superintelligence Memory Core** documentation. Every guide here focuses strictly on the operating Memory Agents, encrypted storage primitives, PCHP consent cryptography, local model runtime, and two-layer evaluation harness.

## Choose Your Reading Path

| If You Are... | Start Here | Then Read |
| :--- | :--- | :--- |
| **Evaluating the architecture** | [Repository Overview](../README.md) | [Operating Memory Agents](memory-agents.md) -> [Memory, Unified Blobs & PKM](memory-and-blobs.md) -> [PCHP & Puppy Relay](pchp-and-puppy-relay.md) |
| **Tuning or benchmarking local models** | [Operating Memory Agents](memory-agents.md) | [Evaluation Harness & Tracks](harness-and-tracks.md) -> [Extension Guide](extension-guide.md) -> [Public Dev Datasets](../datasets/public_dev/README.md) |
| **Auditing privacy, encryption & consent** | [PCHP Data Door & Puppy Relay](pchp-and-puppy-relay.md) | [Memory, Unified Blobs & PKM](memory-and-blobs.md) -> [16-Gate Conformance Matrix](harness-and-tracks.md#2-layer-1-conformance-gates) |

## Complete Guide Index

| Guide | Purpose | What It Covers |
| :--- | :--- | :--- |
| **[Operating Memory Agents](memory-agents.md)** | Core Agent Suite & Maintenance | Shared PKM Memory Kernel v3, all 6 operating agent manifests (`Segmentation`, `Intent`, `Merge`, `PKM Structure & Sensitivity`, `Chat Memory Manager`, `Conversation STM`), `WikiMaintenanceRunner` 5-outcome forget propagation, and `agents-bench` |
| **[Memory, Unified Blobs & PKM](memory-and-blobs.md)** | Storage & Custody Spec | Unified encrypted blob layer (`files`, `connector:*`, `wiki`), `HCE1` per-item AES-256-GCM custody, Personal Wiki Autowriter, global `topic_key` supersession, `hot.md`, cryptographic `forget`, nested NoSQL PKM CAS projections, and sensitivity fences |
| **[PCHP Data Door & Puppy Relay](pchp-and-puppy-relay.md)** | Protocol & Security Spec | Channel-agnostic PCHP handshake (`CRT`, `HFG:` `DAT`, `SealedEnvelope`, `HashChainedTransparencyLog`), fail-closed Tier 1 to Tier 4 scopes, pairwise pseudonyms, idempotency, revocation, and Track B `X25519` Sealed Puppy Relay framing |
| **[Evaluation Harness & Tracks](harness-and-tracks.md)** | Benchmarking & Judging Manual | Track A (`<= 3.5 GB` cap / `<= 3.0 GB` target) vs. Track B hardware budgets, separate per-agent `T_model` / `T_commit` timing, all 16 Layer-1 conformance gates, Layer-2 blind review-queue judge, CLI reference, and pre-registered holdout SHA-256 |
| **[Researcher & Builder Extension Guide](extension-guide.md)** | Integration & Optimization Guide | Frozen trust seams vs. open innovation seams, `LocalModelPort` and `MemoryPipelinePort` (decomposed vs. fused local checkpoints), JSON Schemas, and pre-submission checklist |
| **[Public Development Datasets](../datasets/public_dev/README.md)** | Fixture Reference | Synthetic multi-blob personal profile fixtures and PCHP counterparty handshake threads for local iteration |

## Source Layout at a Glance

```text
src/hussh_memory_core/
├── agents/
│   ├── manifests/      # Shared pkm_memory_kernel.v3.md + 6 canonical operating agent YAML manifests
│   ├── contracts.py    # Typed Pydantic contracts, strict JSON Schemas, manifest loader, MemoryPipelinePort
│   └── pipeline.py     # OperatingMemoryAgentPipeline (4-stage PKM + Chat Memory + STM)
├── custody.py          # HCE1 per-item HKDF-SHA256 + AES-256-GCM encryption and O(1) DEK shredding
├── memory/
│   ├── cas.py          # In-memory and filesystem content-addressed object stores
│   ├── contracts.py    # Typed schemas, prefixed IDs, non-externalizable domains, secret sanitizer
│   ├── blobs.py        # Unified EncryptedBlobStore (files, connector:*, wiki) + forget_blob
│   ├── wiki.py         # Personal Wiki Autowriter, global supersession, hot.md, active recall
│   ├── pkm.py          # Schema-flexible nested NoSQL PKM store, CAS revisions, sensitivity & conflict guards
│   └── maintenance.py  # WikiMaintenanceRunner: dedup, hot.md lint, 5-outcome forget propagation
├── pchp/
│   ├── scope_registry.py # Sensitivity tier registry (fail-closed Tier 4 for unknown scopes)
│   ├── ledger.py       # Hash-chained HMAC Transparency Log with tamper verification
│   ├── data_door.py    # PCHP Data Door (CRT, HFG: DAT, SealedEnvelope, revocation, idempotency)
│   └── puppy_relay.py  # Track B X25519 + HKDF-SHA256 + AES-256-GCM sealed phone-to-computer relay
├── runtime/
│   ├── local_model.py  # Loopback-only LocalModelPort, LM Studio JSON Schema client, optional ADK bridge
│   └── agent_loop.py   # PersonalIntelligenceNode uniting Memory Agents, Maintenance, Custody, and PCHP
├── harness/
│   ├── conformance.py  # 16-gate Layer-1 conformance, Peak RSS / Track A budget, per-agent T_model/T_commit
│   └── blind_judge.py  # Layer-2 shuffled blind review queue, planted controls, VOID scoring rules
└── cli.py              # hussh-memory CLI (conformance, agents-bench, demo, inspect, judge-issue, judge-score)
```
