# Documentation Hub

[Repository Root](../README.md)

Welcome to the **hussh Superintelligence Memory Core** documentation. Every document here focuses strictly on the personal memory architecture, consent cryptography, local model runtime, and two-layer evaluation harness.

## Choose Your Reading Path

| If You Are... | Start Here | Then Read |
| :--- | :--- | :--- |
| **Evaluating the architecture** | [Repository Overview](../README.md) | [Memory, Unified Blobs & PKM](memory-and-blobs.md) -> [PCHP Data Door & Puppy Relay](pchp-and-puppy-relay.md) |
| **Tuning or benchmarking local models** | [Evaluation Harness & Tracks](harness-and-tracks.md) | [Researcher & Builder Extension Guide](extension-guide.md) -> [Public Dev Datasets](../datasets/public_dev/README.md) |
| **Auditing privacy, encryption & consent** | [PCHP Data Door & Puppy Relay](pchp-and-puppy-relay.md) | [Memory, Unified Blobs & PKM](memory-and-blobs.md) -> [Layer-1 Conformance Matrix](harness-and-tracks.md#layer-1-conformance-gates) |

## Complete Guide Index

| Guide | Purpose | What It Covers |
| :--- | :--- | :--- |
| **[Memory, Unified Blobs & PKM](memory-and-blobs.md)** | Architecture & Specification | Unified encrypted blob layer (`files`, `connector:*`, `wiki`), `HCE1` per-item AES-256-GCM custody, Personal Wiki Autowriter, global `topic_key` supersession, `hot.md` digest, cryptographic `forget`, nested NoSQL PKM CAS projections, sensitivity segregation, and conflict guards |
| **[PCHP Data Door & Puppy Relay](pchp-and-puppy-relay.md)** | Protocol & Security Spec | Channel-agnostic PCHP handshake (`CRT`, `HFG:` `DAT`, `SealedEnvelope`, `HashChainedTransparencyLog`), fail-closed Tier 1 to Tier 4 sensitivity scopes, pairwise pseudonyms, idempotency, revocation, and Track B `X25519` Sealed Puppy Relay framing |
| **[Evaluation Harness & Tracks](harness-and-tracks.md)** | Benchmarking & Judging Manual | Track A (`<= 3.5 GB` cap / `<= 3.0 GB` target) vs. Track B hardware budgets, separate `T_model` / `T_commit` timing, all 12 Layer-1 conformance gates, Layer-2 blind review-queue judge with planted controls, CLI reference, and pre-registered holdout SHA-256 |
| **[Researcher & Builder Extension Guide](extension-guide.md)** | How-To & Integration Contract | Frozen trust seams vs. open innovation seams, `LocalModelPort` implementation guide, JSON Schema contracts, local model engineering recipes, and pre-submission checklist |
| **[Public Development Datasets](../datasets/public_dev/README.md)** | Fixture Reference | Synthetic multi-blob personal profile fixtures and PCHP counterparty handshake threads for local iteration |

## Source Layout at a Glance

```text
src/hussh_memory_core/
├── custody.py          # HCE1 per-item HKDF-SHA256 + AES-256-GCM encryption and O(1) DEK shredding
├── memory/
│   ├── cas.py          # In-memory and filesystem content-addressed object stores
│   ├── contracts.py    # Typed schemas, prefixed IDs, non-externalizable domains, secret sanitizer
│   ├── blobs.py        # Unified EncryptedBlobStore (files, connector:*, wiki) + forget_blob
│   ├── wiki.py         # Personal Wiki Autowriter, global supersession, hot.md, active recall
│   └── pkm.py          # Schema-flexible nested NoSQL PKM store, CAS revisions, specialist & anti-broadening guards
├── pchp/
│   ├── scope_registry.py # Sensitivity tier registry (fail-closed Tier 4 for unknown scopes)
│   ├── ledger.py       # Hash-chained HMAC Transparency Log with tamper verification
│   ├── data_door.py    # PCHP Data Door (CRT, HFG: DAT, SealedEnvelope, revocation, idempotency)
│   └── puppy_relay.py  # Track B X25519 + HKDF-SHA256 + AES-256-GCM sealed phone-to-computer relay
├── runtime/
│   ├── local_model.py  # Loopback-only LocalModelPort, LM Studio JSON Schema client, optional ADK bridge
│   └── agent_loop.py   # PersonalIntelligenceNode orchestration (capture, projection, PCHP synthesis)
├── harness/
│   ├── conformance.py  # 12-gate Layer-1 conformance, Peak RSS / Track A budget, split T_model/T_commit
│   └── blind_judge.py  # Layer-2 shuffled blind review queue, planted controls, VOID scoring rules
└── cli.py              # hussh-memory CLI (conformance, demo, inspect, judge-issue, judge-score)
```
