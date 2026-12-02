# Public Development Datasets

[Repository Root](../../README.md) · [Documentation Hub](../../docs/README.md)

**Status:** `Live` · **Intent:** Reference

Synthetic fictional profiles supplied for local development, end-to-end demos, conformance testing, and Track A / Track B benchmarking. Zero real personal records or live credentials exist anywhere in this directory.

## Included Fixtures

| Fixture File | Profile Scenario | Capabilities Exercised |
| :--- | :--- | :--- |
| [`profile_01_arjun_mehta.json`](profile_01_arjun_mehta.json) | Fictional software engineer changing employers and handling external verification requests | Unified `files` + `connector:*` blob ingestion (CSV table, connector thread text, Markdown note, JSON preferences), global employer supersession (`Vertex Robotics` -> `Nova Labs`), missing-field honesty (`wants.housing.relocation_budget`), multi-turn PCHP counterparty handshakes, and post-completion grant revocation |

## Running the Fixture

```bash
# Deterministic CI plumbing check
hussh-memory demo --store-dir .local_store/demo_arjun --fixture datasets/public_dev/profile_01_arjun_mehta.json
hussh-memory inspect --store-dir .local_store/demo_arjun

# Live resident local model (unhinted Track B Sealed Puppy Relay)
hussh-memory demo --store-dir .local_store/live_arjun --fixture datasets/public_dev/profile_01_arjun_mehta.json --lmstudio-model google/gemma-4-12b --track b --unhinted
hussh-memory inspect --store-dir .local_store/live_arjun
```

> [!NOTE]
> **Blind Holdout Separation:** All organizer blind evaluation profiles and planted control seals remain strictly outside this repository and are verified exclusively against the pre-registered SHA-256 commitment published in [Evaluation Harness & Tracks](../../docs/harness-and-tracks.md#pre-registered-blind-holdout-commitment).
