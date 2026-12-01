# Memory, Unified Blobs, and Schema-Flexible PKM

[Documentation Hub](README.md) · [Repository root](../README.md)

**Status:** `Live` · **Intent:** Explanation + Reference

Personal knowledge arrives in messy shapes: spreadsheets, PDFs, notes, and incoming connector streams. Instead of splitting unstructured text and external files into competing silos, the memory core treats **every unstructured artifact as an encrypted Blob Object** while projecting verified, active facts into a **Schema-Flexible PKM Document Store**.

## Lifecycle Flow

```mermaid
sequenceDiagram
  participant Source as Files / Outer Connector
  participant Blobs as EncryptedBlobStore
  participant Wiki as EncryptedWikiLibrary
  participant PKM as EncryptedPkmStore

  Source->>Blobs: put_blob(origin="files" | "connector:*")
  Blobs-->>Blobs: Seal HCE1 AES-256-GCM under per-item DEK
  Blobs->>Wiki: upsert_claim(topic_key, WikiSourceRef)
  Wiki-->>Wiki: Supersede prior active claims across all pages
  Wiki->>Blobs: Compile canonical .md page into origin="wiki" blob
  Wiki->>PKM: project_wiki_claim (wiki_claim_projection_v1)
  PKM-->>PKM: Enforce specialist guard + anti-broadening fence
```

## Core Capabilities

1. **One Unified Encrypted Blob Layer:** Uploaded files (`origin="files"`), external connector items (`origin="connector:<source>"`), and compiled Personal Wiki pages (`origin="wiki"`) share the exact same encrypted CAS object store.
2. **Global Fact Supersession:** When a person's employer, city, or preference changes, the Personal Wiki Autowriter marks prior active claims sharing that `topic_key` as `superseded` across all pages, keeping `hot.md` (`<= 8,000` chars) and active recall free of stale facts while preserving historical lineage.
3. **True Cryptographic Erasure (`forget`):** Every blob, Wiki page, and PKM document encrypts under its own 256-bit DEK. Calling `forget` shreds those DEK epochs in `OwnerKeyCustody`, deletes the ciphertext, writes a `wtb_*` tombstone, and marks downstream PKM projections `stale` (`exposure_eligibility = False`).
4. **Schema-Flexible PKM with Safety Fences:** Structured personal records are stored as nested JSON documents keyed by `(domain, item_path)` with monotonic `revision` CAS checks. Projections never overwrite authoritative `specialist` records (`state="conflicted"`) and hold newly discovered leaves in `state="private_candidate"` (`exposure_eligibility = False`) whenever an active PCHP grant already covers that domain.

## For coding agents

- **ID prefixes:** `blb_<16hex>` (blobs), `wpg_<16hex>` (wiki pages), `wcl_<16hex>` (claims), `wsr_<16hex>` (sources), `wtb_<16hex>` (tombstones), `wpr_<16hex>` (projection receipts).
- **Non-externalizable domains:** `NON_EXTERNALIZABLE_DOMAINS` (`one_memory`, `one_wiki`, `secrets`, `runtime_secrets`, `wallet`, `device_intent`, `consent`, `identity`, `financial`) are blocked from Wiki claim targets and PCHP scope bindings.
- **Secret sanitization:** Raw API keys, private keys, and `HFG:` handles are rejected (`WIKI_SECRET_REJECTED` / `PKM_SECRET_REJECTED`) before persistence.
