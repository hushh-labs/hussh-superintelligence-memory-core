# PCHP Information Door and Sealed Puppy Relay

[Documentation Hub](README.md) · [Previous: Memory & Unified Blobs](memory-and-blobs.md) · [Next: Evaluation Harness & Tracks](harness-and-tracks.md)

**Status:** `Live` · **Intent:** Explanation + Reference

**PCHP** (*Personal Consent Handshake Protocol*, `pchp/2026-07-12 v0.1.0`) is **"SSH for humans"**: the single channel-agnostic consent authority sitting between an owner's encrypted Memory Core and every external counterparty.

Whether an outside party knocks through an email thread, an agent-to-agent (`A2A`) request, or a web verifier, the core enforces the exact same cryptographic handshake, scoped disclosure, and tamper-evident receipt chain.

## PCHP Handshake Sequence

```mermaid
sequenceDiagram
  accTitle: Channel-agnostic PCHP consent handshake and revocation sequence
  accDescr: External counterparties knock through PchpDataDoor, fail closed on unregistered scopes, receive a Consent Receipt Token and one-time HFG capability handle upon owner approval, read strictly eligible scopes into an AES-256-GCM SealedEnvelope with hash-chained ledger receipts, and lose access immediately upon revocation.

  participant Req as Counterparty
  participant Door as PCHP Info Door
  participant Store as PKM + Wiki
  participant Log as Hash Ledger

  Req->>Door: 1. Handshake request (scopes, ttl)
  Door-->>Req: CONSENT_REQUIRED (unknown -> Tier 4)
  Door->>Log: 2. Owner approves -> signed GRANT
  Door-->>Req: CRT + one-time HFG: handle
  Req->>Door: 3. read_scoped(HFG:, idempotency_key)
  Door->>Store: Read approved & eligible scopes
  Door->>Log: Append chained READ receipt
  Door-->>Req: SealedEnvelope (facts + missing_scopes)
  Door->>Log: 4. revoke_grant -> immediate denial
```

## 1. Four PCHP Cryptographic Primitives

| Primitive | Responsibility | Security Enforcement |
| :--- | :--- | :--- |
| **Consent Receipt Token (`CRT`)** | Signed record of the owner's explicit grant | Binds pairwise `owner_subject_ref`, `requester_id`, `approved_scopes`, `purpose`, and `expires_at_ms`; unmapped scopes are isolated in `unmapped_scopes` |
| **Information Access Token (`DAT`)** | Revocable `HFG:` bearer capability handle | Plaintext `HFG:` string returned once at grant issuance; only its SHA-256 fingerprint persists; foreign requesters, expired grants, revoked grants, and scope widening fail closed immediately |
| **Sealed Envelope** | Ephemeral AES-256-GCM scoped disclosure payload | Carries only approved, `exposure_eligibility = True` facts with `WikiSourceRef` citations plus explicit `missing_scopes` so models never fabricate absent values |
| **Transparency Log** | Append-only hash-chained audit ledger | Every `GRANT`, `READ`, and `REVOKE` entry links `sha256(prev_hash \|\| "\n" \|\| canonical_payload)` + owner HMAC signature; any single-byte edit breaks `verify_chain()` |

## 2. Fail-Closed Sensitivity Segregation and Privacy Guarantees

1. **Unregistered Scopes Fail Closed to Tier 4:** Any requested scope absent from the explicit scope registry automatically resolves to Tier 4 (`CONSENT_REQUIRED`, never auto-disclosed).
2. **Non-Externalizable Local-Only Domains:** Sensitive domains (`secrets`, `wallet`, `identity`, `financial`, `consent`, `one_memory`, `one_wiki`, `runtime_secrets`, `device_intent`) are blocked at the scope boundary so sensitive trees remain strictly on-device.
3. **Pairwise Subject Pseudonyms:** Each counterparty receives a distinct length-prefixed HMAC pseudonym (`pairwise_subject_ref`) derived from `(<len>:<requester_id>:<owner_id>)`, preventing two external services from correlating the same person across separate grants.
4. **Idempotent Retries Without Duplicate Ledger Noise:** Supplying an `idempotency_key` on `read_scoped` or `answer_pchp_request` returns the cached `SealedEnvelope` on retries without appending duplicate `READ` receipts.

## 3. Track B: Sealed Puppy Relay (Phone to Trusted Computer)

When a smartphone keeps PCHP keys and consent gating locally but offloads heavier multi-document synthesis to a resident open-weight model running on the owner's paired personal computer (for example **LM Studio** on `127.0.0.1:1234`), traffic crosses `PuppyRelayEndpoint` with **zero cloud vendor calls**:

```mermaid
sequenceDiagram
  accTitle: Track B Sealed Puppy Relay phone-to-computer X25519 inference sequence
  accDescr: The owner smartphone establishes ephemeral X25519 plus HKDF-SHA256 keys with the owner trusted computer, seals an inference.request frame with canonical session AAD and monotonic nonces, executes local LM Studio inference, and returns a sealed inference.response frame.

  participant Phone as Smartphone (p2d)
  participant Relay as Puppy Relay (X25519)
  participant Comp as Trusted PC (d2p)

  Phone->>Comp: Ephemeral X25519 -> HKDF session keys
  Phone->>Relay: seal_frame("inference.request", seq=1)
  Relay->>Comp: open_frame -> verify AAD -> local LM Studio
  Comp->>Relay: seal_frame("inference.response", seq=1)
  Relay->>Phone: open_frame -> verify AAD -> cited reply
```

### Wire-Level Security Properties

- **Ephemeral Forward Secrecy:** Ephemeral `X25519` key agreement stretched via `HKDF-SHA256` (`hussh/puppy-envelope/aes256gcm/v1`).
- **Session-Bound Canonical AAD & Deterministic Monotonic Nonces:** Every frame authenticates `{v, ownerId, deviceId, sessionId, epoch, seq, dir, innerType}` as canonical AAD with deterministic `dir || 0x000000 || seq` nonces. Replayed or out-of-order frames fail closed (`RELAY_REPLAY_DETECTED`).
- **Strict One-Way Request Authority:** Only the phone role (`p2d`) may originate `inference.request` frames. Any `inference.request` emitted by the computer role (`d2p`) is rejected immediately (`RELAY_DIRECTION_VIOLATION`).
