# PCHP Data Door and Sealed Puppy Relay

[Documentation Hub](README.md) · [Repository root](../README.md)

**Status:** `Live` · **Intent:** Explanation + Reference

**PCHP** (*Personal Consent Handshake Protocol*, `pchp/2026-07-12 v0.1.0`) is "SSH for humans": the channel-agnostic consent authority sitting between private memory and the outside world. Whether a counterparty knocks via an email thread, an agent-to-agent (`A2A`) request, or a web verifier, the core executes one uniform PCHP handshake.

## PCHP Handshake Sequence

```mermaid
sequenceDiagram
  participant Req as Counterparty Requester
  participant Door as PchpDataDoor
  participant Store as Encrypted PKM + Wiki
  participant Log as HashChainedTransparencyLog

  Req->>Door: 1. submit_handshake_request(scopes, purpose, ttl)
  Door-->>Req: CONSENT_REQUIRED (unmapped scopes fail closed to Tier 4)
  Door->>Log: 2. Owner approves -> append GRANT receipt
  Door-->>Req: CRT + one-time DAT handle (HFG:<b64url>.<hmac>)
  Req->>Door: 3. read_scoped(HFG: handle, requested_scopes, idempotency_key)
  Door->>Store: Read ONLY approved + eligible scopes
  Door->>Log: Append READ receipt (prev_hash -> sha256 + HMAC)
  Door-->>Req: AES-256-GCM SealedEnvelope (facts, citations, missing_scopes)
  Door->>Log: 4. revoke_grant -> append REVOKE receipt (immediate fail-closed)
```

## Four PCHP Primitives

| Primitive | Role in Core | Enforcement |
| :--- | :--- | :--- |
| **Consent Receipt Token (CRT)** | Owner's signed grant statement | Binds pairwise `owner_subject_ref`, `requester_id`, `approved_scopes`, `purpose`, and `expires_at_ms` |
| **Data Access Token (DAT)** | Revocable `HFG:` capability handle | Plaintext returned once at creation; only SHA-256 fingerprint stored; scope widening and foreign requesters refused |
| **Sealed Envelope** | Ephemeral AES-256-GCM response | Releases only granted, eligible facts with `WikiSourceRef` citations and honest `missing_scopes` reporting |
| **Transparency Log** | Append-only hash-chained ledger | `sha256(prev_hash \|\| "\n" \|\| canonical_payload)` + HMAC signature across every `GRANT`, `READ`, and `REVOKE` |

## Track B: Sealed Puppy Relay (Phone to Trusted Computer)

When a smartphone delegates heavy multi-blob synthesis to the owner's trusted personal computer (running a resident model in **LM Studio**), traffic crosses `PuppyRelayEndpoint` with zero cloud calls:

1. **Ephemeral Key Agreement:** Ephemeral `X25519` exchange derived through `HKDF-SHA256` (`hussh/puppy-envelope/aes256gcm/v1`).
2. **Session-Bound AAD and Monotonic Nonces:** Every frame binds `{v, ownerId, deviceId, sessionId, epoch, seq, dir, innerType}` as canonical AAD with deterministic `dir || 0x000000 || seq` nonces; replayed sequence numbers fail immediately (`RELAY_REPLAY_DETECTED`).
3. **One-Way Request Authority:** Only the phone (`p2d`) may emit `inference.request`; any `inference.request` originating from the computer (`d2p`) is rejected (`RELAY_DIRECTION_VIOLATION`).

## For coding agents

- Pairwise `pairwise_subject_ref` uses length-prefixed HMAC (`<len>:<requester_id>:<owner_id>`) so distinct counterparties cannot correlate an owner across grants.
- Supply `idempotency_key` on `read_scoped` / `answer_pchp_request` so retried requests return the cached `SealedEnvelope` without appending duplicate `READ` receipts.
