# PCHP Information Door, gVisor Private Pod Custody, and Sealed Puppy Relay

[Documentation Hub](README.md) · [Previous: Memory & Unified Blobs](memory-and-blobs.md) · [Next: Evaluation Harness & Tracks](harness-and-tracks.md)

**Status:** `Live` · **Intent:** Explanation + Reference

**PCHP** (*Personal Consent Handshake Protocol*, `pchp/2026-07-12 v0.1.0`) is **"SSH for humans"**: the single channel-agnostic consent authority sitting between an owner's encrypted Memory Core and every external counterparty.

Whether an outside party knocks through an email thread, a peer personal agent request, or a web verifier, the core enforces the exact same cryptographic handshake, scoped disclosure, reserved PKM branch fencing, and tamper-evident receipt chain.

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

## 2. Fail-Closed Scopes, Reserved PKM Branches, and Privacy Guarantees

1. **Unregistered Scopes Fail Closed to Tier 4:** Any requested scope absent from the explicit scope registry automatically resolves to Tier 4 (`CONSENT_REQUIRED`, never auto-disclosed).
2. **Non-Externalizable Local-Only Domains:** Sensitive domains (`one_todos`, `secrets`, `wallet`, `identity`, `kyc`, `kyc_connector`, `kyc_workflow`, `financial`, `consent`, `one_memory`, `one_wiki`, `one_living_sources`, `source_library`, `runtime_secrets`, `device_intent`) are blocked at the scope boundary so sensitive trees remain strictly on-device.
3. **Reserved PKM Branch Ownership (`ReservedBranchRegistry`, `v1`):** Feature-owned PKM branches (including `identity._private_agent_preferences` owned by `one_agent_display_name`, `wallet.*` owned by explicit wallet writers including `messages_wallet_add` and `messages_wallet_allow_sharing`, `wallet.artwork`, `financial.*` excluding `agent_memory`, `secrets.*`, `runtime_secrets.*`, `source_library.*`, and `one_wiki.*`) are enforced fail-closed (`PKM_RESERVED_BRANCH_WRITER_FORBIDDEN` for unauthorized or `memory_agent` writers; `PKM_WRITER_UNKNOWN` for uncatalogued writers). The catalog can suggest an eligible sibling. The host must authorize any new target separately.
4. **Pairwise Subject Pseudonyms:** Each counterparty receives a distinct length-prefixed HMAC pseudonym (`pairwise_subject_ref`) derived from `(<len>:<requester_id>:<owner_id>)`, preventing two external services from correlating the same person across separate grants.
5. **Idempotent retries.** The Door checks the live grant and requested scopes on every read. An unchanged request with the same thread, eligible sources, revisions and idempotency key reuses its sealed response without a duplicate receipt. A changed view requires a fresh request key after authorization.

## 3. gVisor Private Pod Custody and Prefix-Scoped Storage

The following placement policies belong to the host. The standalone library implements local storage and paired frame checks. It cannot establish isolation, routing or key handling on a deployed host. A relay refusal carries code `1008`. The transport owner must close the connection and verify the close on the wire.

| Placement Tier | Runtime Isolation & Storage Boundary | Honest Custody Disclosure |
| :--- | :--- | :--- |
| **Owner Vault (Local Core / PKM)** | The host supplies or protects the 32-byte master key. Default custody is ephemeral. | Only claim exclusive owner control when the host and all backups preserve that boundary. |
| **gVisor Private Pods (`hussh` Private Sandbox)** | Single-use `gVisor`-isolated container per owner (not a microVM), zero mounted service-account tokens, prefix-scoped encrypted object storage, out-of-sandbox default-deny egress proxy | `hussh` operates this managed environment and wraps the pod key under managed custody; never describe the managed control plane as zero-knowledge |
| **Bring Your Own Cloud (BYOC)** | Dedicated pod and prefix-scoped object storage inside the owner's own cloud account | Information and keys stay in the owner's cloud account under owner-revocable setup and update access |
| **Local Computer (`Puppy`)** | Outbound sealed WebSocket relay from the owner's computer to the owner's pod, calling only a loopback local model | Zero silent cloud fallback; device frames are sealed end-to-end against the pod's active incarnation epoch |

Migration requires separate evidence for source freeze, recipient key ownership, sealed transfer, destination verification, routing cutover and recovery. This library does not orchestrate migration. A new keyring export does not invalidate an archived keyring.

## 4. Track B: Sealed Puppy Relay (Phone or Private Pod to Trusted Computer)

When a smartphone or **gVisor Private Pod** keeps consent gating locally but offloads heavier inference to a resident open-weight model running on the owner's paired personal computer (for example **LM Studio** on `127.0.0.1:1234`), traffic crosses `PuppyRelayEndpoint` with **zero cloud vendor calls**:

```mermaid
sequenceDiagram
  accTitle: Track B Sealed Puppy Relay phone-or-pod-to-computer X25519 inference sequence
  accDescr: The owner smartphone or gVisor Private Pod establishes an X25519 plus HKDF-SHA256 session key with the owner trusted computer, seals an inference.request frame with canonical session AAD and monotonic nonces, executes local LM Studio inference, and returns sealed inference.delta, inference.result and inference.done frames while refusing any device-originated inference.request with close code 1008.

  participant Pod as Phone / Private Pod (p2d)
  participant Relay as Puppy Relay (X25519 · Epoch)
  participant Dev as Trusted Computer (d2p)

  Pod->>Dev: X25519 + HKDF session key and incarnation epoch
  Pod->>Relay: inference.request (seq=1)
  Relay->>Dev: open_frame -> verify AAD + epoch -> local LM Studio
  Dev->>Relay: inference.delta (seq=1)
  Dev->>Relay: inference.result (seq=2)
  Dev->>Relay: inference.done (seq=3)
  Relay->>Pod: open_frame verifies AAD and epoch for each reply
  Dev--xPod: Any device inference.request -> hard close 1008
```

### Select the frame profile

For the Private Pod and Hermes, construct `PuppyRelayEndpoint` with `profile="pod-hermes"` on the core side. Select the profile locally before exchanging frames. It adds no wire field. After the plain `relay.ready` handshake, both sealing and opening enforce this table.

| Direction | Sealed inner types |
| :--- | :--- |
| Pod to device (`p2d`) | `inference.request`, `inference.cancel` |
| Device to Pod (`d2p`) | `inference.delta`, `inference.result`, `inference.done`, `inference.error`, `relay.heartbeat`, `relay.status`, `model.catalog` |

Each direction starts at 1 and advances by exactly one per accepted frame, including control traffic. A refusal leaves counters unchanged. The host handles request correlation by `requestId`, payload validation, stream completion and socket closure. The default `local` profile keeps the standalone agent loop's `inference.response` and local probes. The Pod/Hermes profile rejects these without translation or fallback.

### Wire-Level Security Properties

- **Session key:** The Pod uses its identity key and a fresh device ephemeral key. Local pairing uses two ephemeral keys. Both derive the frame key via `X25519` and `HKDF-SHA256` (`hussh/puppy-envelope/aes256gcm/v1`).
- Canonical AAD binds `v, hushhId, deviceId, sessionId, epoch, seq, dir, innerType` as sorted compact UTF-8 JSON. A peer rebuilds private bindings locally. A foreign binding or stale incarnation fails authentication with code 1008. Advance the epoch without resetting counters under the same key. Each direction accepts only the next positive sequence below 2^63.
- **Hard `1008` Device-Role Refusal on `inference.request`:** Only the requester role (`phone` / `pod`, direction `p2d`) may originate `inference.request` frames. A trusted computer/device (`computer` / `device`, direction `d2p`) answers and never asks: any `inference.request` emitted or injected by the device role fails closed immediately with `RELAY_DIRECTION_VIOLATION`, WebSocket close code **`1008`** (`WS_CLOSE_POLICY_VIOLATION`), and reason `"a device answers, it does not ask"`.
- The flat v1 wire object contains only `type=sealed`, `v`, `dir`, `seq`, `innerType` and base64 `ciphertext`. The authenticated body contains matching `type`. The Python API returns it separately. Upgrade peers together on a fresh session. Nested `aad`, `ownerId` and mixed profiles are rejected.
- The host calls `valid_capabilities` at hello. Absence yields `None`, a list yields filtered names (possibly empty), and invalid containers raise a policy error (1008). Schedule `check_device_silence()` while idle. A requester raises 1001 after 180 seconds without an authenticated device frame. The transport owns the actual close.
