# Dice52-PQ Ratchet Protocol Specification

### Version 2 (Draft)

## Status of This Memo

⚠️ **EXPERIMENTAL** — This document specifies the Dice52-PQ secure messaging protocol as an **experimental research protocol**. It has not been formally analyzed, independently audited, or submitted to any standards body.

This specification is written in RFC style for review, analysis, and implementation consistency. It is **NOT** an IETF standard, Internet-Draft, or recommendation.

**Implementers and researchers are encouraged to:**
- Provide critical feedback
- Identify weaknesses in the design
- Suggest improvements or alternatives
- NOT deploy this in production systems

---

## 1. Introduction

Dice52-PQ is a **post-quantum authenticated ratcheting secure messaging protocol** designed to provide:

* Confidentiality
* Mutual authentication
* Forward secrecy
* Post-compromise security
* Resistance to quantum adversaries
* Deterministic but hidden key ordering

Dice52-PQ combines:

* **Hybrid KEM** using **ML-KEM-768 (Kyber)** + **X25519** for key establishment and ratcheting
* **ML-DSA-65 (Dilithium mode3)** for authentication
* **HKDF-SHA-256** for key derivation
* **ChaCha20-Poly1305** for authenticated encryption
* An optional **pre-shared key (PSK)** that seeds the ordering key

The hybrid KEM construction ensures that the shared secret remains secure provided **at least one** of the component KEMs remains secure (Kyber for post-quantum resistance, X25519 for classical security).

Dice52-PQ is inspired by modern double-ratchet designs but introduces an **Ordering Key (`Ko`)**, which deterministically and secretly influences all key derivations. `Ko` is the HKDF salt of every derivation after the handshake. It is also the slot through which secrets that do not depend on the KEM enter the key schedule: a pre-shared key, a secret exported from an earlier session, and the commit-reveal contributions of both parties.

Dice52-PQ provides **computational security**, not information-theoretic (one-time-pad) security.

---

## 1.1 Scope and Non-Goals

### 1.1.1 What Dice52-PQ Is

Dice52-PQ is a **focused experiment** exploring:

* Post-quantum authenticated ratcheting using ML-KEM and ML-DSA
* The Ko (ordering key) concept for deterministic hidden key derivation
* A source of secrecy that does not depend on the KEM: a pre-shared key that seeds Ko
* Contribution fairness through commit-reveal enhancement of Ko
* Defense-in-depth against single-point cryptographic failures

### 1.1.2 What Dice52-PQ Is NOT

| Non-Goal | Rationale |
|----------|-----------|
| VPN or tunnel protocol | Dice52-PQ operates at the session layer; it does not handle IP routing, NAT traversal, or network-layer concerns. Use WireGuard, IPsec, or similar for those needs. |
| TLS replacement | TLS provides a complete, audited, standardized ecosystem. Dice52-PQ is a single cryptographic building block. |
| Signal Protocol replacement | Signal has formal proofs, extensive audits, and billions of users. Dice52-PQ is unproven. |
| Production-ready solution | No independent audit, no formal verification, no deployment experience. |
| Complete messaging system | Dice52-PQ provides key agreement and ratcheting only—not user identity, group messaging, metadata protection, or transport. |

### 1.1.3 Relationship to Existing Protocols

| Protocol | Relationship |
|----------|--------------|
| WireGuard | Dice52-PQ could theoretically operate as an inner ratchet layer within a WireGuard tunnel, but does NOT replace it. |
| Noise Framework | Dice52-PQ is **not** a Noise pattern. Future work may formalize a mapping to Noise-like semantics. |
| Signal Protocol | Dice52-PQ borrows conceptually from double-ratchet designs but introduces different primitives and the Ko concept. |
| MLS | Dice52-PQ is pairwise only; it does not address group key agreement. |

### 1.1.4 Security Caveats

This specification has NOT undergone:

* Formal symbolic analysis (e.g., ProVerif, Tamarin)
* Computational security proofs
* Independent cryptographic audit
* Side-channel analysis

Implementations MUST be considered experimental and SHOULD NOT be used where security failures could cause harm.

---

## 2. Notation and Conventions

The key words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** are to be interpreted as described in RFC 2119.

| Symbol          | Meaning                         |
| --------------- | ------------------------------- |
| `HKDF()`        | HKDF using SHA-256              |
| `AEAD()`        | Authenticated encryption        |
| `Encapsulate()` | ML-KEM encapsulation            |
| `Decapsulate()` | ML-KEM decapsulation            |
| `X25519()`      | X25519 Diffie-Hellman function  |
| `SS_hybrid`     | Combined hybrid shared secret   |
| `SS_pq`         | Post-quantum (Kyber) shared secret |
| `SS_ecdh`       | Classical (X25519) shared secret   |
| `KC`            | Hybrid KEM context hash (Section 3.1) |
| `TH`            | Handshake transcript hash (Section 6.4) |
| `IK_i`, `IK_r`  | Identity public keys of the initiator and the responder |
| `PSK`           | Optional 32-byte pre-shared key (Section 7) |

All byte concatenations are literal.

`HKDF(IKM, info)` uses no salt. `HKDF(IKM = X, salt = S, info = I)` uses `S` as the HKDF salt.

`SessionID` is encoded as 4 bytes, and epochs and message numbers as 8 bytes, all big-endian. Public keys and ciphertexts are hashed and signed in their standard byte encodings, which have fixed lengths.

---

## 3. Cryptographic Primitives

### 3.1 Hybrid Key Encapsulation

Dice52-PQ employs a **hybrid KEM** construction combining classical and post-quantum algorithms:

| Component | Algorithm | Purpose |
| --------- | --------- | ------- |
| Post-Quantum KEM | ML-KEM-768 (Kyber) | Quantum-resistant key agreement |
| Classical ECDH   | X25519             | Battle-tested classical security |

The hybrid shared secret is computed as:

```
KC        = SHA-256("Dice52-KEM-Context" || KEMPub_r || ECDHPub_r || CT_pq || ECDHPub_e)
SS_hybrid = HKDF(SS_pq || SS_ecdh, "Dice52-Hybrid-SS" || KC)
```

Where `KEMPub_r` and `ECDHPub_r` are the recipient's Kyber and X25519 public keys, `CT_pq` is the Kyber ciphertext and `ECDHPub_e` is the sender's ephemeral X25519 public key.

This construction ensures that:
* The shared secret is secure if **either** Kyber **or** X25519 remains unbroken
* Even if a quantum computer breaks X25519, the Kyber component protects the secret
* Even if Kyber is broken (e.g., lattice attacks advance), X25519 protects the secret
* The shared secret is bound to the exact keys and ciphertexts it was established over, so a secret from one exchange cannot be carried into another. This follows the reviewed hybrid constructions (X-Wing, KEM combiners).

### 3.2 Digital Signatures

| Purpose            | Algorithm                   |
| ------------------ | --------------------------- |
| Digital Signatures | ML-DSA-65 (Dilithium mode3) |

### 3.3 Symmetric

| Purpose        | Algorithm         |
| -------------- | ----------------- |
| Key Derivation | HKDF-SHA-256      |
| Encryption     | ChaCha20-Poly1305 |
| Hash           | SHA-256           |

### 3.4 Hybrid KEM Info Strings

```
"Dice52-Hybrid-SS"
"Dice52-KEM-Context"
```

These strings MUST be used when deriving the hybrid shared secret and its context hash.

---

## 4. Long-Term Identity Keys

Each participant MUST possess:

* A long-term **Dilithium private signing key**
* A corresponding **Dilithium public verification key**

These keys are **out-of-band authenticated** (e.g., PKI, QR code, manual fingerprint verification).

The signature context string `"Dice52-PQ-Signature"`, followed by a purpose label, MUST be prepended to all signed data:

| Purpose                      | Context                           |
| ---------------------------- | --------------------------------- |
| Prekey bundle (Section 4.1)  | `"Dice52-PQ-Signature/prekey"`    |
| Handshake (Section 6.2)      | `"Dice52-PQ-Signature/handshake"` |
| Ratchet (Section 12.2)       | `"Dice52-PQ-Signature/ratchet"`   |

A signature made for one purpose is therefore never valid for another.

### 4.1 Signed Prekeys

The responder publishes a Kyber public key and an X25519 public key (its **prekeys**) for initiators to encapsulate to. The responder MUST sign them with its identity key:

```
PrekeySig = Sign("Dice52-PQ-Signature/prekey" || KEMPub_r || ECDHPub_r)
```

The initiator MUST verify `PrekeySig` under the responder's identity key before it encapsulates, and MUST abort if verification fails. Without this check, an attacker who substitutes its own prekeys receives the handshake secret.

---

## 5. Session State

Each session maintains the following state:

| Name          | Description                        |
| ------------- | ---------------------------------- |
| `RK`          | Root Key                           |
| `Ko`          | Ordering Key                       |
| `CKs`         | Sending Chain Key                  |
| `CKr`         | Receiving Chain Key                |
| `Ns`          | Sending message counter            |
| `Nr`          | Receiving message counter          |
| `Epoch`       | Rekey epoch counter                |
| `SessionID`   | Fixed 32-bit session identifier    |
| `KEMPub`      | Kyber public key                   |
| `KEMPriv`     | Kyber private key                  |
| `ECDHPub`     | X25519 public key                  |
| `ECDHPriv`    | X25519 private key                 |
| `PeerKEMPub`  | Peer's Kyber public key            |
| `PeerECDHPub` | Peer's X25519 public key           |
| `Role`        | Initiator or responder, fixed at the handshake |

All cryptographic secrets MUST be erased as soon as they are no longer needed.

---

## 6. Authenticated Initial Handshake (Hybrid KEM)

### 6.1 Purpose

The initial handshake establishes:

* Mutual authentication
* A handshake secret `SS₀` that combines post-quantum and classical key agreement and is bound to both identities
* Initial values for `RK`, `Ko`, `CKs`, and `CKr`

### 6.2 Handshake Message (Alice → Bob)

Alice holds Bob's identity key `IK_r`, his prekeys `KEMPub_r` and `ECDHPub_r`, and `PrekeySig` (Section 4.1). She performs:

1. Verify `PrekeySig` under `IK_r`. If verification fails, the handshake MUST be aborted.
2. Generate ephemeral X25519 key pair: `(ECDHPriv, ECDHPub)`
3. Kyber encapsulation: `Encapsulate(KEMPub_r)` → `(CT_pq, SS_pq)`
4. X25519 key agreement: `X25519(ECDHPriv, ECDHPub_r)` → `SS_ecdh`
5. Derive the hybrid shared secret `SS_hybrid` (Section 3.1), with `KC` computed over `KEMPub_r`, `ECDHPub_r`, `CT_pq` and `ECDHPub`
6. Compute the transcript hash:
   ```
   TH = SHA-256("Dice52-Transcript" || IK_i || IK_r || KEMPub_r || ECDHPub_r || CT_pq || ECDHPub)
   ```
7. Sign the transcript hash with her Dilithium private key: `Sign("Dice52-PQ-Signature/handshake" || TH)`
8. Derive the handshake secret: `SS₀ = HKDF(SS_hybrid, "Dice52-Handshake-SS" || TH)`

She sends:

```
HandshakeMessage {
    KyberCT       // Post-quantum ciphertext
    ECDHPub       // X25519 ephemeral public key (32 bytes)
    DilithiumSig  // Signature over the transcript hash
}
```

### 6.3 Verification and Decapsulation (Bob)

Bob:

1. Computes `TH` from Alice's identity key, his own identity key, his own prekeys, `KyberCT` and `ECDHPub`
2. Verifies the Dilithium signature over `"Dice52-PQ-Signature/handshake" || TH` using Alice's public key
3. Decapsulates Kyber ciphertext: `Decapsulate(CT_pq)` → `SS_pq`
4. X25519 key agreement: `X25519(Bob_ECDHPriv, Alice_ECDHPub)` → `SS_ecdh`
5. Derives `SS_hybrid` (Section 3.1) and the handshake secret: `SS₀ = HKDF(SS_hybrid, "Dice52-Handshake-SS" || TH)`

If signature verification fails, the handshake MUST be aborted.

### 6.4 Authentication Binding (Critical)

The transcript hash covers both identity keys, the responder's prekeys and both handshake values:

```
TH = SHA-256("Dice52-Transcript" || IK_i || IK_r || KEMPub_r || ECDHPub_r || CT_pq || ECDHPub_i)
```

It is used twice: the initiator signs it, and both parties mix it into `SS₀`.

This prevents:
* **Mix-and-match attacks**: Attacker cannot substitute one component for another
* **Algorithm substitution attacks**: Both key agreements are cryptographically bound
* **Downgrade attacks**: Removing the X25519 component would invalidate the signature
* **Unknown key-share attacks**: An attacker who strips the initiator's signature and signs the same handshake values with its own key makes the responder compute a different `TH`, and so a different `SS₀`. The responder never shares a key with one party while attributing it to another.
* **Prekey substitution**: The prekeys are signed by the responder (Section 4.1) and are part of `TH`

The responder is authenticated implicitly: only the holder of the private keys for the signed prekeys can derive `SS₀`. The Ko Enhancement Phase (Section 7.1) confirms this before any application message is sent, because its messages only decrypt under keys derived from `SS₀`.

---

## 7. Root Key and Ordering Key Derivation

Both parties compute:

```
RK = HKDF(SS₀, "Dice52-RK")
Ko = HKDF(IKM = RK, salt = PSK, info = "Dice52-Ko")
```

`PSK` is an optional 32-byte **pre-shared key**. If no PSK is configured the salt is omitted, which RFC 5869 defines as 32 zero bytes; an all-zero PSK and no PSK are therefore the same. A PSK of any other length MUST be rejected.

This `Ko` is the base ordering key derived from the handshake. It MUST be enhanced
via the Ko Enhancement Phase (Section 7.1) before session use.

**Key schedule rule.** After the handshake, `Ko` is the HKDF salt of every derivation: chain keys (Section 8), message keys (Section 9), the ratchet (Section 12.5), the commit-reveal keys (Section 7.1) and the resumption secret (Section 7.3). The secret being ratcheted is the input keying material, and `info` carries public context only. HKDF-Extract is HMAC keyed by the salt, so each output is pseudorandom if **either** the input keying material **or** `Ko` is secret. `RK` alone never keys anything.

**What the PSK provides.** With a secret PSK, `Ko` stays secret even from an adversary who recovers `SS₀`, for example by breaking both Kyber and X25519 on a recorded handshake. Every key that protects data is derived under `Ko`, so the session stays confidential. The PSK is symmetric, so this protection rests on no public-key hardness assumption.

The PSK:

* MUST be 32 bytes from a cryptographically secure random number generator
* MUST reach both parties over a channel that does not depend on the hybrid KEM: out of band at pairing, by provisioning, or as the resumption secret of an earlier session (Section 7.3)
* MUST be kept secret, and MUST be erased once `Ko` is derived unless it is still needed for other sessions

Without a PSK, `Ko` is a function of `SS₀` and offers no secrecy beyond the hybrid KEM.

### 7.1 Ko Enhancement Phase (Commit-Reveal)

The Ko Enhancement Phase mixes fresh randomness from both parties into the ordering
key. This phase MUST complete before any messages are sent.

#### 7.1.1 Purpose

* Ensures neither party can unilaterally choose or bias the ordering key
* Adds fresh randomness from both parties to `Ko`
* Confirms that both parties derived the same `RK` and `Ko`, because the messages only decrypt under keys derived from them

The enhancement does not by itself protect `Ko` against a break of the KEM. The contributions travel under keys derived from `RK` and `Ko`, so an adversary who can compute those keys from a recorded handshake can decrypt both contributions. They are confidential exactly when `Ko` is, which is what the PSK provides (Section 7).

#### 7.1.2 Commit Phase

Each party has a role byte: `0x01` for the initiator of the handshake, `0x02` for the responder.

Both parties simultaneously:

1. Generate local entropy: `R_local = random(32 bytes)`
2. Compute commitment: `Commit = SHA-256("Dice52-Ko-Commit" || role || SessionID || Epoch || R_local)`
3. Derive one temporary key per direction:
   ```
   TK_role = HKDF(IKM = RK, salt = Ko, info = "Dice52-Ko-CommitKey" || role || Epoch)
   ```
4. Exchange commits, each encrypted with the sender's own temporary key:
   ```
   CommitMessage = AEAD_Encrypt(TK_role, nonce=0, Commit, AD="ko-commit")
   ```

A party encrypts with the key of its own role and decrypts with the key of the peer's role. The two parties therefore never encrypt under the same key and nonce, and a message reflected back to its sender fails authentication.

A party MUST NOT start a second enhancement while one is in progress: doing so would encrypt a second commit under the same key and nonce.

#### 7.1.3 Reveal Phase

After both commits are received:

1. Exchange reveals: `RevealMessage = AEAD_Encrypt(TK_role, nonce=1, R_local, AD="ko-reveal")`
2. Verify peer's reveal matches their commit:
   ```
   Expected = SHA-256("Dice52-Ko-Commit" || role_peer || SessionID || Epoch || R_peer)
   if Expected != Commit_peer: ABORT
   ```

#### 7.1.4 Ko Finalization

Both parties compute enhanced Ko:

```
Ko = HKDF(IKM = R_initiator || R_responder, salt = Ko, info = "Dice52-Ko-Enhanced")
```

Where:
* `R_initiator` is the initiator's (Alice's) entropy
* `R_responder` is the responder's (Bob's) entropy
* Order is fixed regardless of which party computes
* The salt is the `Ko` held before the enhancement

The enhanced `Ko` MUST remain secret and MUST NOT be transmitted.

### 7.2 Paranoid Mode (Optional)

Paranoid mode provides additional security guarantees through:
* Periodic Ko re-enhancement using commit-reveal
* Reduced epoch message limits

#### 7.2.1 Configuration

Paranoid mode is configured with the following parameters:

| Parameter | Description | Default |
| --------- | ----------- | ------- |
| `enabled` | Whether paranoid mode is active | false |
| `ko_reenhance_interval` | Epochs between Ko re-enhancement (0 = never) | 10 |
| `max_messages_per_epoch` | Override for the 33-message limit (1-33) | 16 |

#### 7.2.2 Ko Re-enhancement

When paranoid mode is enabled with `ko_reenhance_interval > 0`:

1. After each ratchet, check if `(current_epoch - last_ko_enhanced_epoch) >= ko_reenhance_interval`
2. If true, flag the session for Ko re-enhancement
3. Before sending new messages, both parties MUST complete a new commit-reveal:

```
TK_role = HKDF(IKM = RK, salt = Ko, info = "Dice52-Ko-CommitKey" || role || Epoch)
ReenhanceCommit = AEAD_Encrypt(TK_role, nonce=0, Commit, AD="ko-reenhance-commit")
ReenhanceReveal = AEAD_Encrypt(TK_role, nonce=1, R_local, AD="ko-reenhance-reveal")
Ko = HKDF(IKM = R_initiator || R_responder, salt = Ko, info = "Dice52-Ko-Enhanced")
```

`RK`, `Ko` and `Epoch` are the values after the ratchet, and `Commit` is computed as in Section 7.1.2. `RK` and `Ko` chain every earlier secret of the session, so the temporary keys do not depend on the latest ratchet secret alone.

#### 7.2.3 Reduced Epoch Limits

When `max_messages_per_epoch` is configured:
* The epoch message limit is reduced from 33 to the configured value
* This increases ratchet frequency, improving forward secrecy granularity
* Value MUST be between 1 and 33 inclusive

#### 7.2.4 Security Considerations

Paranoid mode provides:
* **Faster key rotation**: More frequent ratchets limit exposure from any single key
* **Repeated contribution**: Fresh randomness from both parties is mixed into Ko throughout the session lifetime, and neither party can choose it alone
* **Weak RNG during a ratchet**: The new `RK` and `Ko` are derived under the previous `Ko` (Section 12.5), so a ratchet performed with a weak RNG does not expose the session to an adversary who does not already hold the previous state. This protection comes from the key chain, not from the commit-reveal.

Trade-offs:
* **Latency**: 2 additional round-trips per Ko re-enhancement
* **Complexity**: More protocol state to manage

### 7.3 Resumption PSK

A session can export a secret for use as the PSK of a later session between the same two parties:

```
PSK_next = HKDF(IKM = RK, salt = Ko, info = "Dice52-Resumption-PSK")
```

Both parties MUST export at the same point of the session (same epoch, same Ko enhancement state) to obtain the same value.

Used as the PSK of the next session, it carries the secrets of the earlier session forward. An adversary then has to have recorded, and be able to break, every handshake and ratchet since a PSK was last provisioned out of band in order to compute the keys of the new session.

* The exported value MUST be stored with the same care as a long-term private key and erased once the next session is established
* A resumption PSK does not replace an out-of-band PSK. If the first session ran without a PSK, an adversary who recorded it and can break the hybrid KEM learns the whole chain.

---

## 8. Chain Key Initialization

```
CKs = HKDF(IKM = RK, salt = Ko, info = "Dice52-CKs")
CKr = HKDF(IKM = RK, salt = Ko, info = "Dice52-CKr")
Ns  = 0
Nr  = 0
Epoch = 0
```

The initiator sends on `CKs` and receives on `CKr`. The responder uses them the other way round.

At the handshake the chain keys are initialized from `RK` and the base `Ko` of Section 7. The enhanced `Ko` enters every message key through Section 9.

---

## 9. Message Key Derivation

For message number `n` and direction `dir`:

```
CK_next || MK = HKDF(
    IKM = CK,
    salt = Ko,
    info = "Dice52-MK" || dir || n
)
```

`dir` is one byte and `n` is 8 bytes, big-endian.

* `MK` MUST be used exactly once
* `CK` MUST be replaced by `CK_next`
* `MK` MUST be erased after use

---

## 10. Message Encryption

### 10.1 Associated Data

The AEAD associated data MUST include:

* Protocol version
* Epoch number
* Message number
* Direction

### 10.2 Nonce Construction

Nonce is 96 bits:

```
nonce = SessionID || Epoch || MessageCounter
```

### 10.3 Encryption

```
ciphertext = AEAD_Encrypt(
    key = MK,
    nonce,
    plaintext,
    AD
)
```

---

## 11. Message Decryption

Upon receipt:

1. Verify epoch equality
2. Reject replayed message numbers
3. Derive `MK` using `CKr`
4. Decrypt using AEAD
5. On failure, discard message

---

## 12. Hybrid Post-Quantum Ratchet

### 12.1 Purpose

The ratchet provides:

* Forward secrecy
* Post-compromise security
* Hybrid security (quantum + classical)

### 12.2 Ratchet Initiation (Signed)

Initiator:

1. Generates new Kyber key pair: `(KEMPub, KEMPriv)`
2. Generates new X25519 key pair: `(ECDHPub, ECDHPriv)`
3. Signs both public keys, bound to the session and the current epoch: `Sign("Dice52-PQ-Signature/ratchet" || SessionID || Epoch || KEMPub || ECDHPub)`
4. Sends:

```
RatchetMessage {
    KyberPublicKey    // New Kyber public key
    ECDHPublicKey     // New X25519 public key (32 bytes)
    DilithiumSignature
}
```

`Epoch` is the epoch before the ratchet. A signed ratchet message is therefore valid for one session and one epoch only, and cannot be replayed later.

### 12.3 Ratchet Response

Responder:

1. Verifies signature over `"Dice52-PQ-Signature/ratchet" || SessionID || Epoch || KyberPublicKey || ECDHPublicKey`, using its own session ID and epoch
2. Generates ephemeral X25519 key pair for response: `(ECDHPub_resp, ECDHPriv_resp)`
3. Kyber encapsulation: `Encapsulate(KyberPublicKey)` → `(CT_pq, SS_pq)`
4. X25519 key agreement: `X25519(ECDHPriv_resp, ECDHPublicKey)` → `SS_ecdh`
5. Derive hybrid shared secret `SSᵣ` (Section 3.1), with `KC` computed over the initiator's new public keys, `CT_pq` and the responder's ephemeral X25519 public key
6. Updates keys
7. Sends:

```
RatchetResponse {
    KyberCT           // Kyber ciphertext
    ECDHPublicKey     // Responder's X25519 public key (32 bytes)
}
```

### 12.4 Ratchet Finalization

Initiator:

1. Decapsulates Kyber ciphertext: `Decapsulate(CT_pq)` → `SS_pq`
2. X25519 key agreement: `X25519(ECDHPriv, Responder_ECDHPub)` → `SS_ecdh`
3. Derive hybrid shared secret `SSᵣ` (Section 3.1), with the same `KC`
4. Updates keys

### 12.5 Ratchet Key Update

Both sides compute:

```
RK' = HKDF(IKM = RK || SSᵣ, salt = Ko, info = "Dice52-RK-Ratchet")
Ko' = HKDF(IKM = RK', salt = Ko, info = "Dice52-Ko")
CKs, CKr = reinitialized from RK' and Ko' (Section 8)
Epoch++
Ns = 0
Nr = 0
```

Both derivations are keyed by the previous `Ko`. Entropy that entered through `Ko` (the PSK and the commit-reveal contributions) therefore carries into every later `RK` and `Ko`, and `Ko'` is not a function of `RK'` alone.

The party that initiated the ratchet sends on `CKs` and receives on `CKr`.

Note: `SSᵣ` is the hybrid shared secret combining both Kyber and X25519.

---

## 13. Epoch and the 33-Message Rule

Each epoch MUST allow **at most 33 messages**.

When exhausted:

* A ratchet or new handshake MUST occur
* Continued use without rekeying is forbidden

This limit bounds cryptanalytic exposure.

---

## 14. Replay Protection

* Message numbers MUST be monotonically increasing
* Messages with lower counters MUST be rejected
* Epoch mismatches MUST be rejected

---

## 15. Security Properties

Dice52-PQ provides:

| Property                       | Status |
| ------------------------------ | ------ |
| Confidentiality                | Yes    |
| Authentication                 | Yes    |
| Forward Secrecy                | Yes    |
| Post-Compromise Security       | Yes    |
| Quantum Resistance             | Yes (Kyber component)   |
| Classical Security             | Yes (X25519 component)  |
| Hybrid Security                | Yes (secure unless both broken) |
| Identity Binding               | Yes (no unknown key-share) |
| Secrecy if the Hybrid KEM is Broken | Only with a pre-shared key (Section 7) |
| Information-Theoretic Security | No     |

### 15.1 Hybrid KEM Security

The hybrid KEM construction provides security under the following assumptions:

* **If X25519 is broken** (e.g., by a quantum computer): Kyber protects the shared secret
* **If Kyber is broken** (e.g., lattice attacks advance): X25519 protects the shared secret
* **Both must be broken** to compromise the shared secret

This follows the standard robust combiner approach, with the public values of the exchange bound into the derivation:
```
SS = KDF(SS₁ || SS₂, context = H(public keys || ciphertexts))
```

Where `SS₁` and `SS₂` are independent shared secrets from different KEMs.

The X25519 component adds nothing against an adversary able to break elliptic-curve discrete logarithms. Against that adversary the hybrid is as strong as Kyber alone, and protection that does not rest on Kyber comes from the pre-shared key (Section 7).

---

## 16. Limitations

* Without a pre-shared key, confidentiality depends on the hybrid KEM assumptions (ML-KEM + X25519) alone
* Authentication depends on ML-DSA
* The protocol does not specify how a pre-shared key is distributed or stored
* Hybrid KEM increases message sizes (additional 32-byte X25519 public key per handshake/ratchet)
* No deniability guarantees
* Implementations MUST use constant-time cryptography

## 16.1 Ko Enhancement Security Considerations

The Ko Enhancement Phase (Section 7.1) provides:

* **Contribution fairness**: Neither party can unilaterally bias Ko due to commit-reveal
* **Fresh randomness**: Ko incorporates randomness from both parties beyond the KEM encapsulation
* **Key confirmation**: The exchange only completes if both parties hold the same `RK` and `Ko`

It does not provide secrecy against a break of the KEM on its own (Section 7.1.1). That property requires a pre-shared key (Section 7).

Implementations MUST:
* Use cryptographically secure random number generators for entropy
* Complete the enhancement phase before sending any application messages
* Abort the session if commit verification fails
* Use constant-time comparison for commit verification
* Use a separate temporary key for each direction and never encrypt two different messages under the same key and nonce
* Refuse to start an enhancement while another is in progress

---

## 17. References

* NIST FIPS 203 — ML-KEM
* NIST FIPS 204 — ML-DSA
* RFC 5869 — HKDF
* RFC 7748 — Elliptic Curves for Security (X25519)
* RFC 8439 — ChaCha20-Poly1305
* RFC 8784 — Mixing Preshared Keys in the Internet Key Exchange Protocol Version 2 (IKEv2) for Post-quantum Security
* Goldwasser, S. and Micali, S. (1982) — "Probabilistic Encryption & How To Play Mental Poker Keeping Secret All Partial Information," Proceedings of the 14th Annual ACM Symposium on Theory of Computing (STOC '82)
* Connolly, D., Schwabe, P., and Westerbaan, B. — "X-Wing: General-Purpose Hybrid Post-Quantum KEM" — draft-connolly-cfrg-xwing-kem
* Giacon, F., Heuer, F., and Poettering, B. (2018) — "KEM Combiners" — PKC 2018
* Bindel, N., et al. (2019) — "Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange" — IACR ePrint 2018/024

---

## 18. Conclusion

Dice52-PQ is an **experimental** post-quantum ratcheting protocol that explores entropy-robust key derivation through the Ko (ordering key) concept. It employs a **hybrid KEM construction** combining ML-KEM-768 (Kyber) with X25519 to provide both quantum resistance and classical security.

The hybrid KEM ensures that the shared secret remains secure provided at least one of the component KEMs remains secure. This follows the industry-standard approach used in TLS 1.3 hybrid modes, Signal PQ experiments, and OpenSSH PQ mode.

The ordering key `Ko` is the salt of every derivation after the handshake. Seeded with a pre-shared key, it keeps the session secret even if the hybrid KEM is broken (Section 7). The Ko Enhancement Phase (Section 7.1) adds contribution fairness and key confirmation on top.

### 18.1 Future Work

For Dice52-PQ to mature beyond experimental status, the following would be required:

* Formal symbolic analysis (ProVerif, Tamarin) to verify security properties
* Computational security proofs under standard assumptions
* Independent cryptographic audit by qualified reviewers
* Side-channel analysis and implementation hardening
* Community review and feedback from CFRG or equivalent

### 18.2 Call for Review

The authors invite critical feedback on this specification. Weaknesses, alternative designs, and constructive criticism are welcomed. Please avoid deploying this protocol in production systems until it has undergone rigorous independent review.

---

## Appendix A. Test Vectors

These known-answer vectors cover the key schedule. Every client implementation checks them.

`fill(b, n)` is `n` bytes of value `b`.

| Input | Value |
| ----- | ----- |
| `ss_pq` | `fill(0x01, 32)` |
| `ss_ecdh` | `fill(0x02, 32)` |
| `kem_pub` (recipient) | `fill(0x03, 1184)` |
| `ecdh_pub_r` (recipient) | `fill(0x04, 32)` |
| `kyber_ct` | `fill(0x05, 1088)` |
| `ecdh_pub_i` (sender) | `fill(0x06, 32)` |
| `id_i` (initiator identity key) | `fill(0x07, 1952)` |
| `id_r` (responder identity key) | `fill(0x08, 1952)` |
| `psk` | `fill(0x09, 32)` |
| `r_i`, `r_r` | `fill(0x0a, 32)`, `fill(0x0b, 32)` |
| `ss_ratchet` | `fill(0x0c, 32)` |
| `session_id`, `epoch`, `n`, `dir` | `0x01020304`, `0`, `5`, `0` |

| Output | Derivation | Value (hex) |
| ------ | ---------- | ----------- |
| `kem_context` | Section 3.1 | `ebf6908a757a552d616be2e7a33dd685e37d347bc733b73c45c3b893943a854e` |
| `ss_hybrid` | Section 3.1 | `2f91202633235a49ca23eb2573ddd53daaf53cab6e619d5a7696841a2466d5ad` |
| `transcript_hash` | Section 6.4 | `7d2375c84fe7e2dc16e72cc3bd2e8700ea54068fad44f93644c0cfecd6cb5a62` |
| `ss0` | Section 6.2 | `8637c9c8e62e38ae3a5921ed7531c0d6d636dd3adb34ee6e3185874f2dd595e5` |
| `rk` | Section 7 | `9d9ba28038cf316f43d98b1e1ca2efb2deb92f154dd6fc96b5470a7155070280` |
| `ko` without a PSK | Section 7 | `33b2a45433f617f8d5756bef80236d75093e00ec5c9dd944b3d94e1ef197595f` |
| `ko` with `psk` | Section 7 | `c97ef8b6197ef667e239417b0591f60f2629d866ef361d5d65a0c5fc7121a5ca` |
| `cks` (from `rk`, `ko` with `psk`) | Section 8 | `3661a6af9baac21464ce846fb4fedd5e4fe04418abd7c06fbafa1eab00793463` |
| `ckr` | Section 8 | `ce07c169720a0c584383b734aaadb85822a11ed0dcf8b6d85c0227c5a16d0207` |
| `ck_next` (from `cks`, `n`, `dir`) | Section 9 | `a26e208c3ac69bcfa62e610e7e3a9756e2b0a2b6490106cdb4a1d9e603097db9` |
| `mk` | Section 9 | `7aac00baba8867704cd1194c941b55d98541d0ff824a73b7c2c100b82e242ff0` |
| `tk` of the initiator | Section 7.1.2 | `986117955a708048077101dfe7cc9b6707c532cdea7b287315455ac13b29eaad` |
| `tk` of the responder | Section 7.1.2 | `5b81cd6939f44d6a578287b513cc238985bd7211e10a28b92eb11bc963ff5c13` |
| `commit` of the initiator over `r_i` | Section 7.1.2 | `d36f44eb6cf083f091f53c55cf46cb810a1d1784cfd835d8d2de29afa8dae226` |
| `ko_enhanced` | Section 7.1.4 | `4ca992f8c43d2a392bff9a84293ae909f3fd321864d50b27e496f53574fa173f` |
| `rk_ratchet` (from `rk`, `ss_ratchet`, `ko_enhanced`) | Section 12.5 | `6bfdccd72f835148db1f721d3aa7d956138de0df4d66cef82c99150bd0209f48` |
| `ko_ratchet` | Section 12.5 | `0c6f74f915634c9ba40146f9a2a7f9feaefa55decbece2c89d5c5d0337555a1b` |
| `resumption_psk` (from `rk_ratchet`, `ko_ratchet`) | Section 7.3 | `168daa8f5f91ae0e607919f3dbacc7c2604e85a926a0ce457ac2ef1bf0d315cf` |

---

## Appendix B. Changes from Version 1

Version 2 is not wire-compatible with Version 1.

| Area | Version 1 | Version 2 |
| ---- | --------- | --------- |
| Ordering key | Derived from `RK` alone; passed in `info` | Seeded by an optional PSK; HKDF salt of every derivation (Section 7) |
| Secrecy under a KEM break | None | With a PSK (Section 7) |
| Commit-reveal keys | One key from the KEM secret, shared by both parties, same nonces | One key per direction from `RK` and `Ko` (Section 7.1.2) |
| Commitment | Bound to the session | Bound to role, session and epoch |
| Responder prekeys | Unsigned | Signed by the responder's identity key (Section 4.1) |
| Handshake signature | Over the ciphertext and the ephemeral key only | Over a transcript hash that includes both identities and the prekeys (Section 6.4) |
| Handshake secret | Not bound to identities | Bound to the transcript hash (Section 6.2) |
| Hybrid combiner | Hash of the two shared secrets only | Also binds the public keys and ciphertexts of the exchange (Section 3.1) |
| Ratchet signature | Over the new public keys | Also over the session ID and epoch (Section 12.2) |
| `Ko` after a ratchet | `HKDF(RK')` | `HKDF(RK', salt = Ko)` (Section 12.5) |
| Session resumption | None | Exported resumption PSK (Section 7.3) |
