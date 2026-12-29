# Dice52-PQ Ratchet Protocol Specification

### Version 3 (Draft)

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

* **Hybrid KEM** using **ML-KEM-768 (FIPS 203)** + **X25519** for key establishment and ratcheting
* A **hybrid signature** using **ML-DSA-65 (FIPS 204)** + **Ed25519** for authentication
* **HKDF-SHA-256** for key derivation
* **ChaCha20-Poly1305** for authenticated encryption
* An optional **pre-shared key (PSK)** that seeds the ordering key

The hybrid KEM construction ensures that the shared secret remains secure provided **at least one** of the component KEMs remains secure (ML-KEM for post-quantum resistance, X25519 for classical security).

The hybrid signature gives authentication the same property. A signature is accepted only if both of its halves verify, so impersonating a party requires forging ML-DSA **and** Ed25519.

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
| `Sign()`, `Verify()` | Hybrid signature (Section 3.2) |
| `SS_hybrid`     | Combined hybrid shared secret   |
| `SS_pq`         | Post-quantum (ML-KEM) shared secret |
| `SS_ecdh`       | Classical (X25519) shared secret   |
| `KC`            | Hybrid KEM context hash (Section 3.1) |
| `TH`            | Handshake transcript hash (Section 6.4) |
| `IK_i`, `IK_r`  | Identity public keys of the initiator and the responder |
| `PSK`           | Optional 32-byte pre-shared key (Section 7) |

All byte concatenations are literal.

`HKDF(IKM, info)` uses no salt. `HKDF(IKM = X, salt = S, info = I)` uses `S` as the HKDF salt.

`SessionID` is encoded as 4 bytes, and epochs and message numbers as 8 bytes, all big-endian. The AEAD nonce is the one exception (Section 10.2). Public keys and ciphertexts are hashed and signed in their standard byte encodings, which have fixed lengths.

---

## 3. Cryptographic Primitives

### 3.1 Hybrid Key Encapsulation

Dice52-PQ employs a **hybrid KEM** construction combining classical and post-quantum algorithms:

| Component | Algorithm | Purpose |
| --------- | --------- | ------- |
| Post-Quantum KEM | ML-KEM-768 (FIPS 203) | Quantum-resistant key agreement |
| Classical ECDH   | X25519             | Battle-tested classical security |

The hybrid shared secret is computed as:

```
KC        = SHA-256("Dice52-KEM-Context" || KEMPub_r || ECDHPub_r || CT_pq || ECDHPub_e)
SS_hybrid = HKDF(SS_pq || SS_ecdh, "Dice52-Hybrid-SS" || KC)
```

Where `KEMPub_r` and `ECDHPub_r` are the recipient's ML-KEM and X25519 public keys, `CT_pq` is the ML-KEM ciphertext and `ECDHPub_e` is the sender's ephemeral X25519 public key.

This construction ensures that:
* The shared secret is secure if **either** ML-KEM **or** X25519 remains unbroken
* Even if a quantum computer breaks X25519, the ML-KEM component protects the secret
* Even if ML-KEM is broken (e.g., lattice attacks advance), X25519 protects the secret
* The shared secret is bound to the exact keys and ciphertexts it was established over, so a secret from one exchange cannot be carried into another. This follows the reviewed hybrid constructions (X-Wing, KEM combiners).

### 3.2 Digital Signatures

Dice52-PQ signs with a **hybrid signature** that combines a post-quantum and a classical algorithm:

| Component | Algorithm | Purpose |
| --------- | --------- | ------- |
| Post-Quantum Signature | ML-DSA-65 (FIPS 204) | Quantum-resistant authentication |
| Classical Signature    | Ed25519                     | Battle-tested classical security |

An identity key is one key pair of each algorithm. Both halves sign the same message:

```
Sign(M)        = Sig_mldsa || Sig_ed25519
                 where Sig_mldsa = Sign_mldsa(M) and Sig_ed25519 = Sign_ed25519(M)
Verify(M, Sig) = Verify_mldsa(M, Sig_mldsa) AND Verify_ed25519(M, Sig_ed25519)
IK             = MLDSAPub || Ed25519Pub
```

`Sig_mldsa` is the first 3309 bytes of a signature, the length of an ML-DSA-65 signature, and `Sig_ed25519` is the last 64 bytes. A hybrid signature is therefore 3373 bytes, and a signature of any other length MUST be rejected. `IK` is the encoding of an identity public key that enters the transcript hash (Section 6.4): the 1952-byte ML-DSA public key followed by the 32-byte Ed25519 public key.

A verifier MUST check both halves and MUST reject the signature if either fails. A forger therefore has to break ML-DSA **and** Ed25519:

* If Ed25519 is broken (e.g., by a quantum computer), ML-DSA protects authentication
* If ML-DSA is broken (e.g., lattice attacks advance), Ed25519 protects authentication

The ML-DSA half is pure ML-DSA as specified in FIPS 204, not the pre-hash variant, and its context string is empty. Signing may be hedged or deterministic: both produce signatures that verify the same way. Implementations MUST use the final standard. Signatures made with earlier revisions of the algorithm (Dilithium) do not verify under it.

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

* A long-term **hybrid signing key**: an ML-DSA-65 private key and an Ed25519 private key
* The corresponding **hybrid verification key** `IK` (Section 3.2)

These keys are **out-of-band authenticated** (e.g., PKI, QR code, manual fingerprint verification). The two halves of a verification key are authenticated together: a fingerprint MUST cover the whole of `IK`.

The signature context string `"Dice52-PQ-Signature"`, followed by a purpose label, MUST be prepended to all signed data:

| Purpose                      | Context                           |
| ---------------------------- | --------------------------------- |
| Prekey bundle (Section 4.1)  | `"Dice52-PQ-Signature/prekey"`    |
| Handshake (Section 6.2)      | `"Dice52-PQ-Signature/handshake"` |
| Ratchet (Section 12.2)       | `"Dice52-PQ-Signature/ratchet"`   |

A signature made for one purpose is therefore never valid for another.

### 4.1 Signed Prekeys

The responder publishes a ML-KEM public key and an X25519 public key (its **prekeys**) for initiators to encapsulate to. The responder MUST sign them with its identity key:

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
| `KEMPub`      | ML-KEM public key                   |
| `KEMPriv`     | ML-KEM private key                  |
| `ECDHPub`     | X25519 public key                  |
| `ECDHPriv`    | X25519 private key                 |
| `PeerKEMPub`  | Peer's ML-KEM public key            |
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
3. ML-KEM encapsulation: `Encapsulate(KEMPub_r)` → `(CT_pq, SS_pq)`
4. X25519 key agreement: `X25519(ECDHPriv, ECDHPub_r)` → `SS_ecdh`
5. Derive the hybrid shared secret `SS_hybrid` (Section 3.1), with `KC` computed over `KEMPub_r`, `ECDHPub_r`, `CT_pq` and `ECDHPub`
6. Compute the transcript hash:
   ```
   TH = SHA-256("Dice52-Transcript" || IK_i || IK_r || KEMPub_r || ECDHPub_r || CT_pq || ECDHPub)
   ```
7. Sign the transcript hash with her identity key (Section 3.2): `Sign("Dice52-PQ-Signature/handshake" || TH)`
8. Derive the handshake secret: `SS₀ = HKDF(SS_hybrid, "Dice52-Handshake-SS" || TH)`

She sends:

```
HandshakeMessage {
    KyberCT       // Post-quantum ciphertext
    ECDHPub       // X25519 ephemeral public key (32 bytes)
    Signature     // Hybrid signature over the transcript hash
}
```

### 6.3 Verification and Decapsulation (Bob)

Bob:

1. Computes `TH` from Alice's identity key, his own identity key, his own prekeys, `KyberCT` and `ECDHPub`
2. Verifies the hybrid signature over `"Dice52-PQ-Signature/handshake" || TH` using Alice's identity key
3. Decapsulates ML-KEM ciphertext: `Decapsulate(CT_pq)` → `SS_pq`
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

**What the PSK provides.** With a secret PSK, `Ko` stays secret even from an adversary who recovers `SS₀`, for example by breaking both ML-KEM and X25519 on a recorded handshake. Every key that protects data is derived under `Ko`, so the session stays confidential. The PSK is symmetric, so this protection rests on no public-key hardness assumption.

The PSK:

* MUST be 32 bytes from a cryptographically secure random number generator
* MUST reach both parties over a channel that does not depend on the hybrid KEM: out of band at pairing, by provisioning, or as the resumption secret of an earlier session (Section 7.3)
* MUST be kept secret, and MUST be erased once `Ko` is derived unless it is still needed for other sessions

Without a PSK, `Ko` is a function of `SS₀` and offers no secrecy beyond the hybrid KEM.

### 7.1 Ko Enhancement Phase (Commit-Reveal)

The Ko Enhancement Phase mixes fresh randomness from both parties into the ordering
key. This phase MUST complete before any messages are sent: an implementation MUST
refuse to send an application message until it has.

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
3. Before sending new messages, both parties MUST complete a new commit-reveal. An implementation MUST refuse to send an application message while a re-enhancement is due:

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

`dir` is the role byte of the sender of the message (Section 7.1.2): `0x01` if the sender was the initiator of the handshake, `0x02` if it was the responder. A receiver uses the role of its peer. The role is fixed at the handshake; a ratchet swaps the chain keys but not the roles.

* `MK` MUST be used exactly once
* `CK` MUST be replaced by `CK_next`
* `MK` MUST be erased after use

---

## 10. Message Encryption

### 10.1 Associated Data

```
AD = Version || Epoch || MessageNumber || dir
```

`Version` is one byte (`0x03`), `Epoch` and `MessageNumber` are 8 bytes each, big-endian, and `dir` is the role byte of the sender (Section 9): 18 bytes in all.

The sender transmits the version, the epoch and the message number with the ciphertext. The receiver builds `AD` from the epoch and message number it received, its own protocol version and the role of its peer. It MUST NOT take `dir` from the message, and it MUST reject a message that announces another protocol version.

`AD` is computed from these values, not from the bytes that carried them, so it does not depend on how a message is framed on the wire.

### 10.2 Nonce Construction

Nonce is 96 bits:

```
nonce = SessionID || Epoch || MessageCounter
```

Each field is 4 bytes, big-endian: `Epoch` and `MessageCounter` are reduced to their low 32 bits. A nonce is never repeated under one key, because every `MK` encrypts exactly one message.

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

Upon receipt of a message with epoch `e` and message number `n`:

1. Reject the message if it announces a protocol version other than 3, or if `e` is not the session's `Epoch`
2. Reject it if `n < Nr` (Section 14) or if `n` is at or above the epoch limit (Section 13)
3. Take a copy of `CKr` and apply Section 9, with the role of the peer as `dir`, once for every message number from `Nr` to `n`. The last step yields `MK`; the keys of the numbers before `n` belong to messages that never arrived and MUST be erased unused.
4. Decrypt using AEAD, with the associated data of Section 10.1
5. On failure, discard the message. The session state MUST NOT change: `CKr` and `Nr` keep the values they had before step 3.
6. On success, replace `CKr` with the chain key that follows `n` and set `Nr = n + 1`

Everything a receiver does before step 4 is driven by a header that is not yet authenticated. Step 5 is what keeps an attacker who holds no key from disturbing the session: a forged message costs the receiver at most one pass over the chain, which step 2 bounds by the epoch limit, and leaves no trace. A receiver that replaced `CKr` or `Nr` before the AEAD accepted the message could be cut off from its peer by a single forged message.

---

## 12. Hybrid Post-Quantum Ratchet

### 12.1 Purpose

The ratchet provides:

* Forward secrecy
* Post-compromise security
* Hybrid security (quantum + classical)

### 12.2 Ratchet Initiation (Signed)

Initiator:

1. Generates new ML-KEM key pair: `(KEMPub, KEMPriv)`
2. Generates new X25519 key pair: `(ECDHPub, ECDHPriv)`
3. Signs both public keys, bound to the session and the current epoch: `Sign("Dice52-PQ-Signature/ratchet" || SessionID || Epoch || KEMPub || ECDHPub)`
4. Sends:

```
RatchetMessage {
    KyberPublicKey    // New ML-KEM public key
    ECDHPublicKey     // New X25519 public key (32 bytes)
    Signature         // Hybrid signature (Section 3.2)
}
```

`Epoch` is the epoch before the ratchet. A signed ratchet message is therefore valid for one session and one epoch only, and cannot be replayed later.

### 12.3 Ratchet Response

Responder:

1. Verifies signature over `"Dice52-PQ-Signature/ratchet" || SessionID || Epoch || KyberPublicKey || ECDHPublicKey`, using its own session ID and epoch
2. Generates ephemeral X25519 key pair for response: `(ECDHPub_resp, ECDHPriv_resp)`
3. ML-KEM encapsulation: `Encapsulate(KyberPublicKey)` → `(CT_pq, SS_pq)`
4. X25519 key agreement: `X25519(ECDHPriv_resp, ECDHPublicKey)` → `SS_ecdh`
5. Derive hybrid shared secret `SSᵣ` (Section 3.1), with `KC` computed over the initiator's new public keys, `CT_pq` and the responder's ephemeral X25519 public key
6. Derives the new keys and the key confirmation tag `Confirm` (Section 12.5)
7. Updates keys
8. Sends:

```
RatchetResponse {
    KyberCT           // ML-KEM ciphertext
    ECDHPublicKey     // Responder's X25519 public key (32 bytes)
    Confirm           // Key confirmation tag (32 bytes)
}
```

### 12.4 Ratchet Finalization

Initiator:

1. Rejects the response unless a ratchet message of its own is still unanswered
2. Decapsulates ML-KEM ciphertext: `Decapsulate(CT_pq)` → `SS_pq`
3. X25519 key agreement: `X25519(ECDHPriv, Responder_ECDHPub)` → `SS_ecdh`
4. Derive hybrid shared secret `SSᵣ` (Section 3.1), with the same `KC`
5. Derives the candidate keys `RK'` and `Ko'` and the tag `Confirm` (Section 12.5), without changing the session state
6. Rejects the response if the tag it carries differs from `Confirm`. The comparison MUST be constant-time. The session state MUST NOT change and the ratchet message stays unanswered, so the genuine response can still be accepted.
7. Updates keys

The response carries no signature, and ML-KEM decapsulation accepts any ciphertext of the right length, so the shared secret alone proves nothing about who sent the response. The tag does: computing it takes `RK` and `Ko`, which only the two parties of the session hold. It also confirms that both parties derived the same keys.

A party MUST accept at most one response per ratchet message it sent, and MUST discard a response that arrives at any other time without changing the session state. A ratchet message that is still unanswered when the party completes another ratchet is void.

### 12.5 Ratchet Key Update

Both sides compute:

```
RK' = HKDF(IKM = RK || SSᵣ, salt = Ko, info = "Dice52-RK-Ratchet")
Ko' = HKDF(IKM = RK', salt = Ko, info = "Dice52-Ko")
Confirm = HKDF(IKM = RK', salt = Ko', info = "Dice52-Ratchet-Confirm")
CKs, CKr = reinitialized from RK' and Ko' (Section 8)
Epoch++
Ns = 0
Nr = 0
```

Both key derivations are keyed by the previous `Ko`. Entropy that entered through `Ko` (the PSK and the commit-reveal contributions) therefore carries into every later `RK` and `Ko`, and `Ko'` is not a function of `RK'` alone.

`Confirm` is the key confirmation tag of the ratchet response (Sections 12.3 and 12.4). It is derived under a label of its own, so sending it reveals nothing about the other keys.

The party that initiated the ratchet sends on `CKs` and receives on `CKr`.

Note: `SSᵣ` is the hybrid shared secret combining both ML-KEM and X25519.

---

## 13. Epoch and the 33-Message Rule

Each epoch MUST allow **at most 33 messages**.

When exhausted:

* A ratchet or new handshake MUST occur
* Continued use without rekeying is forbidden

Message numbers in an epoch therefore run from 0 to 32. A receiver MUST reject a message whose number is 33 or higher.

This limit bounds cryptanalytic exposure.

---

## 14. Replay Protection

* Message numbers MUST be monotonically increasing
* Messages with lower counters MUST be rejected
* Epoch mismatches MUST be rejected

A gap in the message numbers is not an error: the receiver steps its chain over the missing numbers (Section 11). The protocol therefore tolerates messages lost in transit, but not messages delivered out of order: a message that arrives after a later one has been accepted is rejected, and so is a message of an earlier epoch that arrives after a ratchet.

---

## 15. Security Properties

Dice52-PQ provides:

| Property                       | Status |
| ------------------------------ | ------ |
| Confidentiality                | Yes    |
| Authentication                 | Yes    |
| Forward Secrecy                | Yes    |
| Post-Compromise Security       | Yes    |
| Quantum Resistance             | Yes (ML-KEM component)   |
| Classical Security             | Yes (X25519 component)  |
| Hybrid Security                | Yes (secure unless both broken) |
| Identity Binding               | Yes (no unknown key-share) |
| Secrecy if the Hybrid KEM is Broken | Only with a pre-shared key (Section 7) |
| Hybrid Authentication          | Yes (secure unless both ML-DSA and Ed25519 are broken) |
| Authentication if Both Signature Schemes are Broken | No; a pre-shared key limits the damage (Section 16) |
| Information-Theoretic Security | No     |

### 15.1 Hybrid KEM Security

The hybrid KEM construction provides security under the following assumptions:

* **If X25519 is broken** (e.g., by a quantum computer): ML-KEM protects the shared secret
* **If ML-KEM is broken** (e.g., lattice attacks advance): X25519 protects the shared secret
* **Both must be broken** to compromise the shared secret

This follows the standard robust combiner approach, with the public values of the exchange bound into the derivation:
```
SS = KDF(SS₁ || SS₂, context = H(public keys || ciphertexts))
```

Where `SS₁` and `SS₂` are independent shared secrets from different KEMs.

The X25519 component adds nothing against an adversary able to break elliptic-curve discrete logarithms. Against that adversary the hybrid is as strong as ML-KEM alone, and protection that does not rest on ML-KEM comes from the pre-shared key (Section 7).

### 15.2 Hybrid Signature Security

The hybrid signature (Section 3.2) is unforgeable under the following assumptions:

* **If Ed25519 is broken** (e.g., by a quantum computer): ML-DSA protects authentication
* **If ML-DSA is broken** (e.g., lattice attacks advance): Ed25519 protects authentication
* **Both must be broken** to sign in a party's name

Both halves sign the same bytes, and every signed message starts with a Dice52 context string (Section 4), so neither half can be reused as a signature of another protocol message.

As with X25519, the Ed25519 half adds nothing against an adversary able to break elliptic-curve discrete logarithms. Against that adversary authentication is as strong as ML-DSA alone.

---

## 16. Limitations

* Without a pre-shared key, confidentiality depends on the hybrid KEM assumptions (ML-KEM + X25519) alone
* Authentication depends on the hybrid signature (ML-DSA + Ed25519). An adversary who can forge both halves can impersonate either party. A pre-shared key limits the damage. An impersonator who does not hold it cannot derive `Ko`, reads nothing, and cannot complete the Ko Enhancement Phase (Section 7.1). Because no application message is sent before that phase completes, the impersonator never receives one.
* An attacker in the path can always stop a session by discarding messages. Against an attacker who can only add messages, a forged application message or ratchet response is rejected and leaves the session state unchanged (Sections 11 and 12.4).
* Messages lost in transit are tolerated; messages delivered out of order are not (Section 14)
* The protocol does not specify how a pre-shared key is distributed or stored
* Hybrid KEM increases message sizes (additional 32-byte X25519 public key per handshake/ratchet), and the hybrid signature adds 64 bytes to every signature and 32 bytes to every identity key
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
* Complete the enhancement phase before sending any application messages, and refuse to send one earlier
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
* RFC 8032 — Edwards-Curve Digital Signature Algorithm (EdDSA)
* RFC 8439 — ChaCha20-Poly1305
* RFC 8784 — Mixing Preshared Keys in the Internet Key Exchange Protocol Version 2 (IKEv2) for Post-quantum Security
* Goldwasser, S. and Micali, S. (1982) — "Probabilistic Encryption & How To Play Mental Poker Keeping Secret All Partial Information," Proceedings of the 14th Annual ACM Symposium on Theory of Computing (STOC '82)
* Connolly, D., Schwabe, P., and Westerbaan, B. — "X-Wing: General-Purpose Hybrid Post-Quantum KEM" — draft-connolly-cfrg-xwing-kem
* Giacon, F., Heuer, F., and Poettering, B. (2018) — "KEM Combiners" — PKC 2018
* Bindel, N., et al. (2019) — "Hybrid Key Encapsulation Mechanisms and Authenticated Key Exchange" — IACR ePrint 2018/024

---

## 18. Conclusion

Dice52-PQ is an **experimental** post-quantum ratcheting protocol that explores entropy-robust key derivation through the Ko (ordering key) concept. It employs a **hybrid KEM construction** combining ML-KEM-768 (FIPS 203) with X25519 to provide both quantum resistance and classical security.

The hybrid KEM ensures that the shared secret remains secure provided at least one of the component KEMs remains secure. This follows the industry-standard approach used in TLS 1.3 hybrid modes, Signal PQ experiments, and OpenSSH PQ mode.

Authentication is hybrid in the same way: a signature combines ML-DSA-65 with Ed25519 and is accepted only if both verify.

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

The handshake, the signatures, the ratchet and the message encryption involve fresh randomness and are not covered by fixed vectors. They are checked by the interoperability test in `interop/`, which runs whole sessions between every pair of client implementations.

`fill(b, n)` is `n` bytes of value `b`.

| Input | Value |
| ----- | ----- |
| `ss_pq` | `fill(0x01, 32)` |
| `ss_ecdh` | `fill(0x02, 32)` |
| `kem_pub` (recipient) | `fill(0x03, 1184)` |
| `ecdh_pub_r` (recipient) | `fill(0x04, 32)` |
| `kyber_ct` | `fill(0x05, 1088)` |
| `ecdh_pub_i` (sender) | `fill(0x06, 32)` |
| `id_i` (initiator identity key `IK_i`) | `fill(0x07, 1984)` |
| `id_r` (responder identity key `IK_r`) | `fill(0x08, 1984)` |
| `psk` | `fill(0x09, 32)` |
| `r_i`, `r_r` | `fill(0x0a, 32)`, `fill(0x0b, 32)` |
| `ss_ratchet` | `fill(0x0c, 32)` |
| `session_id`, `epoch`, `n`, `dir` | `0x01020304`, `0`, `5`, `0x01` (the initiator sends) |

| Output | Derivation | Value (hex) |
| ------ | ---------- | ----------- |
| `kem_context` | Section 3.1 | `ebf6908a757a552d616be2e7a33dd685e37d347bc733b73c45c3b893943a854e` |
| `ss_hybrid` | Section 3.1 | `2f91202633235a49ca23eb2573ddd53daaf53cab6e619d5a7696841a2466d5ad` |
| `transcript_hash` | Section 6.4 | `dc19854570d443d4640e113e9f6d82162f0d8e2a91ab9e73398b9f79346d047b` |
| `ss0` | Section 6.2 | `276fde9578d5fc682ad0d2a718a9d9de31df8ac49cadc35c633037ce4916328f` |
| `rk` | Section 7 | `67e288ca554f24a93fc00ca8de46464b5d073847ef8ac608886dd36df2c18915` |
| `ko` without a PSK | Section 7 | `767ae26e0fa0f1521e47881a432e84ec1c7e2e39e366fc91a73d7d161253fcf5` |
| `ko` with `psk` | Section 7 | `cdcf880089e3ba4474cb31d8c0a9cafecd4305a36df0863bb29e6bb7a4f57095` |
| `cks` (from `rk`, `ko` with `psk`) | Section 8 | `66a92507bab110fd0b3c202f2c5fb63934561f11b93b19933bc71620bfd44cc9` |
| `ckr` | Section 8 | `786123816c9ec3f47b84e81559c667199fb9f82e2d48850def487e98400ee136` |
| `ad` (from `epoch`, `n`, `dir`) | Section 10.1 | `030000000000000000000000000000000501` |
| `ck_next` (from `cks`, `n`, `dir`) | Section 9 | `bb10ed44318760afe18f478d8202e9c93d14f0b0d98212cad7a3aebcd435f4a4` |
| `mk` | Section 9 | `1cef43405771368fcfe124e98a8b002c4857e8e79ae915014fb063ac903aabfd` |
| `tk` of the initiator | Section 7.1.2 | `a18c68adc59ecfce7a3d928f6b8c948ab4ec883dc1280e1215176fe38a1929a5` |
| `tk` of the responder | Section 7.1.2 | `0fef373853f95036971163f68f08f59cb7a45e4cc52181e36c8718fb1bd904c2` |
| `commit` of the initiator over `r_i` | Section 7.1.2 | `d36f44eb6cf083f091f53c55cf46cb810a1d1784cfd835d8d2de29afa8dae226` |
| `ko_enhanced` | Section 7.1.4 | `819b2fb48dcf3344c7e2f2fb30f998817ae172286b07219b38a040f6f3b9ffee` |
| `rk_ratchet` (from `rk`, `ss_ratchet`, `ko_enhanced`) | Section 12.5 | `54d7aaadf047ee4d97a47469e285ab76903958f3744f748a0d8b8d61ee30b8f3` |
| `ko_ratchet` | Section 12.5 | `077867b7c0371fcdeadfde56f4896253e85d971078811ef880a5ffe70ddba04a` |
| `ratchet_confirm` (from `rk_ratchet`, `ko_ratchet`) | Section 12.5 | `11d4d96364d1a7689f2581b8e7e433a499eb934fc2acb78282fbf01a1ebb3e11` |
| `resumption_psk` (from `rk_ratchet`, `ko_ratchet`) | Section 7.3 | `e1935b0830a596b6b4d6c75b434c5e2ae163e140caac06ba5d339b7368b717bc` |

---

## Appendix B. Changes from Earlier Versions

### B.1 Version 2 to Version 3

Version 3 is not wire-compatible with Version 2.

| Area | Version 2 | Version 3 |
| ---- | --------- | --------- |
| Signatures | ML-DSA-65 alone | Hybrid: ML-DSA-65 and Ed25519, and both must verify (Section 3.2) |
| Identity key in the transcript hash | ML-DSA public key | `MLDSAPub || Ed25519Pub` (Section 3.2) |
| Ratchet response | Not authenticated | Carries a key confirmation tag; accepted once, only while a ratchet is pending, and only if the tag matches (Section 12.4) |
| `dir` in the message key | Not specified; `0x00` in both directions | Role byte of the sender (Section 9) |
| Associated data | Fields listed, encoding not specified | `Version || Epoch || MessageNumber || dir` (Section 10.1) |
| Receiving | Order of the steps not specified; gaps in the message numbers not handled | State changes only after the AEAD accepts the message; lost messages are stepped over; numbers of 33 and above are rejected (Sections 11, 13, 14) |
| Ko Enhancement before the first message | Required of the parties | Sending is refused until it completes (Section 7.1) |
| Nonce | Layout not stated | Three 4-byte fields (Section 10.2) |

Reference clients before release 0.3.1 took the post-quantum algorithms from libraries that implemented revisions older than the final standards (Kyber and Dilithium). They agree with this document on the key schedule but not on the bytes of ML-KEM and ML-DSA, so they do not interoperate with clients from 0.3.1 on, nor always with each other.

### B.2 Version 1 to Version 2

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
