# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.1] - 2026-12-29

All four clients now implement the final post-quantum standards, and a test runs whole sessions between them.

A 0.3.1 client does **not** interoperate with a 0.3.0 client, not even of the same language: ML-KEM and ML-DSA are not byte-compatible with the Kyber and Dilithium revisions the clients used before. The protocol is still Version 3. Its key schedule and its test vectors are unchanged.

### Fixed

- **The clients could not talk to each other.** Each client took Kyber and Dilithium from a library of its language, and those libraries implemented different pre-standard revisions: the Go and Python clients produced 3293-byte signatures, the Rust and Java clients 3309-byte ones. Every client now uses ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204). The ML-DSA half of a signature is pure ML-DSA with an empty context string (RFC Section 3.2).

### Added

- **Interoperability test**: `interop/run.py` starts one client as the initiator and another as the responder and relays a whole session between them: handshake, Ko enhancement, messages in both directions, a lost message, a tampered message, and a ratchet offered by each side with a forged response. It covers every ordered pair of clients, each client paired with itself included: 16 pairs, all of which pass at this release. Run it with `make interop`.
- **Interop peers**: a small program in each client that plays one party of that session over JSON lines (`cmd/interop` in Go, `dice52-interop` in Rust, `dice52.interop` in Python, `io.dice52.Interop` in Java)
- **`ParseIdentityPublicKey`**: decodes an identity public key from its 1984-byte encoding (all clients; names follow each language)

### Changed

- **Go**: `mlkem768` and `mldsa65` of `cloudflare/circl` replace `kyber768` and `dilithium/mode3`. Key types in the API change with them (`*mlkem768.PublicKey`, `*mldsa65.PublicKey` and their private keys).
- **Rust**: `pqcrypto-mlkem` and `pqcrypto-mldsa` replace `pqcrypto-kyber` and `pqcrypto-dilithium`
- **Python 3**: `ML_KEM_768` and `ML_DSA_65` replace `Kyber768` and `Dilithium3`, from the same `kyber-py` and `dilithium-py` packages
- **Java**: BouncyCastle 1.80 (was 1.78.1), with its `mlkem` and `mldsa` classes
- A signature is 3373 bytes in every client: 3309 bytes of ML-DSA-65 and 64 bytes of Ed25519
- Comments, messages and documentation say ML-KEM and ML-DSA. Identifiers such as `KyberCT` keep their names.

### Documentation

- RFC Section 3.2 fixes the signature layout and how ML-DSA is used; Appendix A points to the interoperability test; Appendix B notes that clients before 0.3.1 do not interoperate with later ones
- README: the interoperability test and how to run it

---

## [0.3.0] - 2026-12-29

Protocol Version 3. It is **not wire-compatible** with Version 2: signatures, identity keys, message keys, the associated data and the ratchet response change. See RFC Appendix B.1 for a side-by-side summary.

### Security

#### Hybrid Signatures (ML-DSA + Ed25519)
- **Problem**: Key agreement was hybrid, authentication was not. Every signature was ML-DSA alone, so a break of ML-DSA let an attacker impersonate either party, while the same break of ML-KEM would have been absorbed by X25519.
- **Fix**: An identity key is now an ML-DSA-65 key pair and an Ed25519 key pair. A signature is the two signatures concatenated, and it verifies only if both halves do (RFC Section 3.2). This covers the prekey, handshake and ratchet signatures.
- The handshake transcript hash covers both halves of both identity keys

#### Receiving: State Changed Before Authentication
- **Problem**: `Receive` replaced the receiving chain key before the AEAD had accepted the message. One forged message with a plausible header, sent by an attacker who holds no key, left the receiver unable to decrypt every genuine message that followed. The Rust client also advanced its receive counter on a failed decryption, so later genuine messages were rejected as replays.
- **Fix**: The message key is derived on a copy of the chain. The chain key and the counter are replaced only after the AEAD accepts the message (RFC Section 11).
- A receiver now rejects message numbers at or above the 33-message epoch limit, which bounds the work a forged header can cause (RFC Section 13)

#### Ratchet Response Was Not Authenticated
- **Problem**: `FinalizeRatchet` applied any ratchet response, at any time. The response was not signed and ML-KEM decapsulation accepts any ciphertext, so a response made of random bytes, or a replay of a genuine one, moved the session to a new epoch with keys the peer does not have. In the Go client a session that held no KEM private key dereferenced a nil pointer.
- **Fix**: The response carries a key confirmation tag, `Confirm = HKDF(IKM = RK', salt = Ko', "Dice52-Ratchet-Confirm")`. The initiator derives the new keys without applying them, checks the tag in constant time, and only then replaces its keys. Computing the tag takes `RK` and `Ko`, so only the peer can (RFC Sections 12.3 to 12.5).
- A response is accepted only while a ratchet message of this party is unanswered, and only once. A rejected response leaves the ratchet pending, so the genuine one can still arrive.

#### Direction Binding
- **Problem**: The direction byte of the message key derivation was `0x00` in both directions, and the associated data carried the constant `send`. Only the chain keys separated the two directions.
- **Fix**: `dir` is the role byte of the sender, in the message key derivation and in the associated data (RFC Sections 9 and 10.1). A receiver takes it from the session, never from the message.

#### Ko Enhancement Before the First Message
- **Problem**: The RFC required the Ko Enhancement Phase to complete before any message is sent, and the clients did not check. A party could send to a peer that had never shown it held the session keys.
- **Fix**: `Send` returns an error until the enhancement has completed, and while a paranoid-mode re-enhancement is due (RFC Sections 7.1 and 7.2.2)

### Fixed

- **Lost messages**: a message number above the expected one was accepted by the replay check but could never be decrypted, and it corrupted the chain. The receiver now steps its chain over the numbers of lost messages. Messages delivered out of order are still rejected (RFC Sections 11 and 14).
- **Associated data across clients**: the associated data was the JSON header as each client serialized it, and a receiver rebuilt it instead of using the bytes it received. The Python client's JSON differs in whitespace from the other three, so its messages did not authenticate at the other clients, nor theirs at it. The associated data is now a fixed 18-byte encoding, `Version || Epoch || MessageNumber || dir` (RFC Section 10.1).
- **Go module path**: the module is now `github.com/dryoc/dice52/clients/golang`, the path the README already documented for imports. The previous path, `github.com/dryoc/dice52`, could not be fetched because `go.mod` is not at the repository root.
- **Go session lock**: `InitiateRatchet`, `RespondRatchet` and `FinalizeRatchet` now take the session mutex, as the other methods do

### Added

- **Hybrid identity keys**: `GenerateIdentity`, `IdentityPublicKey`, `IdentityPrivateKey` (all clients; names follow each language)
- **Ratchet key confirmation**: `RatchetConfirm`, and a `Confirm` field in the ratchet response
- **`AssociatedData`**: the encoding of the AEAD associated data
- Known-answer vectors for the associated data and the ratchet confirmation tag; every other vector changed with the identity key size and the direction byte (RFC Appendix A)
- Tests for hybrid signatures, forged and lost messages, forged, altered and replayed ratchet responses, and sending before Ko enhancement
- Test suites now run 26 (Go), 36 (Rust), 26 (Python 3) and 24 (Java) tests

### Changed

#### API (Go names; the Rust, Python 3 and Java clients mirror them)
| Function | Change |
|----------|--------|
| `SignPrekeys`, `VerifyPrekeys`, `InitiatorHandshake`, `ResponderHandshake` | Identity keys are `*IdentityPrivateKey` and `*IdentityPublicKey` instead of Dilithium keys |
| `Session.IDPriv`, `Session.IDPub`, `Session.PeerID` | Hybrid identity keys |
| `Session.Send` | Returns an error until Ko enhancement has completed |
| `Session.FinalizeRatchet` | Returns an error when no ratchet is pending, and for a response whose confirmation tag is missing or wrong |
| `CKtoMK(ck, ko, n, dir)` | `dir` is the role byte of the sender |
| `Header` | The `Direction` field is gone; the header is no longer the associated data |

- Message header version is now `3`
- A signature is 64 bytes longer, an identity public key is 1984 bytes (was 1952), and a ratchet response carries 32 more bytes
- Rust: new dependency `ed25519-dalek`
- Demos use hybrid identity keys and show the confirmation tag of the ratchet response

### Known Limitations

- **The clients' Dilithium libraries differ.** The Go and Python clients produce 3293-byte Dilithium3 signatures, the Rust and Java clients 3309-byte ones, so a client of one group cannot verify a signature of the other and a handshake between the groups fails. This predates this release: it comes from the library each client uses, not from the protocol. The clients agree on the whole key schedule (RFC Appendix A); no test yet runs a session between two different clients (RFC Sections 3.2 and 18.1).

### Documentation

- RFC updated to Version 3 (Sections 1, 2, 3.2, 4, 6, 7.1, 7.2.2, 9, 10, 11, 12.2–12.5, 13, 14, 15, 16), with new test vectors (Appendix A) and a summary of changes from Version 2 (Appendix B.1)
- RFC Section 11 specifies the order of the receive steps and that a rejected message leaves the session state unchanged
- RFC Section 10.2 states the nonce layout (three 4-byte fields)
- RFC Sections 15 and 16 state what holds if both signature schemes are broken, and what a pre-shared key still protects then
- README: hybrid signatures, and the Go installation path

---

## [0.2.0] - 2026-12-17

Protocol Version 2. It is **not wire-compatible** with Version 1: every derived key, the handshake signature and the ratchet signature change. See RFC Appendix B for a side-by-side summary.

### Security

#### Ko Commit-Reveal: Key and Nonce Reuse
- **Problem**: Both parties encrypted their commit and reveal under the same temporary key with the same nonces (ChaCha20-Poly1305 key and nonce reuse). An eavesdropper learned the XOR of the two contributions, and the reused Poly1305 key allowed forgeries. A party's own commit and reveal could also be reflected back to it and would verify.
- **Fix**: One temporary key per direction: `TK_role = HKDF(IKM = RK, salt = Ko, "Dice52-Ko-CommitKey" || role || epoch)`. A party encrypts with its own role's key and decrypts with the peer's.
- Commitments now bind the sender's role, the session ID and the epoch
- Starting an enhancement while one is in progress is rejected, so a second commit is never encrypted under the same key and nonce

#### Secrecy Under a KEM Break (Pre-Shared Key)
- **Problem**: The commit-reveal contributions travelled under a key derived from the KEM secret alone, so an attacker who broke the KEM on a recorded handshake recovered them and `Ko`. The claim that KEM compromise does not reveal `Ko` did not hold.
- **Fix**: An optional 32-byte pre-shared key seeds `Ko`: `Ko = HKDF(IKM = RK, salt = PSK, "Dice52-Ko")`. `Ko` is now the HKDF salt of every later derivation (chain keys, message keys, ratchet, commit-reveal keys), so every key stays secret if either the ratcheted secret or `Ko` is secret.
- A PSK that is not exactly 32 bytes is rejected. No PSK is equivalent to an all-zero PSK.
- The RFC and README no longer claim that the commit-reveal alone protects against a KEM break

#### Identity Binding (Unknown Key-Share)
- **Problem**: The initiator signed only the ciphertext and its ephemeral key, and the session key was not bound to either identity. An attacker could replace the signature with its own, and the responder would attribute the initiator's session to the attacker. The responder's prekeys were not signed at all.
- **Fix**: The responder signs its prekeys with its identity key, and the initiator verifies that signature before encapsulating
- The initiator signs a transcript hash that covers both identity keys, the responder's prekeys and both handshake values
- The handshake secret is bound to the same transcript hash: `SS₀ = HKDF(SS_hybrid, "Dice52-Handshake-SS" || TH)`
- Signatures carry a purpose label (`/prekey`, `/handshake`, `/ratchet`), so a signature made for one purpose is never valid for another

#### Hybrid KEM Combiner
- The hybrid shared secret is now bound to the recipient's public keys, the Kyber ciphertext and the sender's ephemeral X25519 key: `SS_hybrid = HKDF(SS_pq || SS_ecdh, "Dice52-Hybrid-SS" || KC)`

#### Ratchet
- The ratchet signature now covers the session ID and the epoch, so a signed ratchet message cannot be replayed in a later epoch or another session
- `Ko` after a ratchet is derived from the new `RK` under the previous `Ko` instead of from `RK` alone; `RK` is derived under the previous `Ko` as well
- Paranoid-mode re-enhancement keys derive from the current `RK` and `Ko`. The ratchet shared secret is no longer kept in memory for this purpose.

### Added

- **Pre-shared key** parameter on initial key derivation (all clients)
- **Resumption PSK** export: a secret to use as the PSK of the next session with the same peer (RFC Section 7.3)
- **Signed prekeys**: sign and verify helpers for the responder's Kyber and X25519 public keys (RFC Section 4.1)
- **Known-answer test vectors** for the whole key schedule (RFC Appendix A), checked by all four clients
- Tests for handshake identity binding, prekey substitution, reflection of commit-reveal messages, PSK handling, ratchet replay and resumption
- Test suites now run 21 (Go), 31 (Rust), 21 (Python 3) and 19 (Java) tests

### Changed

#### API (Go names; the Rust, Python 3 and Java clients mirror them)
| Function | Change |
|----------|--------|
| `DeriveInitialKeys(ss, psk)` | New `psk` argument (`nil` for none); returns an error for an invalid PSK |
| `DeriveHybridSharedSecret(ssPQ, ssECDH, kemContext)` | New `kemContext` argument, built with `KEMContext(...)` |
| `InitiatorHandshake(...)` | Takes the responder's prekey signature and identity key and the initiator's own identity public key; returns the transcript-bound handshake secret |
| `ResponderHandshake(...)` | Takes the responder's own prekey public keys and identity public key |
| `ResponderHybridDecapsulate(...)` | Takes the responder's own Kyber and X25519 public keys |
| `CKtoMK(ck, ko, n, dir)` | The separate salt argument is gone; `Ko` is the salt |
| `DeriveKoCommitKey(rk, ko, role, epoch)` | Derived from `RK` and `Ko` per role instead of from the shared secret |
| `CommitEntropy` / `VerifyCommit` | Take the role and the epoch |
| `KoStartEnhancement()` | No longer takes the shared secret |
| `SignPrekeys`, `VerifyPrekeys`, `KEMContext`, `TranscriptHash`, `DeriveHandshakeSecret`, `DeriveKo`, `DeriveResumptionPSK`, `Session.ExportResumptionPSK` | New |

- Message header version is now `2`
- Demos use the authenticated handshake with signed prekeys, a PSK and Ko enhancement

### Documentation

- RFC updated to Version 2 (Sections 3.1, 4, 4.1, 6, 7, 7.1–7.3, 8, 9, 12, 15, 16), with test vectors (Appendix A) and a summary of changes from Version 1 (Appendix B)
- README: new section on the pre-shared key and the ordering key; corrected description of what Ko enhancement provides

---

## [0.1.10] - 2026-04-18

### Changed

#### Dependency Upgrades (All Client Implementations)
- Upgraded Go, Rust, Python 3, and Java client dependencies to their latest compatible versions
- All four test suites continue to pass after the upgrade (Go, Rust 16/16, Java 4/4, Python 3 4/4)

#### Rust Manifest Correction
- Fixed invalid `edition = "2025"` in `clients/rust/Cargo.toml` (not a released Rust edition) to `edition = "2024"`; Cargo rejected the previous manifest outright
- Refreshed `Cargo.lock` to the latest semver-compatible patch versions for all crates

### Dependencies

#### Go (`clients/golang/`)
| Dependency | From | To |
|------------|------|-----|
| `go` toolchain | 1.25.5 | 1.25.8 |
| `github.com/cloudflare/circl` | 1.6.1 | 1.6.3 |
| `golang.org/x/crypto` | 0.46.0 | 0.50.0 |
| `golang.org/x/sys` | 0.39.0 | 0.43.0 |

#### Python 3 (`clients/python3/`)
| Dependency | From | To |
|------------|------|-----|
| `kyber-py` | `>=0.2.0` | `>=1.2.0` |
| `dilithium-py` | `>=0.1.0` | `>=1.4.0` |
| `cryptography` | `>=41.0.0` | `>=46.0.0` |
| `pycryptodome` | `>=3.20.0` | `>=3.23.0` |
| `typing-extensions` | `>=4.0.0` | `>=4.15.0` |
| `pytest` (dev) | `>=7.0.0` | `>=9.0.0` |

- Added the missing `cryptography` dependency to `pyproject.toml` (previously only declared in `requirements.txt`)

#### Java (`clients/java/`)
| Dependency | From | To |
|------------|------|-----|
| `com.google.code.gson:gson` | 2.10.1 | 2.13.2 |
| `maven-compiler-plugin` | 3.11.0 | 3.14.0 |
| `maven-jar-plugin` | 3.3.0 | 3.4.2 |
| `maven-surefire-plugin` | 3.2.2 | 3.5.2 |
| `exec-maven-plugin` | 3.1.0 | 3.5.0 |
| `org.junit.jupiter:junit-jupiter` | 5.10.1 | 6.0.3 |
| `org.bouncycastle:bcprov-jdk18on` / `bcpkix-jdk18on` | 1.78 | 1.78.1 (pinned) |

### Security

#### Bouncy Castle Pinned to 1.78.1 (Java Client)
- **Last release containing `org.bouncycastle.pqc.crypto.crystals.kyber`**: BC 1.79+ replaced Crystals-Kyber with ML-KEM (FIPS 203), which is wire-incompatible with the draft Kyber still used by the Go, Rust, and Python client implementations
- **Upgrade path**: Moving the Java client beyond BC 1.78.x requires a coordinated protocol migration (Kyber → ML-KEM) across all four client implementations; tracked as a future breaking change
- **Inline rationale**: `pom.xml` carries an explanatory comment next to the `<bouncycastle.version>` property so future maintainers don't re-attempt a silent upgrade

### Miscellaneous

- Added `CLAUDE.md` and `.claude/` to `.gitignore`

---

## [0.1.9] - 2025-12-27

### Added

#### Hybrid KEM (Kyber + X25519)
- **Defense-in-depth cryptography**: Shared secret remains secure if at least one of Kyber or X25519 remains secure
- **Robust combiner**: `SS_hybrid = HKDF(SS_pq || SS_ecdh, "Dice52-Hybrid-SS")`
- **Updated RFC specification**: Section 3.1 now specifies hybrid KEM construction

#### New X25519 Functions (All Languages)
| Language | Key Generation | Shared Secret |
|----------|---------------|---------------|
| Go | `GenerateX25519Keypair()` | `X25519SharedSecret()` |
| Rust | `generate_x25519_keypair()` | `x25519_shared_secret()` |
| Python | `generate_x25519_keypair()` | `x25519_shared_secret()` |
| Java | `Handshake.generateX25519Keypair()` | `Handshake.x25519SharedSecret()` |

#### Hybrid Encapsulation API (All Languages)
| Language | Initiator | Responder |
|----------|-----------|-----------|
| Go | `InitiatorHybridEncapsulate()` | `ResponderHybridDecapsulate()` |
| Rust | `initiator_hybrid_encapsulate()` | `responder_hybrid_decapsulate()` |
| Python | `initiator_hybrid_encapsulate()` | `responder_hybrid_decapsulate()` |
| Java | `Handshake.initiatorHybridEncapsulate()` | `Handshake.responderHybridDecapsulate()` |

#### Session X25519 Fields
- **Go**: `ECDHPub`, `ECDHPriv`, `PeerECDHPub` fields in `Session` struct
- **Rust**: `new_with_ecdh()` constructor for explicit X25519 keys
- **Python**: `ecdh_pub`, `ecdh_priv`, `peer_ecdh_pub` optional constructor parameters
- **Java**: New constructor overload accepting `X25519PublicKeyParameters` and `X25519PrivateKeyParameters`

### Changed

#### Hybrid Handshake (Section 6)
- Initiator now generates ephemeral X25519 key pair alongside Kyber encapsulation
- Signature covers both Kyber ciphertext and X25519 public key: `Sign(SigContext || KyberCT || ECDHPub)`
- `HandshakeMessage` includes `ECDHPub` field

#### Hybrid Ratchet (Section 12)
- Ratchet initiator generates both Kyber and X25519 key pairs
- `RatchetMessage` includes `ECDHPub` field for X25519 public key
- Signature covers both Kyber public key and X25519 public key
- Chain key assignment now correctly swaps for initiator vs responder

### Documentation

- Updated README with hybrid KEM examples for Go and Rust
- Updated all demo files to demonstrate hybrid encapsulation flow
- RFC Section 3.1 updated to specify hybrid KEM algorithm
- RFC Section 15 updated with hybrid KEM security properties

### Dependencies

| Language | New Dependency | Purpose |
|----------|---------------|---------|
| Go | `github.com/cloudflare/circl/dh/x25519` | X25519 ECDH |
| Rust | `x25519-dalek = "2.0"` | X25519 ECDH |
| Python | `cryptography` | X25519 via pyca/cryptography |
| Java | (Bouncy Castle already includes) | X25519 via BC |

---

## [0.1.8] - 2025-12-26

### Added

#### Python 3 Implementation (`clients/python3/`)
- **Full protocol implementation**: Complete Dice52-PQ protocol in Python 3
- **Post-quantum cryptography**: Uses `kyber-py` and `dilithium-py` (pure Python implementations)
- **Symmetric cryptography**: Uses `pycryptodome` for ChaCha20-Poly1305 and HKDF-SHA-256
- **Package structure**: Proper Python package with `pyproject.toml` for pip installation
- **Module files**:
  - `dice52/__init__.py` - Package exports
  - `dice52/types.py` - Protocol constants and data types
  - `dice52/error.py` - Exception classes
  - `dice52/crypto.py` - ChaCha20-Poly1305 encryption/decryption
  - `dice52/kdf.py` - HKDF-SHA256 key derivation functions
  - `dice52/handshake.py` - Kyber768/Dilithium3 handshake
  - `dice52/session.py` - Session management with ratcheting and Ko enhancement
  - `dice52/demo.py` - Demo application
- **Testing**: Unit tests in `tests/test_session.py`
- **Build targets**: Local Makefile with `install`, `test`, `demo`, `clean` targets

#### Java Implementation (`clients/java/`)
- **Full protocol implementation**: Complete Dice52-PQ protocol in Java 17
- **Post-quantum cryptography**: Uses Bouncy Castle 1.78 for ML-KEM-768 (Kyber) and ML-DSA-65 (Dilithium)
- **Symmetric cryptography**: Bouncy Castle for ChaCha20-Poly1305 and HKDF-SHA-256
- **Maven project**: Standard Maven structure with `pom.xml`
- **Source files**:
  - `io.dice52.Constants` - Protocol constants
  - `io.dice52.Types` - Data types and message structures
  - `io.dice52.Dice52Exception` - Exception hierarchy
  - `io.dice52.Crypto` - ChaCha20-Poly1305 encryption/decryption
  - `io.dice52.Kdf` - HKDF-SHA256 key derivation functions
  - `io.dice52.Handshake` - Kyber768/Dilithium3 handshake
  - `io.dice52.Session` - Session management with ratcheting and Ko enhancement
  - `io.dice52.Demo` - Demo application
- **Testing**: JUnit 5 tests in `SessionTest.java`
- **Build targets**: Local Makefile with `build`, `test`, `demo`, `clean` targets

#### Features (Both Implementations)
- Authenticated handshake with ML-KEM-768 and ML-DSA-65 signatures
- Ko enhancement protocol (commit-reveal) for defense-in-depth
- PQ ratcheting with signature verification
- Paranoid mode support with configurable parameters
- Message encryption/decryption with ChaCha20-Poly1305
- HKDF key derivation per RFC specification
- Thread-safe session management

---

## [0.1.7] - 2025-12-26

### Changed

#### Repository Restructuring
- **New `clients/` directory**: Moved language implementations into dedicated subfolders
- **Go implementation**: Now located at `clients/golang/` (includes `cmd/`, `pkg/`, `go.mod`, `go.sum`)
- **Rust implementation**: Now located at `clients/rust/` (includes `src/`, `benches/`, `Cargo.toml`, `Cargo.lock`)
- **Updated Makefile**: All build targets now use `cd clients/<lang>` to execute in correct directories
- **Updated README.md**: Import paths, build commands, and project structure documentation reflect new layout

### Documentation

- Updated Go import path to `github.com/dryoc/dice52/clients/golang/pkg/dice52`
- Updated Rust git dependency to include `subdirectory = "clients/rust"`
- Revised project structure section in README to show new folder hierarchy

---

## [0.1.6] - 2025-12-21

### Security

#### Memory Zeroing
- **Go**: Added `ZeroBytes()` and `ZeroKey32()` utility functions for secure memory erasure
- **Go**: Added `KoEnhancementState.Zero()` method to securely clear sensitive enhancement state
- **Go**: Message keys are now zeroed immediately after encryption/decryption
- **Go**: Nonces are zeroed after use in encryption/decryption
- **Go**: Ko enhancement state (TK, entropy, commits) is zeroed when cleared
- **Go**: `lastSharedSecret` is zeroed when paranoid mode re-enhancement completes
- **Rust**: Added `zeroize` crate dependency with derive support
- **Rust**: `KoEnhancementState` now derives `Zeroize` and `ZeroizeOnDrop` for automatic cleanup
- **Rust**: Added `KoEnhancementState.zeroize_all()` method for explicit zeroing including Option fields
- **Rust**: Added `zero_bytes()` utility function exported from crypto module
- **Rust**: Message keys are now zeroed immediately after encryption/decryption
- **Rust**: Nonces are zeroed after use in encryption/decryption
- **Rust**: Ko enhancement state is explicitly zeroed in `ko_finalize()` and `ko_finalize_reenhancement()`
- **Rust**: `last_shared_secret` is zeroed when paranoid mode re-enhancement completes

### Changed

- Sensitive cryptographic material (message keys, nonces, entropy, commits) is now actively zeroed after use to prevent data remanence attacks

---

## [0.1.5] - 2024-12-21

### Added

#### Paranoid Mode (Section 7.2)
- **Configurable Security Levels**: New `ParanoidConfig` type for fine-tuning security parameters
- **Periodic Ko Re-enhancement**: Commit-reveal protocol can now run every N epochs for additional entropy injection
- **Configurable Epoch Limits**: `MaxMessagesPerEpoch` can be reduced from 33 to increase ratchet frequency
- **Defense Against Weak RNG**: Independent entropy from both parties protects against compromised random number generators

#### New Configuration Options
| Parameter | Description | Default |
|-----------|-------------|---------|
| `Enabled` | Activate paranoid mode | `true` |
| `KoReenhanceInterval` | Epochs between Ko re-enhancement (0 = never) | `10` |
| `MaxMessagesPerEpoch` | Messages before mandatory ratchet (1-33) | `16` |

#### Go API Additions
- `ParanoidConfig` struct with `Validate()` and `DefaultParanoidConfig()`
- `Session.SetParanoidMode(config)` - Enable paranoid mode
- `Session.GetParanoidConfig()` - Get current configuration
- `Session.IsParanoidMode()` - Check if paranoid mode is active
- `Session.NeedsKoReenhancement()` - Check if Ko re-enhancement is pending
- `Session.KoStartReenhancement()` - Start Ko re-enhancement after ratchet
- `Session.KoProcessReenhanceCommit()` - Process peer's re-enhancement commit
- `Session.KoFinalizeReenhancement()` - Finalize Ko re-enhancement

#### Rust API Additions
- `ParanoidConfig` struct with `new()`, `default()`, and `validate()`
- `Session::set_paranoid_mode(config)` - Enable paranoid mode
- `Session::get_paranoid_config()` - Get current configuration
- `Session::is_paranoid_mode()` - Check if paranoid mode is active
- `Session::needs_ko_reenhancement()` - Check if Ko re-enhancement is pending
- `Session::ko_start_reenhancement()` - Start Ko re-enhancement
- `Session::ko_process_reenhance_commit()` - Process peer's commit
- `Session::ko_finalize_reenhancement()` - Finalize re-enhancement
- `Dice52Error::ConfigError` - New error variant for configuration errors

### Changed

- `MaxMessagesPerEpoch` constant renamed to `DefaultMaxMessagesPerEpoch` (old name kept for compatibility)
- Session now tracks `lastKoEnhancedEpoch` for paranoid mode timing
- Ratchet function now checks for pending Ko re-enhancement

### Documentation

- RFC updated with Section 7.2 covering paranoid mode specification
- README updated with paranoid mode examples for both Go and Rust
- New configuration tables in documentation

### Security

- Ko re-enhancement uses separate AAD strings (`ko-reenhance-commit`, `ko-reenhance-reveal`) to distinguish from initial enhancement
- Shared secret from ratchet is stored only when paranoid mode requires it
- State is properly cleared after re-enhancement completes

---

## [0.1.0] - 2024-12-21

### Added

#### Core Protocol
- **Dice52-PQ Protocol**: Post-quantum authenticated ratcheting secure messaging protocol
- **RFC Specification**: Complete protocol specification in RFC-style document (`rfc-dice52-pq-protocol.md`)

#### Cryptographic Primitives
- **ML-KEM-768 (Kyber)**: Post-quantum key encapsulation mechanism
- **ML-DSA-65 (Dilithium mode3)**: Post-quantum digital signatures for authentication
- **HKDF-SHA-256**: Key derivation function for all key material
- **ChaCha20-Poly1305**: Authenticated encryption for message confidentiality

#### Key Features
- **Forward Secrecy**: Via KEM-based ratcheting mechanism
- **Post-Compromise Security**: Session recovery through ratchet updates
- **Quantum Resistance**: Protection against "harvest now, decrypt later" attacks
- **Per-Message Fresh Keys**: Unique encryption key for every message
- **Deterministic Key Ordering (Ko)**: Hidden ordering key influencing all derivations

#### Ko Enhancement Protocol
- **Commit-Reveal Phase**: Two-phase protocol for Ko enhancement
- **Independent Entropy**: Both parties contribute randomness to final Ko
- **Defense-in-Depth**: Protection against single-point-of-failure KEM compromise
- **Contribution Fairness**: Neither party can unilaterally bias the ordering key

#### Session Management
- **Authenticated Handshake**: Signed KEM encapsulation for session establishment
- **Chain Key Management**: Separate sending (`CKs`) and receiving (`CKr`) chains
- **Epoch-Based Rekeying**: 33-message limit per epoch with mandatory ratchet
- **Replay Protection**: Monotonic message counters and epoch verification

#### Go Implementation (`pkg/dice52/`)
- `types.go`: Constants and type definitions
- `kdf.go`: Key derivation functions (HKDF-based)
- `handshake.go`: Authenticated handshake protocol
- `crypto.go`: ChaCha20-Poly1305 encryption/decryption
- `session.go`: Session state management and Ko enhancement
- `ko_enhancement_test.go`: Test suite for Ko enhancement

#### Rust Implementation (`src/`)
- `lib.rs`: Library entry point and public API
- `types.rs`: Constants, types, and message structures
- `kdf.rs`: Key derivation functions
- `handshake.rs`: Handshake protocol implementation
- `crypto.rs`: AEAD encryption utilities
- `session.rs`: Session management with Ko enhancement
- `error.rs`: Error types and handling

#### Developer Tools
- **Go Demo**: `cmd/dice52/main.go` - Example usage
- **Rust Demo**: `src/bin/dice52.rs` - Example usage
- **Makefile**: Build targets for both Go and Rust
- **Benchmarks**: Rust benchmarks in `benches/benchmarks.rs`

#### Dependencies

**Go:**
- `github.com/cloudflare/circl` - Post-quantum cryptography (Kyber, Dilithium)
- `golang.org/x/crypto` - Cryptographic utilities

**Rust:**
- `pqcrypto-kyber` - ML-KEM implementation
- `pqcrypto-dilithium` - ML-DSA implementation
- `chacha20poly1305` - AEAD encryption
- `hkdf` / `sha2` - Key derivation
- `rand` - Secure random number generation

### Security

- All cryptographic operations use constant-time implementations where available
- Secret key material is designed for prompt erasure after use
- Commit verification uses constant-time comparison
- Sessions abort on any verification failure

---

[0.3.1]: https://github.com/dryoc/dice52/releases/tag/0.3.1
[0.3.0]: https://github.com/dryoc/dice52/releases/tag/0.3.0
[0.2.0]: https://github.com/dryoc/dice52/releases/tag/0.2.0
[0.1.10]: https://github.com/dryoc/dice52/releases/tag/v0.1.10
[0.1.9]: https://github.com/dryoc/dice52/releases/tag/v0.1.9
[0.1.8]: https://github.com/dryoc/dice52/releases/tag/v0.1.8
[0.1.7]: https://github.com/dryoc/dice52/releases/tag/v0.1.7
[0.1.6]: https://github.com/dryoc/dice52/releases/tag/v0.1.6
[0.1.5]: https://github.com/dryoc/dice52/releases/tag/v0.1.5
[0.1.0]: https://github.com/dryoc/dice52/releases/tag/v0.1.0

