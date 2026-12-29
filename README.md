# Dice52-PQ Ratchet Protocol

![Logo](./logo/dice52-logo.png)

> ⚠️ **EXPERIMENTAL PROTOCOL** — Dice52-PQ is an experimental research protocol. It has not been audited, formally verified, or standardized. Do not use in production systems without independent security review.

Dice52 explores **entropy-robust post-quantum ratcheting** for secure channels. It is a key agreement protocol that uses a **hybrid KEM** (ML-KEM-768 + X25519) and **hybrid signatures** (ML-DSA-65 + Ed25519) to achieve quantum-resistant authenticated key exchange with classical security as a defense-in-depth.

**Goal:** A post-quantum, authenticated, forward-secret, per-message-key encryption protocol that preserves Dice52's Ko ordering concept.

**Hybrid KEM:** The shared secret remains secure provided at least one of the component KEMs (ML-KEM or X25519) remains secure. This follows the industry-standard approach used in TLS 1.3 hybrids, Signal PQ experiments, and OpenSSH PQ mode.

**Hybrid signatures:** A signature is accepted only if its ML-DSA half and its Ed25519 half both verify, so authentication holds provided at least one of the two signature schemes remains unforgeable.

**Standard algorithms, tested across clients:** All four clients implement ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204), and an [interoperability test](#interoperability-test) runs whole sessions between every pair of them.

**Pre-shared key:** An optional 32-byte pre-shared key seeds the ordering key Ko, which keys every later derivation. With it, a session stays secret even if the hybrid KEM is broken, because that protection rests on no public-key assumption.

--------------------------------

**Available in:**
- [Go](./clients/golang/) ([example](./clients/golang/cmd/dice52/main.go))
- [Rust](./clients/rust/) ([example](./clients/rust/src/bin/dice52.rs))
- [Python 3](./clients/python3/) ([example](./clients/python3/dice52/demo.py))
- [Java](./clients/java/) ([example](./clients/java/src/main/java/io/dice52/Demo.java))

--------------------------------

## Status

| Aspect | Status |
|--------|--------|
| Specification | Draft v3 — subject to breaking changes |
| Implementation | Reference quality — not production-hardened |
| Security Audit | **None** — awaiting independent review |
| Formal Analysis | **None** — symbolic/computational proofs pending |
| Standardization | Not submitted to any standards body |

---

## Non-Goals

Dice52 is explicitly **NOT**:

| ❌ Non-Goal | Explanation |
|------------|-------------|
| A VPN replacement | Dice52 is not WireGuard, OpenVPN, or IPsec. It does not handle routing, tunneling, or network-layer concerns. |
| A TLS replacement | Dice52 focuses on ratcheted messaging, not the full TLS handshake/record layer ecosystem. |
| A Signal replacement | While inspired by double-ratchet designs, Dice52 lacks the ecosystem, formal proofs, and battle-testing of Signal. |
| Production-ready | No security audit, no formal verification, no production deployments. |
| A complete messaging system | Dice52 is a cryptographic primitive layer, not a full application protocol. |


## Design Principles:

### Adversary assumptions

 - Can record all traffic forever ("harvest now, decrypt later")
 - Can inject, replay, and modify packets
 - May eventually possess a large-scale quantum computer
 - May compromise a party's device at some point (post-compromise recovery needed)

### Security goals

 - Confidentiality
 - Authentication
 - Forward secrecy
 - Post-compromise security
 - Quantum resistance
 - Deterministic but hidden key ordering (Ko)
 - Per-message fresh keys
 - **Pre-shared key**: Optional symmetric secret that seeds Ko, so secrecy does not rest on the KEM alone
 - **Identity binding**: Session keys are bound to both identity keys and to the responder's signed prekeys
 - **Ko Enhancement**: Fresh randomness from both parties; neither party can choose Ko alone
 - **Injection resistance**: A forged message or ratchet response is rejected and changes no session state


### Foundation:
Replace | With
---------|---------
X25519 only | **Hybrid KEM** (ML-KEM-768 + X25519)
Ed25519 only | **Hybrid signature** (ML-DSA-65 + Ed25519)
DH ratchet | Hybrid KEM ratchet, confirmed by a key confirmation tag

The hybrid KEM ensures security even if either ML-KEM or X25519 is broken individually. The hybrid signature does the same for authentication: forging one takes a break of both ML-DSA and Ed25519.

### Dice52-PQ Ratchet RFC Specification:

[RFC Dice52-PQ Ratchet Protocol Specification](./rfc-dice52-pq-protocol.md)

---

## Pre-Shared Key and the Ordering Key

`Ko` is the HKDF salt of every derivation after the handshake: chain keys, message keys, the ratchet and the commit-reveal keys. An optional 32-byte pre-shared key (PSK) seeds it (Section 7 of the RFC):

```
RK = HKDF(SS₀, "Dice52-RK")
Ko = HKDF(IKM = RK, salt = PSK, "Dice52-Ko")
```

| | Without a PSK | With a PSK |
|---|---|---|
| To read a recorded session, an attacker must | Break ML-KEM and X25519 | Break ML-KEM and X25519 **and** obtain the PSK |
| The extra protection rests on | — | HKDF only (symmetric, no public-key assumption) |

The PSK must reach both parties over a channel that does not depend on the KEM: out of band at pairing, by provisioning, or exported from an earlier session (`ExportResumptionPSK`, Section 7.3 of the RFC).

---

## Ko Enhancement Protocol

The Ko Enhancement Phase (Section 7.1 of the RFC) mixes fresh randomness from both parties into the ordering key.

### Why Ko Enhancement?

| Without Enhancement | With Enhancement |
|---------------------|------------------|
| Ko fixed by the handshake and the PSK | Ko includes fresh randomness from both parties |
| One party's randomness can determine Ko | Neither party can choose Ko alone (commit-reveal) |
| Key agreement unconfirmed | Both parties prove they derived the same keys |

The enhancement does not by itself protect against a break of the KEM: the contributions travel under keys derived from `RK` and `Ko`. That protection comes from the PSK.

The enhancement must complete before the first message. Sending returns an error until it has, so no message goes to a peer that could not derive the session keys.

### Protocol Flow

```
Alice (Initiator)                    Bob (Responder)
     |                                    |
     |--- KoCommitMessage (encrypted) --->|
     |<--- KoCommitMessage (encrypted) ---|
     |                                    |
     |--- KoRevealMessage (encrypted) --->|
     |<--- KoRevealMessage (encrypted) ---|
     |                                    |
     | [verify commit, derive enhanced Ko]|
     |                                    |
     |=== Session ready with enhanced Ko ==|
```

Each party encrypts its commit and reveal under its own direction key, so the two parties never share a key and nonce, and a message reflected back to its sender is rejected.

The enhanced Ko is computed as:
```
Ko = HKDF(IKM = R_alice || R_bob, salt = Ko, "Dice52-Ko-Enhanced")
```

---

## Paranoid Mode (Section 7.2)

Paranoid mode provides additional security guarantees for high-security applications:

| Feature | Standard Mode | Paranoid Mode |
|---------|---------------|---------------|
| Ko Enhancement | Once at session start | Periodic re-enhancement every N epochs |
| Messages per epoch | 33 | Configurable (1-33, default 16) |
| Ratchet frequency | Every 33 messages | More frequent |
| Latency | Lower | Higher (extra round-trips) |

### Configuration

| Parameter | Description | Default |
|-----------|-------------|---------|
| `Enabled` | Activate paranoid mode | `true` |
| `KoReenhanceInterval` | Epochs between Ko re-enhancement | `10` |
| `MaxMessagesPerEpoch` | Messages before mandatory ratchet | `16` |

### Go Example

```go
// Enable paranoid mode with default settings
alice.SetParanoidMode(dice52.DefaultParanoidConfig())

// Or customize the configuration
config := dice52.ParanoidConfig{
    Enabled:             true,
    KoReenhanceInterval: 5,   // Re-enhance Ko every 5 epochs
    MaxMessagesPerEpoch: 10,  // Ratchet every 10 messages
}
alice.SetParanoidMode(config)

// After ratchet, check if Ko re-enhancement is needed
if alice.NeedsKoReenhancement() {
    aliceCommit, _ := alice.KoStartReenhancement()
    bobCommit, _ := bob.KoStartReenhancement()
    
    aliceReveal, _ := alice.KoProcessReenhanceCommit(bobCommit)
    bobReveal, _ := bob.KoProcessReenhanceCommit(aliceCommit)
    
    alice.KoFinalizeReenhancement(bobReveal)
    bob.KoFinalizeReenhancement(aliceReveal)
}
```

### Rust Example

```rust
use dice52::ParanoidConfig;

// Enable paranoid mode with default settings
alice.set_paranoid_mode(ParanoidConfig::new())?;

// Or customize the configuration
let config = ParanoidConfig {
    enabled: true,
    ko_reenhance_interval: 5,   // Re-enhance Ko every 5 epochs
    max_messages_per_epoch: 10, // Ratchet every 10 messages
};
alice.set_paranoid_mode(config)?;

// After ratchet, check if Ko re-enhancement is needed
if alice.needs_ko_reenhancement() {
    let alice_commit = alice.ko_start_reenhancement()?;
    let bob_commit = bob.ko_start_reenhancement()?;
    
    let alice_reveal = alice.ko_process_reenhance_commit(&bob_commit)?;
    let bob_reveal = bob.ko_process_reenhance_commit(&alice_commit)?;
    
    alice.ko_finalize_reenhancement(&bob_reveal)?;
    bob.ko_finalize_reenhancement(&alice_reveal)?;
}
```

---

## Go Library

### Installation

```bash
go get github.com/dryoc/dice52/clients/golang
```

The Go module lives in `clients/golang`, so that directory is part of its path.

### Usage

Import the package in your Go code:

```go
import "github.com/dryoc/dice52/clients/golang/pkg/dice52"
```

#### Example: Establishing a Session with the Authenticated Hybrid Handshake

```go
package main

import (
	"fmt"

	"github.com/dryoc/dice52/clients/golang/pkg/dice52"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
)

func main() {
	// Generate ML-KEM KEM key pairs for Alice and Bob
	pubA, privA, _ := mlkem768.Scheme().GenerateKeyPair()
	pubB, privB, _ := mlkem768.Scheme().GenerateKeyPair()

	kemPubA := pubA.(*mlkem768.PublicKey)
	kemPrivA := privA.(*mlkem768.PrivateKey)
	kemPubB := pubB.(*mlkem768.PublicKey)
	kemPrivB := privB.(*mlkem768.PrivateKey)

	// Generate X25519 key pairs for Alice and Bob (hybrid KEM)
	ecdhPubA, ecdhPrivA, _ := dice52.GenerateX25519Keypair()
	ecdhPubB, ecdhPrivB, _ := dice52.GenerateX25519Keypair()

	// Generate hybrid identity key pairs (ML-DSA + Ed25519)
	idPubA, idPrivA, _ := dice52.GenerateIdentity()
	idPubB, idPrivB, _ := dice52.GenerateIdentity()

	// Bob signs his prekeys with his identity key
	prekeySig, _ := dice52.SignPrekeys(idPrivB, kemPubB, ecdhPubB)

	// Alice verifies Bob's prekeys, encapsulates to them (ML-KEM + X25519)
	// and signs the handshake transcript
	hsMsg, ssAlice, _, _ := dice52.InitiatorHandshake(kemPubB, ecdhPubB, prekeySig, idPubB, idPrivA, idPubA)

	// Bob verifies Alice's signature and derives the same handshake secret
	ssBob, _ := dice52.ResponderHandshake(hsMsg, kemPrivB, kemPubB, ecdhPrivB, ecdhPubB, idPubA, idPubB)

	// Pre-shared key that seeds Ko. Both sides already hold it: exchanged
	// out of band, or exported from an earlier session with
	// ExportResumptionPSK. Pass nil to run without one.
	psk := dice52.RandBytes(dice52.PSKLen)

	// Derive initial keys
	rkAlice, koAlice, _ := dice52.DeriveInitialKeys(ssAlice, psk)
	rkBob, koBob, _ := dice52.DeriveInitialKeys(ssBob, psk)

	// Initialize chain keys
	cksAlice, ckrAlice := dice52.InitChainKeys(rkAlice, koAlice)
	cksBob, ckrBob := dice52.InitChainKeys(rkBob, koBob)

	// Create sessions with X25519 keys for future ratchets
	alice := &dice52.Session{
		SessionID: 1,
		RK:        rkAlice,
		Ko:        koAlice,
		CKs:       cksAlice,
		CKr:       ckrAlice,
		KEMPub:    kemPubA,
		KEMPriv:   kemPrivA,
		ECDHPub:   ecdhPubA,
		ECDHPriv:  ecdhPrivA,
		PeerECDHPub: ecdhPubB,
		IDPriv:    idPrivA,
		IDPub:     idPubA,
		PeerID:    idPubB,
	}

	bob := &dice52.Session{
		SessionID: 1,
		RK:        rkBob,
		Ko:        koBob,
		CKs:       ckrBob, // Bob's send = Alice's receive
		CKr:       cksBob, // Bob's receive = Alice's send
		KEMPub:    kemPubB,
		KEMPriv:   kemPrivB,
		ECDHPub:   ecdhPubB,
		ECDHPriv:  ecdhPrivB,
		PeerECDHPub: ecdhPubA,
		IDPriv:    idPrivB,
		IDPub:     idPubB,
		PeerID:    idPubA,
	}

	// Ko Enhancement: mix fresh randomness from both parties into Ko.
	// Neither party can choose Ko alone. Send refuses until this completes.
	alice.SetInitiator(true)
	bob.SetInitiator(false)
	
	// Phase 1: Exchange commitments
	aliceCommit, _ := alice.KoStartEnhancement()
	bobCommit, _ := bob.KoStartEnhancement()
	
	// Phase 2: Exchange reveals
	aliceReveal, _ := alice.KoProcessCommit(bobCommit)
	bobReveal, _ := bob.KoProcessCommit(aliceCommit)
	
	// Phase 3: Finalize enhanced Ko
	alice.KoFinalize(bobReveal)
	bob.KoFinalize(aliceReveal)

	// Send encrypted message
	msg, _ := alice.Send([]byte("Quantum-safe hello"))
	pt, _ := bob.Receive(msg)
	fmt.Println(string(pt)) // "Quantum-safe hello"

	// Secret to use as the PSK of the next session with the same peer
	nextPSK := alice.ExportResumptionPSK()
	_ = nextPSK
}
```

### Running the Go Demo

```bash
make run
# or directly:
cd clients/golang && go run ./cmd/dice52
```

### Building Go

```bash
make build
# or directly:
cd clients/golang && go build ./...
```

---

## Rust Crate

### Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
dice52 = { git = "https://github.com/dryoc/dice52", subdirectory = "clients/rust" }
```

Or if published to crates.io:

```toml
[dependencies]
dice52 = "0.1"
```

### Usage with the Authenticated Hybrid Handshake

```rust
use dice52::{
    Session, derive_initial_keys, init_chain_keys,
    generate_identity, generate_kem_keypair, generate_x25519_keypair,
    initiator_handshake, responder_handshake, sign_prekeys, rand_bytes, PSK_LEN,
};

fn main() {
    // Generate ML-KEM KEM key pairs for Alice and Bob
    let (kem_pub_a, kem_priv_a) = generate_kem_keypair();
    let (kem_pub_b, kem_priv_b) = generate_kem_keypair();

    // Generate X25519 key pairs for Alice and Bob (hybrid KEM)
    let (ecdh_pub_a, ecdh_priv_a) = generate_x25519_keypair();
    let (ecdh_pub_b, ecdh_priv_b) = generate_x25519_keypair();

    // Generate hybrid identity key pairs (ML-DSA + Ed25519)
    let (id_pub_a, id_priv_a) = generate_identity();
    let (id_pub_b, id_priv_b) = generate_identity();

    // Bob signs his prekeys with his identity key
    let prekey_sig = sign_prekeys(&id_priv_b, &kem_pub_b, &ecdh_pub_b);

    // Alice verifies Bob's prekeys, encapsulates to them (ML-KEM + X25519)
    // and signs the handshake transcript
    let (hs_msg, ss_alice, _) = initiator_handshake(
        &kem_pub_b,
        &ecdh_pub_b,
        &prekey_sig,
        &id_pub_b,
        &id_priv_a,
        &id_pub_a,
    ).unwrap();

    // Bob verifies Alice's signature and derives the same handshake secret
    let ss_bob = responder_handshake(
        &hs_msg,
        &kem_priv_b,
        &kem_pub_b,
        &ecdh_priv_b,
        &ecdh_pub_b,
        &id_pub_a,
        &id_pub_b,
    ).unwrap();

    // Pre-shared key that seeds Ko. Both sides already hold it: exchanged
    // out of band, or exported from an earlier session with
    // export_resumption_psk. Pass None to run without one.
    let psk = rand_bytes(PSK_LEN);

    // Derive initial keys
    let (rk_alice, ko_alice) = derive_initial_keys(&ss_alice, Some(&psk)).unwrap();
    let (rk_bob, ko_bob) = derive_initial_keys(&ss_bob, Some(&psk)).unwrap();

    // Initialize chain keys
    let (cks_alice, ckr_alice) = init_chain_keys(&rk_alice, &ko_alice);
    let (cks_bob, ckr_bob) = init_chain_keys(&rk_bob, &ko_bob);

    // Create sessions with X25519 keys for future hybrid ratchets
    let alice = Session::new_with_ecdh(
        1,
        rk_alice,
        ko_alice,
        cks_alice,
        ckr_alice,
        kem_pub_a,
        kem_priv_a,
        ecdh_pub_a.clone(),
        ecdh_priv_a,
        ecdh_pub_b.clone(), // Peer's X25519 public key
        id_pub_a.clone(),
        id_priv_a,
        id_pub_b.clone(),
        true,  // Alice is initiator
    );

    // Bob's send = Alice's receive
    let bob = Session::new_with_ecdh(
        1,
        rk_bob,
        ko_bob,
        ckr_bob,  // Bob's send = Alice's receive
        cks_bob,  // Bob's receive = Alice's send
        kem_pub_b,
        kem_priv_b,
        ecdh_pub_b,
        ecdh_priv_b,
        ecdh_pub_a, // Peer's X25519 public key
        id_pub_b,
        id_priv_b,
        id_pub_a,
        false,  // Bob is responder
    );

    // Ko Enhancement: mix fresh randomness from both parties into Ko.
    // Neither party can choose Ko alone. send refuses until this completes.
    
    // Phase 1: Exchange commitments
    let alice_commit = alice.ko_start_enhancement().unwrap();
    let bob_commit = bob.ko_start_enhancement().unwrap();
    
    // Phase 2: Exchange reveals
    let alice_reveal = alice.ko_process_commit(&bob_commit).unwrap();
    let bob_reveal = bob.ko_process_commit(&alice_commit).unwrap();
    
    // Phase 3: Finalize enhanced Ko
    alice.ko_finalize(&bob_reveal).unwrap();
    bob.ko_finalize(&alice_reveal).unwrap();

    // Send encrypted message
    let msg = alice.send(b"Quantum-safe hello").unwrap();
    let pt = bob.receive(&msg).unwrap();
    println!("{}", String::from_utf8_lossy(&pt)); // "Quantum-safe hello"

    // Secret to use as the PSK of the next session with the same peer
    let _next_psk = alice.export_resumption_psk();
}
```

### Running the Rust Demo

```bash
make rust-run
# or directly:
cd clients/rust && cargo run --bin dice52-demo
```

### Building Rust

```bash
make rust-build
# or directly:
cd clients/rust && cargo build --release
```

### Running Tests

```bash
make rust-test
# or directly:
cd clients/rust && cargo test
```

---

## Interoperability Test

`interop/run.py` starts one client as the initiator and another as the responder and relays a whole session between them: handshake, Ko enhancement, messages in both directions, a lost message, a tampered message, and a ratchet offered by each side with a forged response. It does this for every ordered pair of clients, each client paired with itself included.

```bash
make -C clients/python3   # once: the Python client's virtual environment
make interop
```

Each client ships a small peer program for this: `cmd/interop` in Go, `dice52-interop` in Rust, `dice52.interop` in Python and `io.dice52.Interop` in Java. The commands they exchange are documented at the top of `interop/run.py`, so a new client only needs a peer to join the test.

---

## Project Structure

```
dice52/
├── clients/
│   ├── golang/                  # Go implementation
│   │   ├── cmd/dice52/          # Go executable demo
│   │   │   └── main.go
│   │   ├── cmd/interop/         # Go interop peer
│   │   │   └── main.go
│   │   ├── pkg/dice52/          # Go library code
│   │   │   ├── types.go         # Constants & types
│   │   │   ├── kdf.go           # Key derivation (HKDF)
│   │   │   ├── handshake.go     # Handshake protocol
│   │   │   ├── crypto.go        # ChaCha20-Poly1305 encryption
│   │   │   ├── session.go       # Session management
│   │   │   ├── ko_enhancement_test.go  # Ko enhancement tests
│   │   │   └── protocol_test.go # Handshake, PSK, ratchet and vector tests
│   │   ├── go.mod               # Go module
│   │   └── go.sum
│   ├── rust/                    # Rust implementation
│   │   ├── src/                 # Rust library code
│   │   │   ├── lib.rs           # Library entry point
│   │   │   ├── types.rs         # Constants & types
│   │   │   ├── kdf.rs           # Key derivation (HKDF)
│   │   │   ├── handshake.rs     # Handshake protocol
│   │   │   ├── crypto.rs        # ChaCha20-Poly1305 encryption
│   │   │   ├── session.rs       # Session management
│   │   │   ├── error.rs         # Error types
│   │   │   └── bin/
│   │   │       ├── dice52.rs    # Rust demo executable
│   │   │       └── interop.rs   # Rust interop peer
│   │   ├── benches/
│   │   │   └── benchmarks.rs    # Rust benchmarks
│   │   ├── Cargo.toml           # Rust crate manifest
│   │   └── Cargo.lock
│   ├── python3/                 # Python 3 implementation
│   │   ├── dice52/              # Python package
│   │   │   ├── __init__.py
│   │   │   ├── types.py         # Constants & types
│   │   │   ├── kdf.py           # Key derivation (HKDF)
│   │   │   ├── handshake.py     # Handshake protocol
│   │   │   ├── crypto.py        # ChaCha20-Poly1305 encryption
│   │   │   ├── session.py       # Session management
│   │   │   ├── demo.py          # Demo executable
│   │   │   └── interop.py       # Interop peer
│   │   ├── tests/               # Unit tests
│   │   ├── pyproject.toml       # Python package config
│   │   ├── requirements.txt     # Dependencies
│   │   └── Makefile
│   └── java/                    # Java implementation
│       ├── src/main/java/io/dice52/
│       │   ├── Types.java       # Constants & types
│       │   ├── Kdf.java         # Key derivation (HKDF)
│       │   ├── Handshake.java   # Handshake protocol
│       │   ├── Crypto.java      # ChaCha20-Poly1305 encryption
│       │   ├── Session.java     # Session management
│       │   ├── Demo.java        # Demo executable
│       │   └── Interop.java     # Interop peer
│       ├── src/test/java/       # Unit tests
│       ├── pom.xml              # Maven config
│       └── Makefile
├── interop/
│   └── run.py                   # Runs sessions between every pair of clients
├── Makefile                     # Build commands for Go/Rust
├── rfc-dice52-pq-protocol.md    # Protocol specification
└── README.md
```

## Makefile Targets

| Target | Description |
|--------|-------------|
| `make build` | Build Go binary |
| `make test` | Run Go tests |
| `make run` | Run Go demo |
| `make rust-build` | Build Rust release |
| `make rust-test` | Run Rust tests |
| `make rust-run` | Run Rust demo |
| `make rust-bench` | Run Rust benchmarks |
| `make all-build` | Build both Go and Rust |
| `make all-test` | Test both Go and Rust |
| `make all-clean` | Clean both Go and Rust |
| `make interop` | Run a session between every pair of clients |
