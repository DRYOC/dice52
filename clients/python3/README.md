# Dice52-PQ Python Implementation

A Python 3 implementation of the Dice52-PQ post-quantum ratcheting protocol.

## Requirements

- Python 3.9+
- kyber-py (pure Python ML-KEM/Kyber implementation)
- dilithium-py (pure Python ML-DSA/Dilithium implementation)
- pycryptodome (for ChaCha20-Poly1305, HKDF, SHA-256)

## Installation

```bash
# Create virtual environment (recommended)
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Install the package
pip install -e .
```

Or using the Makefile:

```bash
make install
```

## Usage

### Demo

```bash
python -m dice52.demo
# or
make demo
```

### Library Usage

```python
from dice52 import (
    Session,
    generate_kem_keypair,
    generate_identity,
    generate_x25519_keypair,
    sign_prekeys,
    initiator_handshake,
    responder_handshake,
    derive_initial_keys,
    init_chain_keys,
    rand_bytes,
    PSK_LEN,
)

# Generate key pairs
kem_pub_a, kem_priv_a = generate_kem_keypair()
kem_pub_b, kem_priv_b = generate_kem_keypair()
ecdh_pub_a, ecdh_priv_a = generate_x25519_keypair()
ecdh_pub_b, ecdh_priv_b = generate_x25519_keypair()

# Hybrid identity keys (Dilithium3 + Ed25519): a signature needs both
# halves to verify
id_pub_a, id_priv_a = generate_identity()
id_pub_b, id_priv_b = generate_identity()

# Bob signs his prekeys with his identity key
prekey_sig = sign_prekeys(id_priv_b, kem_pub_b, ecdh_pub_b)

# Alice verifies Bob's prekeys, encapsulates to them (Kyber + X25519)
# and signs the handshake transcript
hs_msg, ss_alice, _ = initiator_handshake(
    kem_pub_b, ecdh_pub_b, prekey_sig, id_pub_b, id_priv_a, id_pub_a
)

# Bob verifies Alice's signature and derives the same handshake secret
ss_bob = responder_handshake(
    hs_msg, kem_priv_b, kem_pub_b, ecdh_priv_b, ecdh_pub_b, id_pub_a, id_pub_b
)

# Pre-shared key that seeds Ko. Both sides already hold it: exchanged out
# of band, or exported from an earlier session with export_resumption_psk.
# Omit it to run without one.
psk = rand_bytes(PSK_LEN)

# Derive session keys
rk_alice, ko_alice = derive_initial_keys(ss_alice, psk)
cks_alice, ckr_alice = init_chain_keys(rk_alice, ko_alice)

rk_bob, ko_bob = derive_initial_keys(ss_bob, psk)
cks_bob, ckr_bob = init_chain_keys(rk_bob, ko_bob)

# Create sessions
alice = Session(
    session_id=1,
    rk=rk_alice,
    ko=ko_alice,
    cks=cks_alice,
    ckr=ckr_alice,
    kem_pub=kem_pub_a,
    kem_priv=kem_priv_a,
    id_pub=id_pub_a,
    id_priv=id_priv_a,
    peer_id=id_pub_b,
    is_initiator=True,
    ecdh_pub=ecdh_pub_a,
    ecdh_priv=ecdh_priv_a,
    peer_ecdh_pub=ecdh_pub_b,
)

bob = Session(
    session_id=1,
    rk=rk_bob,
    ko=ko_bob,
    cks=ckr_bob,  # Swapped!
    ckr=cks_bob,  # Swapped!
    kem_pub=kem_pub_b,
    kem_priv=kem_priv_b,
    id_pub=id_pub_b,
    id_priv=id_priv_b,
    peer_id=id_pub_a,
    is_initiator=False,
    ecdh_pub=ecdh_pub_b,
    ecdh_priv=ecdh_priv_b,
    peer_ecdh_pub=ecdh_pub_a,
)

# Ko enhancement: mix fresh randomness from both parties into Ko.
# It must complete before the first message: send refuses until it has.
alice_commit = alice.ko_start_enhancement()
bob_commit = bob.ko_start_enhancement()
alice_reveal = alice.ko_process_commit(bob_commit)
bob_reveal = bob.ko_process_commit(alice_commit)
alice.ko_finalize(bob_reveal)
bob.ko_finalize(alice_reveal)

# Send messages
msg = alice.send(b"Hello, quantum-safe world!")
plaintext = bob.receive(msg)
print(plaintext.decode())  # "Hello, quantum-safe world!"
```

## Testing

```bash
make test
```

## Warning

This is an experimental protocol implementation. Do NOT use in production systems.
