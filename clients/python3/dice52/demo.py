"""Dice52 Demo - Quantum-safe ratchet protocol demonstration with hybrid KEM."""

from .crypto import rand_bytes
from .handshake import (
    generate_kem_keypair,
    generate_identity,
    generate_x25519_keypair,
    sign_prekeys,
    initiator_handshake,
    responder_handshake,
)
from .kdf import derive_initial_keys, init_chain_keys
from .session import Session
from .types import PSK_LEN


def main():
    """Run the Dice52 demo with hybrid KEM."""
    print("=== Dice52 PQ Ratchet Demo (Python) ===\n")
    
    # Generate ML-KEM key pairs for Alice and Bob
    print("Generating ML-KEM-768 key pairs...")
    kem_pub_a, kem_priv_a = generate_kem_keypair()
    kem_pub_b, kem_priv_b = generate_kem_keypair()
    
    # Generate X25519 key pairs for hybrid KEM
    print("Generating X25519 key pairs...")
    ecdh_pub_a, ecdh_priv_a = generate_x25519_keypair()
    ecdh_pub_b, ecdh_priv_b = generate_x25519_keypair()
    
    # Generate hybrid identity keys: a signature needs both halves to verify
    print("Generating hybrid identity keys (ML-DSA-65 + Ed25519)...")
    id_pub_a, id_priv_a = generate_identity()
    id_pub_b, id_priv_b = generate_identity()
    
    # Section 4.1: Bob signs his prekeys with his identity key
    print("\nBob signing his prekeys...")
    prekey_sig = sign_prekeys(id_priv_b, kem_pub_b, ecdh_pub_b)

    # Section 6.2: Alice verifies Bob's prekeys, encapsulates to them
    # (ML-KEM + X25519) and signs the handshake transcript
    print("Alice performing authenticated hybrid handshake...")
    hs_msg, ss_alice, _ = initiator_handshake(
        kem_pub_b, ecdh_pub_b, prekey_sig, id_pub_b, id_priv_a, id_pub_a
    )

    # Section 6.3: Bob verifies Alice's signature and decapsulates
    print("Bob verifying and completing the handshake...")
    ss_bob = responder_handshake(
        hs_msg, kem_priv_b, kem_pub_b, ecdh_priv_b, ecdh_pub_b, id_pub_a, id_pub_b
    )

    # Verify shared secrets match
    assert ss_alice == ss_bob, "Handshake secrets should match!"
    print("✓ Handshake secrets match!")

    # Section 7: Derive RK and Ko. The pre-shared key seeds Ko, so the
    # session stays secret even if the hybrid KEM is broken. In a real
    # deployment it is exchanged out of band at pairing, or exported from
    # an earlier session with export_resumption_psk.
    print("\nDeriving initial keys (Ko seeded by a pre-shared key)...")
    psk = rand_bytes(PSK_LEN)
    rk_alice, ko_alice = derive_initial_keys(ss_alice, psk)
    rk_bob, ko_bob = derive_initial_keys(ss_bob, psk)

    # Section 8: Initialize chain keys
    cks_alice, ckr_alice = init_chain_keys(rk_alice, ko_alice)
    cks_bob, ckr_bob = init_chain_keys(rk_bob, ko_bob)
    
    # Create sessions with X25519 keys for future hybrid ratchets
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
    
    # Bob's send = Alice's receive, Bob's receive = Alice's send
    bob = Session(
        session_id=1,
        rk=rk_bob,
        ko=ko_bob,
        cks=ckr_bob,  # Bob's send = Alice's receive
        ckr=cks_bob,  # Bob's receive = Alice's send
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

    # Section 7.1: Ko enhancement (commit-reveal). Each side encrypts under
    # its own direction key, so neither party can choose Ko alone. It must
    # complete before the first message: send refuses until it has.
    print("\n--- Ko Enhancement ---")
    alice_commit = alice.ko_start_enhancement()
    bob_commit = bob.ko_start_enhancement()
    alice_reveal = alice.ko_process_commit(bob_commit)
    bob_reveal = bob.ko_process_commit(alice_commit)
    alice.ko_finalize(bob_reveal)
    bob.ko_finalize(alice_reveal)
    print("✓ Ko enhanced with entropy from both parties")

    # Exchange messages
    print("\n--- Message Exchange ---")
    
    messages = [
        "Hello Bob! This is quantum-safe.",
        "Ready for the post-quantum era?",
        "Harvest now, decrypt never!",
    ]
    
    for i, plaintext in enumerate(messages):
        print(f"\nAlice sends: \"{plaintext}\"")
        msg = alice.send(plaintext.encode())
        print(f"  Encrypted header: {msg.header[:40]}...")
        print(f"  Encrypted body: {msg.body[:40]}...")
        
        decrypted = bob.receive(msg)
        decrypted_str = decrypted.decode('utf-8')
        print(f"Bob receives: \"{decrypted_str}\"")
        
        assert plaintext.encode() == decrypted, f"Message {i} mismatch!"
    
    print("\n✓ All messages exchanged successfully!")
    
    # Demonstrate hybrid ratcheting
    print("\n--- Hybrid PQ Ratchet ---")
    print("Alice initiating hybrid ratchet...")
    ratchet_msg = alice.initiate_ratchet()
    print(f"  ML-KEM public key size: {len(ratchet_msg.pub_key)} bytes")
    if ratchet_msg.ecdh_pub:
        print(f"  X25519 public key size: {len(ratchet_msg.ecdh_pub)} bytes")
    print(f"  Signature size: {len(ratchet_msg.sig)} bytes")
    
    print("Bob responding to hybrid ratchet...")
    response = bob.respond_ratchet(ratchet_msg)
    print(f"  ML-KEM ciphertext size: {len(response.ct)} bytes")
    print(f"  Key confirmation tag size: {len(response.confirm)} bytes")
    
    print("Alice finalizing hybrid ratchet...")
    alice.finalize_ratchet(response)
    
    print(f"✓ Hybrid ratchet complete! New epoch: {alice.epoch}")
    
    # Send message after ratchet
    print("\n--- Post-Ratchet Message ---")
    post_ratchet_msg = "This message uses new hybrid keys!"
    print(f"Alice sends: \"{post_ratchet_msg}\"")
    msg = alice.send(post_ratchet_msg.encode())
    decrypted = bob.receive(msg)
    print(f"Bob receives: \"{decrypted.decode('utf-8')}\"")
    
    print("\n=== Demo Complete ===")


if __name__ == "__main__":
    main()
