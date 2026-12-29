//! Dice52 Demo - Quantum-safe ratchet protocol demonstration with hybrid KEM

use dice52::{
    derive_initial_keys, generate_identity, generate_kem_keypair, generate_x25519_keypair,
    init_chain_keys, initiator_handshake, rand_bytes, responder_handshake, sign_prekeys, Session,
    PSK_LEN,
};

fn main() {
    println!("=== Dice52 PQ Ratchet Demo ===\n");

    // Generate ML-KEM KEM key pairs for Alice and Bob
    println!("Generating ML-KEM-768 key pairs...");
    let (kem_pub_a, kem_priv_a) = generate_kem_keypair();
    let (kem_pub_b, kem_priv_b) = generate_kem_keypair();

    // Generate X25519 key pairs for hybrid KEM
    println!("Generating X25519 key pairs...");
    let (ecdh_pub_a, ecdh_priv_a) = generate_x25519_keypair();
    let (ecdh_pub_b, ecdh_priv_b) = generate_x25519_keypair();

    // Generate hybrid identity keys: a signature needs both halves to verify
    println!("Generating hybrid identity keys (ML-DSA-65 + Ed25519)...");
    let (id_pub_a, id_priv_a) = generate_identity();
    let (id_pub_b, id_priv_b) = generate_identity();

    // Section 4.1: Bob signs his prekeys with his identity key
    println!("\nBob signing his prekeys...");
    let prekey_sig = sign_prekeys(&id_priv_b, &kem_pub_b, &ecdh_pub_b);

    // Section 6.2: Alice verifies Bob's prekeys, encapsulates to them
    // (ML-KEM + X25519) and signs the handshake transcript
    println!("Alice performing authenticated hybrid handshake...");
    let (hs_msg, ss_alice, _ecdh_priv) = initiator_handshake(
        &kem_pub_b,
        &ecdh_pub_b,
        &prekey_sig,
        &id_pub_b,
        &id_priv_a,
        &id_pub_a,
    )
    .expect("Initiator handshake failed");

    // Section 6.3: Bob verifies Alice's signature and decapsulates
    println!("Bob verifying and completing the handshake...");
    let ss_bob = responder_handshake(
        &hs_msg,
        &kem_priv_b,
        &kem_pub_b,
        &ecdh_priv_b,
        &ecdh_pub_b,
        &id_pub_a,
        &id_pub_b,
    )
    .expect("Responder handshake failed");

    // Verify shared secrets match
    assert_eq!(ss_alice, ss_bob, "Handshake secrets should match!");
    println!("✓ Handshake secrets match!");

    // Section 7: Derive RK and Ko. The pre-shared key seeds Ko, so the
    // session stays secret even if the hybrid KEM is broken. In a real
    // deployment it is exchanged out of band at pairing, or exported from
    // an earlier session with export_resumption_psk.
    println!("\nDeriving initial keys (Ko seeded by a pre-shared key)...");
    let psk = rand_bytes(PSK_LEN);
    let (rk_alice, ko_alice) =
        derive_initial_keys(&ss_alice, Some(&psk)).expect("Key derivation failed");
    let (rk_bob, ko_bob) = derive_initial_keys(&ss_bob, Some(&psk)).expect("Key derivation failed");

    // Section 8: Initialize chain keys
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
        ecdh_pub_b.clone(),
        id_pub_a.clone(),
        id_priv_a,
        id_pub_b.clone(),
        true, // Alice is initiator
    );

    // Bob's send = Alice's receive, Bob's receive = Alice's send
    let bob = Session::new_with_ecdh(
        1,
        rk_bob,
        ko_bob,
        ckr_bob, // Bob's send = Alice's receive
        cks_bob, // Bob's receive = Alice's send
        kem_pub_b,
        kem_priv_b,
        ecdh_pub_b.clone(),
        ecdh_priv_b,
        ecdh_pub_a,
        id_pub_b,
        id_priv_b,
        id_pub_a,
        false, // Bob is responder
    );

    // Section 7.1: Ko enhancement (commit-reveal). Each side encrypts under
    // its own direction key, so neither party can choose Ko alone. It must
    // complete before the first message: send refuses until it has.
    println!("\n--- Ko Enhancement ---");
    let alice_commit = alice.ko_start_enhancement().expect("Ko enhancement failed");
    let bob_commit = bob.ko_start_enhancement().expect("Ko enhancement failed");
    let alice_reveal = alice
        .ko_process_commit(&bob_commit)
        .expect("Ko enhancement failed");
    let bob_reveal = bob
        .ko_process_commit(&alice_commit)
        .expect("Ko enhancement failed");
    alice
        .ko_finalize(&bob_reveal)
        .expect("Ko enhancement failed");
    bob.ko_finalize(&alice_reveal)
        .expect("Ko enhancement failed");
    println!("✓ Ko enhanced with entropy from both parties");

    // Exchange messages
    println!("\n--- Message Exchange ---");

    let messages = [
        "Hello Bob! This is quantum-safe.",
        "Ready for the post-quantum era?",
        "Harvest now, decrypt never!",
    ];

    for (i, plaintext) in messages.iter().enumerate() {
        println!("\nAlice sends: \"{}\"", plaintext);
        let msg = alice.send(plaintext.as_bytes()).expect("Send failed");
        println!(
            "  Encrypted header: {}...",
            &msg.header[..40.min(msg.header.len())]
        );
        println!(
            "  Encrypted body: {}...",
            &msg.body[..40.min(msg.body.len())]
        );

        let decrypted = bob.receive(&msg).expect("Receive failed");
        let decrypted_str = String::from_utf8_lossy(&decrypted);
        println!("Bob receives: \"{}\"", decrypted_str);

        assert_eq!(
            plaintext.as_bytes(),
            &decrypted[..],
            "Message {} mismatch!",
            i
        );
    }

    println!("\n✓ All messages exchanged successfully!");

    // Demonstrate hybrid ratcheting
    println!("\n--- Hybrid PQ Ratchet ---");
    println!("Alice initiating hybrid ratchet...");
    let ratchet_msg = alice.initiate_ratchet().expect("Ratchet initiation failed");
    println!(
        "  ML-KEM public key size: {} bytes",
        ratchet_msg.pub_key.as_ref().unwrap().len()
    );
    if let Some(ecdh_pub) = &ratchet_msg.ecdh_pub {
        println!("  X25519 public key size: {} bytes", ecdh_pub.len());
    }
    println!(
        "  Signature size: {} bytes",
        ratchet_msg.sig.as_ref().unwrap().len()
    );

    println!("Bob responding to hybrid ratchet...");
    let response = bob
        .respond_ratchet(&ratchet_msg)
        .expect("Ratchet response failed");
    println!(
        "  ML-KEM ciphertext size: {} bytes",
        response.ct.as_ref().unwrap().len()
    );
    println!(
        "  Key confirmation tag size: {} bytes",
        response.confirm.as_ref().unwrap().len()
    );

    println!("Alice finalizing hybrid ratchet...");
    alice
        .finalize_ratchet(&response)
        .expect("Ratchet finalization failed");

    println!("✓ Hybrid ratchet complete! New epoch: {}", alice.epoch());

    // Send message after ratchet
    println!("\n--- Post-Ratchet Message ---");
    let post_ratchet_msg = "This message uses new hybrid keys!";
    println!("Alice sends: \"{}\"", post_ratchet_msg);
    let msg = alice
        .send(post_ratchet_msg.as_bytes())
        .expect("Send failed");
    let decrypted = bob.receive(&msg).expect("Receive failed");
    println!("Bob receives: \"{}\"", String::from_utf8_lossy(&decrypted));

    println!("\n=== Demo Complete ===");
}
