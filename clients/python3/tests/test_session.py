"""Tests for Dice52 session functionality."""

from types import SimpleNamespace

import pytest
from dilithium_py.dilithium import Dilithium3
from dice52 import (
    PSK_LEN,
    ROLE_INITIATOR,
    ROLE_RESPONDER,
    SIG_CONTEXT_HANDSHAKE,
    HandshakeMessage,
    ParanoidConfig,
    Session,
    rand_bytes,
    generate_kem_keypair,
    generate_signing_keypair,
    generate_x25519_keypair,
    sign_prekeys,
    initiator_handshake,
    responder_handshake,
    initiator_hybrid_encapsulate,
    responder_hybrid_decapsulate,
    kem_context,
    derive_hybrid_shared_secret,
    transcript_hash,
    derive_handshake_secret,
    derive_ko,
    derive_initial_keys,
    init_chain_keys,
    ratchet_rk,
    ck_to_mk,
    derive_ko_commit_key,
    commit_entropy,
    verify_commit,
    derive_enhanced_ko,
    derive_resumption_psk,
)
from dice52.error import (
    DecryptionFailed,
    InvalidHandshakeSignature,
    InvalidRatchetSignature,
    KoEnhancementError,
)


def new_test_party():
    """Generate one party's long-term identity key and prekeys."""
    kem_pub, kem_priv = generate_kem_keypair()
    ecdh_pub, ecdh_priv = generate_x25519_keypair()
    id_pub, id_priv = generate_signing_keypair()
    return SimpleNamespace(
        kem_pub=kem_pub,
        kem_priv=kem_priv,
        ecdh_pub=ecdh_pub,
        ecdh_priv=ecdh_priv,
        id_pub=id_pub,
        id_priv=id_priv,
    )


def run_handshake(alice, bob):
    """
    Run the authenticated handshake from alice to bob and return the
    handshake secret each side derived.
    """
    prekey_sig = sign_prekeys(bob.id_priv, bob.kem_pub, bob.ecdh_pub)
    msg, ss_alice, _ = initiator_handshake(
        bob.kem_pub, bob.ecdh_pub, prekey_sig, bob.id_pub, alice.id_priv, alice.id_pub
    )
    ss_bob = responder_handshake(
        msg, bob.kem_priv, bob.kem_pub, bob.ecdh_priv, bob.ecdh_pub, alice.id_pub, bob.id_pub
    )
    return ss_alice, ss_bob


def new_test_session(party, peer, ss, psk, initiator):
    """Build one side's session from its handshake secret."""
    rk, ko = derive_initial_keys(ss, psk)
    cks, ckr = init_chain_keys(rk, ko)
    if not initiator:
        # Responder's send = initiator's receive
        cks, ckr = ckr, cks

    return Session(
        session_id=1,
        rk=rk,
        ko=ko,
        cks=cks,
        ckr=ckr,
        kem_pub=party.kem_pub,
        kem_priv=party.kem_priv,
        id_pub=party.id_pub,
        id_priv=party.id_priv,
        peer_id=peer.id_pub,
        is_initiator=initiator,
        ecdh_pub=party.ecdh_pub,
        ecdh_priv=party.ecdh_priv,
        peer_ecdh_pub=peer.ecdh_pub,
    )


def create_test_sessions(psk_alice=None, psk_bob=None):
    """
    Run the authenticated handshake and create a pair of test sessions.
    Each side gets its own PSK so tests can make them disagree.
    """
    a = new_test_party()
    b = new_test_party()
    ss_alice, ss_bob = run_handshake(a, b)

    alice = new_test_session(a, b, ss_alice, psk_alice, True)
    bob = new_test_session(b, a, ss_bob, psk_bob, False)
    return alice, bob


def run_ko_enhancement(alice, bob):
    """Run the full commit-reveal exchange between two sessions."""
    # Step 1: Both parties start enhancement and exchange commits
    alice_commit = alice.ko_start_enhancement()
    bob_commit = bob.ko_start_enhancement()

    # Step 2: Process received commits and create reveals
    alice_reveal = alice.ko_process_commit(bob_commit)
    bob_reveal = bob.ko_process_commit(alice_commit)

    # Step 3: Finalize with received reveals
    alice.ko_finalize(bob_reveal)
    bob.ko_finalize(alice_reveal)


def run_ratchet(a, b):
    """Run a full ratchet initiated by a."""
    ratchet_msg = a.initiate_ratchet()
    response = b.respond_ratchet(ratchet_msg)
    a.finalize_ratchet(response)


def exchange(sender, receiver, plaintext):
    """Send one message from sender to receiver and check it round-trips."""
    msg = sender.send(plaintext)
    assert receiver.receive(msg) == plaintext


def test_send_receive():
    """Test basic send/receive."""
    alice, bob = create_test_sessions()

    plaintext = b"Quantum-safe hello!"
    msg = alice.send(plaintext)
    decrypted = bob.receive(msg)

    assert decrypted == plaintext


def test_multiple_messages():
    """Test multiple messages."""
    alice, bob = create_test_sessions()

    for i in range(5):
        plaintext = f"Message {i}".encode()
        msg = alice.send(plaintext)
        decrypted = bob.receive(msg)
        assert decrypted == plaintext


def test_handshake_agreement():
    """Test that both parties derive the same handshake secret."""
    ss_alice, ss_bob = run_handshake(new_test_party(), new_test_party())

    assert ss_alice == ss_bob


def test_handshake_rejects_bad_prekey_signature():
    """Test that the initiator rejects prekeys the responder did not sign."""
    alice = new_test_party()
    bob = new_test_party()
    eve = new_test_party()

    # Prekeys signed by someone other than the claimed responder
    eve_sig = sign_prekeys(eve.id_priv, bob.kem_pub, bob.ecdh_pub)
    with pytest.raises(InvalidHandshakeSignature):
        initiator_handshake(bob.kem_pub, bob.ecdh_pub, eve_sig, bob.id_pub, alice.id_priv, alice.id_pub)

    # A valid signature must not cover substituted prekeys
    bob_sig = sign_prekeys(bob.id_priv, bob.kem_pub, bob.ecdh_pub)
    with pytest.raises(InvalidHandshakeSignature):
        initiator_handshake(bob.kem_pub, eve.ecdh_pub, bob_sig, bob.id_pub, alice.id_priv, alice.id_pub)
    with pytest.raises(InvalidHandshakeSignature):
        initiator_handshake(eve.kem_pub, bob.ecdh_pub, bob_sig, bob.id_pub, alice.id_priv, alice.id_pub)


def test_handshake_rejects_tampered_message():
    """Test that the responder rejects a tampered handshake message."""
    alice = new_test_party()
    bob = new_test_party()

    prekey_sig = sign_prekeys(bob.id_priv, bob.kem_pub, bob.ecdh_pub)
    msg, _, _ = initiator_handshake(
        bob.kem_pub, bob.ecdh_pub, prekey_sig, bob.id_pub, alice.id_priv, alice.id_pub
    )

    msg.ecdh_pub = bytes([msg.ecdh_pub[0] ^ 0x01]) + msg.ecdh_pub[1:]
    with pytest.raises(InvalidHandshakeSignature):
        responder_handshake(
            msg, bob.kem_priv, bob.kem_pub, bob.ecdh_priv, bob.ecdh_pub, alice.id_pub, bob.id_pub
        )


def test_handshake_binds_identities():
    """
    Test that an attacker who replaces Alice's signature with their own does
    not end up with Bob holding Alice's key under the attacker's name
    (unknown key-share).
    """
    alice = new_test_party()
    bob = new_test_party()
    eve = new_test_party()

    prekey_sig = sign_prekeys(bob.id_priv, bob.kem_pub, bob.ecdh_pub)
    msg, ss_alice, _ = initiator_handshake(
        bob.kem_pub, bob.ecdh_pub, prekey_sig, bob.id_pub, alice.id_priv, alice.id_pub
    )

    # Eve signs the same handshake values as herself
    th = transcript_hash(eve.id_pub, bob.id_pub, bob.kem_pub, bob.ecdh_pub, msg.kyber_ct, msg.ecdh_pub)
    forged = HandshakeMessage(
        kyber_ct=msg.kyber_ct,
        ecdh_pub=msg.ecdh_pub,
        sig=Dilithium3.sign(eve.id_priv, SIG_CONTEXT_HANDSHAKE + th),
    )

    # Bob accepts it as a handshake from Eve, but derives a different secret
    ss_bob = responder_handshake(
        forged, bob.kem_priv, bob.kem_pub, bob.ecdh_priv, bob.ecdh_pub, eve.id_pub, bob.id_pub
    )
    assert ss_alice != ss_bob


def test_hybrid_kem_binds_public_values():
    """Test the hybrid KEM round trip and its binding to the public values."""
    bob = new_test_party()
    other = new_test_party()

    ss, kyber_ct, ecdh_pub, _ = initiator_hybrid_encapsulate(bob.kem_pub, bob.ecdh_pub)
    ss_bob = responder_hybrid_decapsulate(
        bob.kem_priv, bob.kem_pub, bob.ecdh_priv, bob.ecdh_pub, kyber_ct, ecdh_pub
    )
    assert ss == ss_bob

    # The same component secrets under a different KEM context give a different key
    a = derive_hybrid_shared_secret(ss_bob, ss_bob, kem_context(b"pk", bob.ecdh_pub, kyber_ct, ecdh_pub))
    b = derive_hybrid_shared_secret(ss_bob, ss_bob, kem_context(b"pk", other.ecdh_pub, kyber_ct, ecdh_pub))
    assert a != b


def test_psk_seeds_ko():
    """Test that the PSK seeds Ko and leaves RK unchanged."""
    ss = bytes([1]) * 32
    psk = bytes([2]) * 32

    rk1, ko1 = derive_initial_keys(ss)
    rk2, ko2 = derive_initial_keys(ss, psk)
    assert rk1 == rk2
    assert ko1 != ko2

    # No PSK is the all-zero PSK
    _, ko3 = derive_initial_keys(ss, bytes(PSK_LEN))
    assert ko1 == ko3

    # A PSK of the wrong length is an error, not a silent downgrade
    with pytest.raises(ValueError):
        derive_initial_keys(ss, b"too short")


def test_session_with_psk():
    """Test a session seeded by a PSK, including a ratchet."""
    psk = rand_bytes(PSK_LEN)

    alice, bob = create_test_sessions(psk, psk)
    run_ko_enhancement(alice, bob)
    exchange(alice, bob, b"protected by the PSK")
    run_ratchet(alice, bob)
    exchange(alice, bob, b"still protected after a ratchet")


def test_session_with_mismatched_psk():
    """Test that decryption fails when the two sides hold different PSKs."""
    alice, bob = create_test_sessions(rand_bytes(PSK_LEN), rand_bytes(PSK_LEN))

    msg = alice.send(b"hello")
    with pytest.raises(DecryptionFailed):
        bob.receive(msg)


def test_psk_survives_handshake_secret_compromise():
    """
    Test that knowing the handshake secret is not enough to derive the keys:
    an attacker who recovers SS0 and holds no PSK computes a different Ko.
    """
    psk = rand_bytes(PSK_LEN)
    a = new_test_party()
    b = new_test_party()
    ss_alice, ss_bob = run_handshake(a, b)

    alice = new_test_session(a, b, ss_alice, psk, True)
    bob = new_test_session(b, a, ss_bob, psk, False)
    attacker = new_test_session(b, a, ss_bob, None, False)

    msg = alice.send(b"secret")
    with pytest.raises(DecryptionFailed):
        attacker.receive(msg)
    assert bob.receive(msg) == b"secret"


def test_ko_enhancement():
    """Test Ko enhancement protocol."""
    alice, bob = create_test_sessions()

    # Both sessions should start without Ko enhancement
    assert not alice.is_ko_enhanced()
    assert not bob.is_ko_enhanced()

    ko_before = alice._ko
    run_ko_enhancement(alice, bob)

    # Both sessions should now have the same enhanced Ko
    assert alice.is_ko_enhanced()
    assert bob.is_ko_enhanced()
    assert alice._ko == bob._ko
    assert alice._ko != ko_before

    # Verify they can still communicate
    exchange(alice, bob, b"Post-enhancement message!")

    # Starting again should fail (already enhanced)
    with pytest.raises(KoEnhancementError):
        alice.ko_start_enhancement()


def test_ko_enhancement_rejects_restart():
    """Test that Ko enhancement cannot be started twice."""
    alice, _bob = create_test_sessions()

    alice.ko_start_enhancement()

    # A second start would encrypt a second commit under the same key and nonce
    with pytest.raises(KoEnhancementError):
        alice.ko_start_enhancement()


def test_ko_enhancement_rejects_reflection():
    """Test that a party's own commit reflected back to it is rejected."""
    alice, _bob = create_test_sessions()

    alice_commit = alice.ko_start_enhancement()

    # An attacker returns Alice's own commit to her as if it were Bob's.
    # It was encrypted under Alice's key, so it must not open under Bob's.
    with pytest.raises(KoEnhancementError):
        alice.ko_process_commit(alice_commit)


def test_ko_enhancement_directions_use_different_keys():
    """Test that the two parties never encrypt under the same temporary key."""
    alice, bob = create_test_sessions()

    alice.ko_start_enhancement()
    bob.ko_start_enhancement()

    assert alice._ko_enhancement.tk != bob._ko_enhancement.tk
    assert alice._ko_enhancement.tk == bob._ko_enhancement.peer_tk
    assert bob._ko_enhancement.tk == alice._ko_enhancement.peer_tk


def test_commit_verify():
    """Test that a commitment is bound to entropy, session, role and epoch."""
    session_id = 12345
    epoch = 3
    entropy = bytes([42]) * 32
    commit = commit_entropy(session_id, ROLE_INITIATOR, epoch, entropy)

    assert verify_commit(session_id, ROLE_INITIATOR, epoch, entropy, commit)
    assert not verify_commit(session_id, ROLE_INITIATOR, epoch, bytes([99]) * 32, commit)
    assert not verify_commit(99999, ROLE_INITIATOR, epoch, entropy, commit)
    assert not verify_commit(session_id, ROLE_RESPONDER, epoch, entropy, commit)
    assert not verify_commit(session_id, ROLE_INITIATOR, epoch + 1, entropy, commit)


def test_ratchet():
    """Test PQ ratchet."""
    alice, bob = create_test_sessions()
    run_ko_enhancement(alice, bob)

    # Send some messages first
    for i in range(3):
        exchange(alice, bob, f"Pre-ratchet message {i}".encode())

    # Perform ratchet
    rk_before = alice._rk
    ko_before = alice._ko
    run_ratchet(alice, bob)

    assert alice.epoch == 1
    assert bob.epoch == 1

    # Both parties should derive the same new RK and Ko
    assert alice._rk == bob._rk
    assert alice._ko == bob._ko
    assert alice._rk != rk_before
    assert alice._ko != ko_before

    # Send messages after ratchet, in both directions
    exchange(alice, bob, b"Post-ratchet message!")
    exchange(bob, alice, b"and back")


def test_ratchet_signature_bound_to_epoch():
    """Test that a ratchet message replayed in the next epoch is rejected."""
    alice, bob = create_test_sessions()

    ratchet_msg = alice.initiate_ratchet()
    response = bob.respond_ratchet(ratchet_msg)
    alice.finalize_ratchet(response)

    # The same signed message replayed in the next epoch must be rejected
    with pytest.raises(InvalidRatchetSignature):
        bob.respond_ratchet(ratchet_msg)


def test_paranoid_reenhancement():
    """Test Ko re-enhancement in paranoid mode."""
    alice, bob = create_test_sessions()
    config = ParanoidConfig(enabled=True, ko_reenhance_interval=1, max_messages_per_epoch=16)
    alice.set_paranoid_mode(config)
    bob.set_paranoid_mode(config)

    run_ko_enhancement(alice, bob)
    run_ratchet(alice, bob)

    assert alice.needs_ko_reenhancement()
    assert bob.needs_ko_reenhancement()

    alice_commit = alice.ko_start_reenhancement()
    bob_commit = bob.ko_start_reenhancement()

    # A second start is rejected while one is in progress
    with pytest.raises(KoEnhancementError):
        alice.ko_start_reenhancement()

    # Reflection must fail here too
    with pytest.raises(KoEnhancementError):
        alice.ko_process_reenhance_commit(alice_commit)

    alice_reveal = alice.ko_process_reenhance_commit(bob_commit)
    bob_reveal = bob.ko_process_reenhance_commit(alice_commit)
    alice.ko_finalize_reenhancement(bob_reveal)
    bob.ko_finalize_reenhancement(alice_reveal)

    assert not alice.needs_ko_reenhancement()
    assert not bob.needs_ko_reenhancement()
    assert alice._ko == bob._ko
    exchange(alice, bob, b"after re-enhancement")


def test_resumption_psk():
    """Test the resumption PSK export."""
    alice, bob = create_test_sessions()
    run_ko_enhancement(alice, bob)

    psk_alice = alice.export_resumption_psk()
    psk_bob = bob.export_resumption_psk()
    assert len(psk_alice) == PSK_LEN
    assert psk_alice == psk_bob
    assert psk_alice not in (alice._rk, alice._ko)

    run_ratchet(alice, bob)
    assert alice.export_resumption_psk() != psk_alice

    # The exported value seeds Ko of the next session
    next_alice, next_bob = create_test_sessions(psk_alice, psk_bob)
    exchange(next_alice, next_bob, b"resumed")


def test_known_answer_vectors():
    """
    Known-answer vectors for the key schedule (RFC Appendix A). Every client
    implementation checks the same values.
    """
    def fill(b, n):
        return bytes([b]) * n

    ss_pq, ss_ecdh = fill(0x01, 32), fill(0x02, 32)
    kem_pub, ecdh_pub_r = fill(0x03, 1184), fill(0x04, 32)
    kyber_ct, ecdh_pub_i = fill(0x05, 1088), fill(0x06, 32)
    id_i, id_r = fill(0x07, 1952), fill(0x08, 1952)
    psk, r_i, r_r, ss_ratchet = fill(0x09, 32), fill(0x0a, 32), fill(0x0b, 32), fill(0x0c, 32)
    session_id, epoch, n, dir_byte = 0x01020304, 0, 5, 0

    kc = kem_context(kem_pub, ecdh_pub_r, kyber_ct, ecdh_pub_i)
    ss_hybrid = derive_hybrid_shared_secret(ss_pq, ss_ecdh, kc)
    th = transcript_hash(id_i, id_r, kem_pub, ecdh_pub_r, kyber_ct, ecdh_pub_i)
    ss0 = derive_handshake_secret(ss_hybrid, th)
    rk, ko_no_psk = derive_initial_keys(ss0)
    _, ko = derive_initial_keys(ss0, psk)
    cks, ckr = init_chain_keys(rk, ko)
    ck_next, mk = ck_to_mk(cks, ko, n, dir_byte)
    ko_enhanced = derive_enhanced_ko(ko, r_i, r_r)
    rk_ratchet = ratchet_rk(rk, ss_ratchet, ko_enhanced)
    ko_ratchet = derive_ko(rk_ratchet, ko_enhanced)

    vectors = [
        ("kem_context", kc, "ebf6908a757a552d616be2e7a33dd685e37d347bc733b73c45c3b893943a854e"),
        ("ss_hybrid", ss_hybrid, "2f91202633235a49ca23eb2573ddd53daaf53cab6e619d5a7696841a2466d5ad"),
        ("transcript_hash", th, "7d2375c84fe7e2dc16e72cc3bd2e8700ea54068fad44f93644c0cfecd6cb5a62"),
        ("ss0", ss0, "8637c9c8e62e38ae3a5921ed7531c0d6d636dd3adb34ee6e3185874f2dd595e5"),
        ("rk", rk, "9d9ba28038cf316f43d98b1e1ca2efb2deb92f154dd6fc96b5470a7155070280"),
        ("ko_no_psk", ko_no_psk, "33b2a45433f617f8d5756bef80236d75093e00ec5c9dd944b3d94e1ef197595f"),
        ("ko", ko, "c97ef8b6197ef667e239417b0591f60f2629d866ef361d5d65a0c5fc7121a5ca"),
        ("cks", cks, "3661a6af9baac21464ce846fb4fedd5e4fe04418abd7c06fbafa1eab00793463"),
        ("ckr", ckr, "ce07c169720a0c584383b734aaadb85822a11ed0dcf8b6d85c0227c5a16d0207"),
        ("ck_next", ck_next, "a26e208c3ac69bcfa62e610e7e3a9756e2b0a2b6490106cdb4a1d9e603097db9"),
        ("mk", mk, "7aac00baba8867704cd1194c941b55d98541d0ff824a73b7c2c100b82e242ff0"),
        ("tk_initiator", derive_ko_commit_key(rk, ko, ROLE_INITIATOR, epoch),
         "986117955a708048077101dfe7cc9b6707c532cdea7b287315455ac13b29eaad"),
        ("tk_responder", derive_ko_commit_key(rk, ko, ROLE_RESPONDER, epoch),
         "5b81cd6939f44d6a578287b513cc238985bd7211e10a28b92eb11bc963ff5c13"),
        ("commit_initiator", commit_entropy(session_id, ROLE_INITIATOR, epoch, r_i),
         "d36f44eb6cf083f091f53c55cf46cb810a1d1784cfd835d8d2de29afa8dae226"),
        ("ko_enhanced", ko_enhanced, "4ca992f8c43d2a392bff9a84293ae909f3fd321864d50b27e496f53574fa173f"),
        ("rk_ratchet", rk_ratchet, "6bfdccd72f835148db1f721d3aa7d956138de0df4d66cef82c99150bd0209f48"),
        ("ko_ratchet", ko_ratchet, "0c6f74f915634c9ba40146f9a2a7f9feaefa55decbece2c89d5c5d0337555a1b"),
        ("resumption_psk", derive_resumption_psk(rk_ratchet, ko_ratchet),
         "168daa8f5f91ae0e607919f3dbacc7c2604e85a926a0ce457ac2ef1bf0d315cf"),
    ]
    assert len(vectors) == 18
    for name, got, want in vectors:
        assert got.hex() == want, name


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

