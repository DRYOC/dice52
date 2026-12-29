"""Tests for Dice52 session functionality."""

import base64
from types import SimpleNamespace

import pytest
from dice52 import (
    KEY_LEN,
    PSK_LEN,
    ROLE_INITIATOR,
    ROLE_RESPONDER,
    IDENTITY_PUBLIC_KEY_SIZE,
    SIGNATURE_SIZE,
    SIG_CONTEXT_HANDSHAKE,
    HandshakeMessage,
    IdentityPrivateKey,
    IdentityPublicKey,
    ParanoidConfig,
    Session,
    rand_bytes,
    generate_kem_keypair,
    generate_identity,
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
    ratchet_confirm,
    associated_data,
    ck_to_mk,
    derive_ko_commit_key,
    commit_entropy,
    verify_commit,
    derive_enhanced_ko,
    derive_resumption_psk,
)
from dice52.types import DEFAULT_MAX_MESSAGES_PER_EPOCH, VERSION, Header, Message, RatchetMessage
from dice52.handshake import sign, verify
from dice52.error import (
    Dice52Error,
    DecryptionFailed,
    InvalidHandshakeSignature,
    InvalidRatchetSignature,
    KoEnhancementError,
)


def new_test_party():
    """Generate one party's long-term identity key and prekeys."""
    kem_pub, kem_priv = generate_kem_keypair()
    ecdh_pub, ecdh_priv = generate_x25519_keypair()
    id_pub, id_priv = generate_identity()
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
    run_ko_enhancement(alice, bob)

    plaintext = b"Quantum-safe hello!"
    msg = alice.send(plaintext)
    decrypted = bob.receive(msg)

    assert decrypted == plaintext


def test_multiple_messages():
    """Test multiple messages."""
    alice, bob = create_test_sessions()
    run_ko_enhancement(alice, bob)

    for i in range(5):
        plaintext = f"Message {i}".encode()
        msg = alice.send(plaintext)
        decrypted = bob.receive(msg)
        assert decrypted == plaintext


def test_forged_message_leaves_session_intact():
    """
    A message that fails authentication must leave the receiver as it was
    (Section 11). Before, one forged message replaced the receiving chain key
    and every later genuine message failed.
    """
    alice, bob = create_test_sessions()
    run_ko_enhancement(alice, bob)
    exchange(alice, bob, b"before the forgery")

    limit = DEFAULT_MAX_MESSAGES_PER_EPOCH
    for n in (1, 7, limit - 1, limit):
        header = Header(version=VERSION, epoch=0, msg_num=n)
        forged = Message(
            header=base64.b64encode(header.to_json()).decode("ascii"),
            body=base64.b64encode(rand_bytes(32)).decode("ascii"),
        )
        with pytest.raises(Dice52Error):
            bob.receive(forged)

    exchange(alice, bob, b"after the forgery")


def test_receive_skips_lost_messages():
    """Lost messages are stepped over and late ones are rejected (Sections 11, 14)."""
    alice, bob = create_test_sessions()
    run_ko_enhancement(alice, bob)

    lost = alice.send(b"lost")
    alice.send(b"also lost")
    exchange(alice, bob, b"arrives")

    with pytest.raises(Dice52Error):
        bob.receive(lost)
    exchange(alice, bob, b"next")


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
    th = transcript_hash(
        eve.id_pub.to_bytes(), bob.id_pub.to_bytes(), bob.kem_pub, bob.ecdh_pub, msg.kyber_ct, msg.ecdh_pub
    )
    forged = HandshakeMessage(
        kyber_ct=msg.kyber_ct,
        ecdh_pub=msg.ecdh_pub,
        sig=sign(eve.id_priv, SIG_CONTEXT_HANDSHAKE + th),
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
    """
    The commit-reveal runs under keys derived from Ko, so two parties that hold
    different PSKs cannot complete it, and neither sends a message.
    """
    alice, bob = create_test_sessions(rand_bytes(PSK_LEN), rand_bytes(PSK_LEN))

    alice_commit = alice.ko_start_enhancement()
    bob_commit = bob.ko_start_enhancement()
    with pytest.raises(KoEnhancementError):
        alice.ko_process_commit(bob_commit)
    with pytest.raises(KoEnhancementError):
        bob.ko_process_commit(alice_commit)
    with pytest.raises(KoEnhancementError):
        alice.send(b"hello")


def test_send_requires_ko_enhancement():
    """Section 7.1: no application message before the ordering key is enhanced."""
    alice, bob = create_test_sessions()

    with pytest.raises(KoEnhancementError):
        alice.send(b"too early")
    run_ko_enhancement(alice, bob)
    exchange(alice, bob, b"after enhancement")
    exchange(bob, alice, b"and back")


def test_hybrid_signature_needs_both_halves():
    """
    A hybrid signature verifies only if both halves do (Section 3.2), so
    holding one of a party's two signing keys is not enough to sign as it.
    """
    victim = new_test_party()
    forger = new_test_party()
    data = b"signed data"

    sig = sign(victim.id_priv, data)
    assert len(sig) == SIGNATURE_SIZE
    assert len(victim.id_pub.to_bytes()) == IDENTITY_PUBLIC_KEY_SIZE
    assert verify(victim.id_pub, data, sig)
    assert not verify(victim.id_pub, b"other data", sig)

    # An identity key survives its encoding, at the right length only
    assert verify(IdentityPublicKey.from_bytes(victim.id_pub.to_bytes()), data, sig)
    with pytest.raises(ValueError):
        IdentityPublicKey.from_bytes(victim.id_pub.to_bytes()[1:])

    # One of the victim's two keys is not enough to sign as the victim
    for half in (
        IdentityPrivateKey(mldsa=forger.id_priv.mldsa, ed25519=victim.id_priv.ed25519),
        IdentityPrivateKey(mldsa=victim.id_priv.mldsa, ed25519=forger.id_priv.ed25519),
    ):
        assert not verify(victim.id_pub, data, sign(half, data))

    for i in (0, SIGNATURE_SIZE - 1):
        bad = bytearray(sig)
        bad[i] ^= 0x01
        assert not verify(victim.id_pub, data, bytes(bad)), i
    assert not verify(victim.id_pub, data, sig[:-1])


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
    run_ko_enhancement(alice, bob)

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


def test_ratchet_response_is_authenticated():
    """
    A ratchet response is taken only while a ratchet message of our own is
    unanswered, only with a valid key confirmation tag, and only once
    (Section 12.4).
    """
    alice, bob = create_test_sessions()
    run_ko_enhancement(alice, bob)

    unsolicited = RatchetMessage(ct=rand_bytes(1088), ecdh_pub=rand_bytes(32), confirm=rand_bytes(KEY_LEN))
    with pytest.raises(Dice52Error):
        alice.finalize_ratchet(unsolicited)

    ratchet_msg = alice.initiate_ratchet()

    # While the ratchet is in progress, a response is taken only with the
    # tag over the new keys, which needs the session's RK and Ko
    forged = RatchetMessage(ct=rand_bytes(1088), ecdh_pub=rand_bytes(32), confirm=rand_bytes(KEY_LEN))
    with pytest.raises(Dice52Error):
        alice.finalize_ratchet(forged)

    response = bob.respond_ratchet(ratchet_msg)
    for altered in (
        # Altered confirmation tag
        RatchetMessage(ct=response.ct, ecdh_pub=response.ecdh_pub, confirm=rand_bytes(KEY_LEN)),
        # Altered X25519 key
        RatchetMessage(ct=response.ct, ecdh_pub=rand_bytes(32), confirm=response.confirm),
        # No tag
        RatchetMessage(ct=response.ct, ecdh_pub=response.ecdh_pub),
    ):
        with pytest.raises(Dice52Error):
            alice.finalize_ratchet(altered)

    # The rejected responses changed nothing: the genuine one still completes
    alice.finalize_ratchet(response)
    with pytest.raises(Dice52Error):
        alice.finalize_ratchet(response)

    assert (alice.epoch, bob.epoch) == (1, 1)
    exchange(alice, bob, b"still in step")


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
    with pytest.raises(KoEnhancementError):
        alice.send(b"too early")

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
    run_ko_enhancement(next_alice, next_bob)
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
    id_i, id_r = fill(0x07, IDENTITY_PUBLIC_KEY_SIZE), fill(0x08, IDENTITY_PUBLIC_KEY_SIZE)
    psk, r_i, r_r, ss_ratchet = fill(0x09, 32), fill(0x0a, 32), fill(0x0b, 32), fill(0x0c, 32)
    session_id, epoch, n, dir_byte = 0x01020304, 0, 5, ROLE_INITIATOR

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
        ("transcript_hash", th, "dc19854570d443d4640e113e9f6d82162f0d8e2a91ab9e73398b9f79346d047b"),
        ("ss0", ss0, "276fde9578d5fc682ad0d2a718a9d9de31df8ac49cadc35c633037ce4916328f"),
        ("rk", rk, "67e288ca554f24a93fc00ca8de46464b5d073847ef8ac608886dd36df2c18915"),
        ("ko_no_psk", ko_no_psk, "767ae26e0fa0f1521e47881a432e84ec1c7e2e39e366fc91a73d7d161253fcf5"),
        ("ko", ko, "cdcf880089e3ba4474cb31d8c0a9cafecd4305a36df0863bb29e6bb7a4f57095"),
        ("cks", cks, "66a92507bab110fd0b3c202f2c5fb63934561f11b93b19933bc71620bfd44cc9"),
        ("ckr", ckr, "786123816c9ec3f47b84e81559c667199fb9f82e2d48850def487e98400ee136"),
        ("associated_data", associated_data(epoch, n, dir_byte), "030000000000000000000000000000000501"),
        ("ck_next", ck_next, "bb10ed44318760afe18f478d8202e9c93d14f0b0d98212cad7a3aebcd435f4a4"),
        ("mk", mk, "1cef43405771368fcfe124e98a8b002c4857e8e79ae915014fb063ac903aabfd"),
        ("tk_initiator", derive_ko_commit_key(rk, ko, ROLE_INITIATOR, epoch),
         "a18c68adc59ecfce7a3d928f6b8c948ab4ec883dc1280e1215176fe38a1929a5"),
        ("tk_responder", derive_ko_commit_key(rk, ko, ROLE_RESPONDER, epoch),
         "0fef373853f95036971163f68f08f59cb7a45e4cc52181e36c8718fb1bd904c2"),
        ("commit_initiator", commit_entropy(session_id, ROLE_INITIATOR, epoch, r_i),
         "d36f44eb6cf083f091f53c55cf46cb810a1d1784cfd835d8d2de29afa8dae226"),
        ("ko_enhanced", ko_enhanced, "819b2fb48dcf3344c7e2f2fb30f998817ae172286b07219b38a040f6f3b9ffee"),
        ("rk_ratchet", rk_ratchet, "54d7aaadf047ee4d97a47469e285ab76903958f3744f748a0d8b8d61ee30b8f3"),
        ("ko_ratchet", ko_ratchet, "077867b7c0371fcdeadfde56f4896253e85d971078811ef880a5ffe70ddba04a"),
        ("ratchet_confirm", ratchet_confirm(rk_ratchet, ko_ratchet),
         "11d4d96364d1a7689f2581b8e7e433a499eb934fc2acb78282fbf01a1ebb3e11"),
        ("resumption_psk", derive_resumption_psk(rk_ratchet, ko_ratchet),
         "e1935b0830a596b6b4d6c75b434c5e2ae163e140caac06ba5d339b7368b717bc"),
    ]
    assert len(vectors) == 20
    for name, got, want in vectors:
        assert got.hex() == want, name


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

