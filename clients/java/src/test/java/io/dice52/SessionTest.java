package io.dice52;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pqc.crypto.mlkem.*;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for Dice52 session functionality.
 */
class SessionTest {

    @BeforeAll
    static void setup() {
        Security.addProvider(new BouncyCastleProvider());
    }

    /**
     * One party's long-term identity key and prekeys.
     */
    private static class Party {
        final MLKEMPublicKeyParameters kemPub;
        final MLKEMPrivateKeyParameters kemPriv;
        final X25519PublicKeyParameters ecdhPub;
        final X25519PrivateKeyParameters ecdhPriv;
        final Types.IdentityPublicKey idPub;
        final Types.IdentityPrivateKey idPriv;

        Party() {
            AsymmetricCipherKeyPair kemKeys = Handshake.generateKemKeypair();
            kemPub = (MLKEMPublicKeyParameters) kemKeys.getPublic();
            kemPriv = (MLKEMPrivateKeyParameters) kemKeys.getPrivate();

            AsymmetricCipherKeyPair ecdhKeys = Handshake.generateX25519Keypair();
            ecdhPub = (X25519PublicKeyParameters) ecdhKeys.getPublic();
            ecdhPriv = (X25519PrivateKeyParameters) ecdhKeys.getPrivate();

            AsymmetricCipherKeyPair idKeys = Handshake.generateIdentity();
            idPub = (Types.IdentityPublicKey) idKeys.getPublic();
            idPriv = (Types.IdentityPrivateKey) idKeys.getPrivate();
        }
    }

    /**
     * Run the authenticated handshake from alice to bob.
     *
     * @return the handshake secret each side derived: [ssAlice, ssBob]
     */
    private static byte[][] handshake(Party alice, Party bob) throws Exception {
        byte[] prekeySig = Handshake.signPrekeys(bob.idPriv, bob.kemPub, bob.ecdhPub);
        Handshake.HandshakeResult result = Handshake.initiatorHandshake(
                bob.kemPub, bob.ecdhPub, prekeySig, bob.idPub, alice.idPriv, alice.idPub);
        byte[] ssBob = Handshake.responderHandshake(
                result.message, bob.kemPriv, bob.kemPub, bob.ecdhPriv, bob.ecdhPub, alice.idPub, bob.idPub);
        return new byte[][] { result.sharedSecret, ssBob };
    }

    private static Session newSession(Party self, Party peer, byte[] ss, byte[] psk, boolean initiator) {
        byte[][] keys = Kdf.deriveInitialKeys(ss, psk);
        byte[][] chainKeys = Kdf.initChainKeys(keys[0], keys[1]);

        // Responder's send = initiator's receive
        byte[] cks = initiator ? chainKeys[0] : chainKeys[1];
        byte[] ckr = initiator ? chainKeys[1] : chainKeys[0];

        return new Session(
                1, keys[0], keys[1], cks, ckr,
                self.kemPub, self.kemPriv, self.ecdhPub, self.ecdhPriv, peer.ecdhPub,
                self.idPub, self.idPriv, peer.idPub, initiator);
    }

    /**
     * Run the authenticated handshake and build both sessions. Each side gets
     * its own PSK so tests can make them disagree.
     *
     * @return array of [alice, bob]
     */
    private static Session[] createTestSessions(byte[] pskAlice, byte[] pskBob) throws Exception {
        Party a = new Party();
        Party b = new Party();
        byte[][] ss = handshake(a, b);

        return new Session[] { newSession(a, b, ss[0], pskAlice, true), newSession(b, a, ss[1], pskBob, false) };
    }

    private static Session[] createTestSessions() throws Exception {
        return createTestSessions(null, null);
    }

    /**
     * Run the full commit-reveal exchange between two sessions.
     */
    private static void runKoEnhancement(Session alice, Session bob) throws Exception {
        // Step 1: Both parties start enhancement and exchange commits
        Types.KoCommitMessage aliceCommit = alice.koStartEnhancement();
        Types.KoCommitMessage bobCommit = bob.koStartEnhancement();

        // Step 2: Process received commits and create reveals
        Types.KoRevealMessage aliceReveal = alice.koProcessCommit(bobCommit);
        Types.KoRevealMessage bobReveal = bob.koProcessCommit(aliceCommit);

        // Step 3: Finalize with received reveals
        alice.koFinalize(bobReveal);
        bob.koFinalize(aliceReveal);
    }

    /**
     * Run a full ratchet initiated by a.
     */
    private static void runRatchet(Session a, Session b) throws Exception {
        Types.RatchetMessage ratchetMsg = a.initiateRatchet();
        Types.RatchetMessage response = b.respondRatchet(ratchetMsg);
        a.finalizeRatchet(response);
    }

    /**
     * Send one message from sender to receiver and check it round-trips.
     */
    private static void exchange(Session sender, Session receiver, String plaintext) throws Exception {
        byte[] pt = plaintext.getBytes(StandardCharsets.UTF_8);
        Types.Message msg = sender.send(pt);
        assertArrayEquals(pt, receiver.receive(msg));
    }

    private static byte[] fill(int b, int n) {
        byte[] out = new byte[n];
        Arrays.fill(out, (byte) b);
        return out;
    }

    @Test
    void testSendReceive() throws Exception {
        Session[] sessions = createTestSessions();
        runKoEnhancement(sessions[0], sessions[1]);

        exchange(sessions[0], sessions[1], "Quantum-safe hello!");
    }

    @Test
    void testMultipleMessages() throws Exception {
        Session[] sessions = createTestSessions();
        runKoEnhancement(sessions[0], sessions[1]);

        for (int i = 0; i < 5; i++) {
            exchange(sessions[0], sessions[1], "Message " + i);
        }
    }

    /**
     * A message that fails authentication must leave the receiver as it was
     * (Section 11). Before, one forged message replaced the receiving chain key
     * and every later genuine message failed.
     */
    @Test
    void testForgedMessageLeavesSessionIntact() throws Exception {
        Session[] sessions = createTestSessions();
        Session alice = sessions[0], bob = sessions[1];
        runKoEnhancement(alice, bob);
        exchange(alice, bob, "before the forgery");

        long limit = Constants.DEFAULT_MAX_MESSAGES_PER_EPOCH;
        for (long n : new long[] { 1, 7, limit - 1, limit }) {
            Types.Header header = new Types.Header(Constants.VERSION, 0, n);
            Types.Message forged = new Types.Message(
                    Base64.getEncoder().encodeToString(header.toJson()),
                    Base64.getEncoder().encodeToString(Crypto.randBytes(32)));
            assertThrows(Dice52Exception.class, () -> bob.receive(forged),
                    "forged message number " + n + " accepted");
        }

        exchange(alice, bob, "after the forgery");
    }

    /**
     * Lost messages are stepped over and late ones are rejected (Sections 11, 14).
     */
    @Test
    void testReceiveSkipsLostMessages() throws Exception {
        Session[] sessions = createTestSessions();
        Session alice = sessions[0], bob = sessions[1];
        runKoEnhancement(alice, bob);

        Types.Message lost = alice.send("lost".getBytes(StandardCharsets.UTF_8));
        alice.send("also lost".getBytes(StandardCharsets.UTF_8));
        exchange(alice, bob, "arrives");

        assertThrows(Dice52Exception.class, () -> bob.receive(lost),
                "a message older than one already received must be rejected");
        exchange(alice, bob, "next");
    }

    @Test
    void testHandshakeAgreement() throws Exception {
        byte[][] ss = handshake(new Party(), new Party());

        assertArrayEquals(ss[0], ss[1], "both parties should derive the same handshake secret");
    }

    @Test
    void testHandshakeRejectsBadPrekeySignature() {
        Party alice = new Party();
        Party bob = new Party();
        Party eve = new Party();

        // Prekeys signed by someone other than the claimed responder
        byte[] eveSig = Handshake.signPrekeys(eve.idPriv, bob.kemPub, bob.ecdhPub);
        assertThrows(Dice52Exception.InvalidHandshakeSignature.class, () -> Handshake.initiatorHandshake(
                bob.kemPub, bob.ecdhPub, eveSig, bob.idPub, alice.idPriv, alice.idPub));

        // A valid signature must not cover substituted prekeys
        byte[] bobSig = Handshake.signPrekeys(bob.idPriv, bob.kemPub, bob.ecdhPub);
        assertThrows(Dice52Exception.InvalidHandshakeSignature.class, () -> Handshake.initiatorHandshake(
                bob.kemPub, eve.ecdhPub, bobSig, bob.idPub, alice.idPriv, alice.idPub));
        assertThrows(Dice52Exception.InvalidHandshakeSignature.class, () -> Handshake.initiatorHandshake(
                eve.kemPub, bob.ecdhPub, bobSig, bob.idPub, alice.idPriv, alice.idPub));
    }

    @Test
    void testHandshakeRejectsTamperedMessage() throws Exception {
        Party alice = new Party();
        Party bob = new Party();

        byte[] prekeySig = Handshake.signPrekeys(bob.idPriv, bob.kemPub, bob.ecdhPub);
        Types.HandshakeMessage msg = Handshake.initiatorHandshake(
                bob.kemPub, bob.ecdhPub, prekeySig, bob.idPub, alice.idPriv, alice.idPub).message;

        msg.ecdhPub[0] ^= 0x01;
        assertThrows(Dice52Exception.InvalidHandshakeSignature.class, () -> Handshake.responderHandshake(
                msg, bob.kemPriv, bob.kemPub, bob.ecdhPriv, bob.ecdhPub, alice.idPub, bob.idPub));
    }

    // An attacker who replaces Alice's signature with their own must not end up
    // with Bob holding Alice's key under the attacker's name (unknown key-share).
    @Test
    void testHandshakeBindsIdentities() throws Exception {
        Party alice = new Party();
        Party bob = new Party();
        Party eve = new Party();

        byte[] prekeySig = Handshake.signPrekeys(bob.idPriv, bob.kemPub, bob.ecdhPub);
        Handshake.HandshakeResult result = Handshake.initiatorHandshake(
                bob.kemPub, bob.ecdhPub, prekeySig, bob.idPub, alice.idPriv, alice.idPub);
        Types.HandshakeMessage msg = result.message;

        // Eve signs the same handshake values as herself
        byte[] th = Kdf.transcriptHash(eve.idPub.getEncoded(), bob.idPub.getEncoded(), bob.kemPub.getEncoded(),
                bob.ecdhPub.getEncoded(), msg.kyberCt, msg.ecdhPub);
        Types.HandshakeMessage forged = new Types.HandshakeMessage(msg.kyberCt, msg.ecdhPub,
                Handshake.sign(eve.idPriv, Kdf.concat(Constants.SIG_CONTEXT_HANDSHAKE, th)));

        // Bob accepts it as a handshake from Eve, but derives a different secret
        byte[] ssBob = Handshake.responderHandshake(
                forged, bob.kemPriv, bob.kemPub, bob.ecdhPriv, bob.ecdhPub, eve.idPub, bob.idPub);
        assertFalse(Arrays.equals(result.sharedSecret, ssBob),
                "handshake secret must differ when the peer identity differs");
    }

    @Test
    void testHybridKemBindsPublicValues() {
        Party bob = new Party();
        Party other = new Party();

        Handshake.HybridEncapsulationResult result = Handshake.initiatorHybridEncapsulate(bob.kemPub, bob.ecdhPub);
        byte[] ssBob = Handshake.responderHybridDecapsulate(
                bob.kemPriv, bob.kemPub, bob.ecdhPriv, bob.ecdhPub, result.kyberCiphertext, result.ecdhPub);
        assertArrayEquals(result.hybridSharedSecret, ssBob, "hybrid shared secrets should match");

        // The same component secrets under a different KEM context give a different key
        byte[] pk = "pk".getBytes(StandardCharsets.UTF_8);
        byte[] a = Kdf.deriveHybridSharedSecret(ssBob, ssBob,
                Kdf.kemContext(pk, bob.ecdhPub.getEncoded(), result.kyberCiphertext, result.ecdhPub));
        byte[] b = Kdf.deriveHybridSharedSecret(ssBob, ssBob,
                Kdf.kemContext(pk, other.ecdhPub.getEncoded(), result.kyberCiphertext, result.ecdhPub));
        assertFalse(Arrays.equals(a, b), "hybrid shared secret should depend on the recipient's X25519 public key");
    }

    @Test
    void testPskSeedsKo() {
        byte[] ss = fill(1, 32);
        byte[] psk = fill(2, 32);

        byte[][] noPsk = Kdf.deriveInitialKeys(ss, null);
        byte[][] withPsk = Kdf.deriveInitialKeys(ss, psk);
        assertArrayEquals(noPsk[0], withPsk[0], "RK should not depend on the PSK");
        assertFalse(Arrays.equals(noPsk[1], withPsk[1]), "Ko should depend on the PSK");

        // No PSK is the all-zero PSK, and an empty PSK is no PSK
        assertArrayEquals(noPsk[1], Kdf.deriveInitialKeys(ss, new byte[Constants.PSK_LEN])[1]);
        assertArrayEquals(noPsk[1], Kdf.deriveInitialKeys(ss, new byte[0])[1]);

        // A PSK of the wrong length is an error, not a silent downgrade
        assertThrows(IllegalArgumentException.class,
                () -> Kdf.deriveInitialKeys(ss, "too short".getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void testSessionWithPsk() throws Exception {
        byte[] psk = Crypto.randBytes(Constants.PSK_LEN);

        Session[] sessions = createTestSessions(psk, psk);
        Session alice = sessions[0];
        Session bob = sessions[1];

        runKoEnhancement(alice, bob);
        exchange(alice, bob, "protected by the PSK");
        runRatchet(alice, bob);
        exchange(alice, bob, "still protected after a ratchet");
    }

    // The commit-reveal runs under keys derived from Ko, so two parties that hold
    // different PSKs cannot complete it, and neither sends a message.
    @Test
    void testSessionWithMismatchedPsk() throws Exception {
        Session[] sessions = createTestSessions(
                Crypto.randBytes(Constants.PSK_LEN), Crypto.randBytes(Constants.PSK_LEN));
        Session alice = sessions[0], bob = sessions[1];

        Types.KoCommitMessage aliceCommit = alice.koStartEnhancement();
        Types.KoCommitMessage bobCommit = bob.koStartEnhancement();
        assertThrows(Dice52Exception.KoEnhancementError.class, () -> alice.koProcessCommit(bobCommit),
                "alice accepted a commit made under another PSK");
        assertThrows(Dice52Exception.KoEnhancementError.class, () -> bob.koProcessCommit(aliceCommit),
                "bob accepted a commit made under another PSK");
        assertThrows(Dice52Exception.KoEnhancementError.class,
                () -> alice.send("hello".getBytes(StandardCharsets.UTF_8)),
                "send must be refused while Ko enhancement has not completed");
    }

    // Section 7.1: no application message before the ordering key is enhanced
    @Test
    void testSendRequiresKoEnhancement() throws Exception {
        Session[] sessions = createTestSessions();
        Session alice = sessions[0], bob = sessions[1];

        assertThrows(Dice52Exception.KoEnhancementError.class,
                () -> alice.send("too early".getBytes(StandardCharsets.UTF_8)),
                "send must be refused before Ko enhancement");
        runKoEnhancement(alice, bob);
        exchange(alice, bob, "after enhancement");
        exchange(bob, alice, "and back");
    }

    // A hybrid signature verifies only if both halves do (Section 3.2), so
    // holding one of a party's two signing keys is not enough to sign as it.
    @Test
    void testHybridSignatureNeedsBothHalves() {
        Party victim = new Party();
        Party forger = new Party();
        byte[] data = "signed data".getBytes(StandardCharsets.UTF_8);

        byte[] sig = Handshake.sign(victim.idPriv, data);
        assertEquals(Constants.SIGNATURE_SIZE, sig.length);
        assertEquals(Constants.IDENTITY_PUBLIC_KEY_SIZE, victim.idPub.getEncoded().length);
        assertTrue(Handshake.verify(victim.idPub, data, sig), "a genuine signature must verify");
        assertFalse(Handshake.verify(victim.idPub, "other data".getBytes(StandardCharsets.UTF_8), sig),
                "signature verified over other data");

        // An identity key survives its encoding, at the right length only
        byte[] ik = victim.idPub.getEncoded();
        assertTrue(Handshake.verify(Types.IdentityPublicKey.fromEncoded(ik), data, sig),
                "a parsed identity key must verify the same signature");
        assertThrows(IllegalArgumentException.class,
                () -> Types.IdentityPublicKey.fromEncoded(Arrays.copyOfRange(ik, 1, ik.length)),
                "a truncated identity key was parsed");

        Types.IdentityPrivateKey ed25519Half = new Types.IdentityPrivateKey(
                forger.idPriv.mldsa, victim.idPriv.ed25519);
        assertFalse(Handshake.verify(victim.idPub, data, Handshake.sign(ed25519Half, data)),
                "the victim's Ed25519 key alone was enough to sign as the victim");
        Types.IdentityPrivateKey mldsaHalf = new Types.IdentityPrivateKey(
                victim.idPriv.mldsa, forger.idPriv.ed25519);
        assertFalse(Handshake.verify(victim.idPub, data, Handshake.sign(mldsaHalf, data)),
                "the victim's ML-DSA key alone was enough to sign as the victim");

        for (int i : new int[] { 0, Constants.SIGNATURE_SIZE - 1 }) {
            byte[] bad = sig.clone();
            bad[i] ^= 0x01;
            assertFalse(Handshake.verify(victim.idPub, data, bad), "signature verified with byte " + i + " altered");
        }
        assertFalse(Handshake.verify(victim.idPub, data, Arrays.copyOf(sig, sig.length - 1)),
                "a truncated signature verified");
    }

    // With a PSK, knowing the handshake secret is not enough to derive the keys:
    // an attacker who recovers SS0 and holds no PSK computes a different Ko.
    @Test
    void testPskSurvivesHandshakeSecretCompromise() throws Exception {
        byte[] psk = Crypto.randBytes(Constants.PSK_LEN);
        Party a = new Party();
        Party b = new Party();
        byte[][] ss = handshake(a, b);

        Session alice = newSession(a, b, ss[0], psk, true);
        Session bob = newSession(b, a, ss[1], psk, false);
        Session attacker = newSession(b, a, ss[1], null, false);
        runKoEnhancement(alice, bob);

        byte[] plaintext = "secret".getBytes(StandardCharsets.UTF_8);
        Types.Message msg = alice.send(plaintext);
        assertThrows(Dice52Exception.DecryptionFailed.class, () -> attacker.receive(msg));
        assertArrayEquals(plaintext, bob.receive(msg));
    }

    @Test
    void testRatchet() throws Exception {
        Session[] sessions = createTestSessions();
        Session alice = sessions[0];
        Session bob = sessions[1];

        runKoEnhancement(alice, bob);
        exchange(alice, bob, "before ratchet");

        // The resumption PSK is derived from RK and Ko, so it stands in for them
        byte[] before = alice.exportResumptionPsk();
        runRatchet(alice, bob);

        assertEquals(1, alice.getEpoch());
        assertEquals(1, bob.getEpoch());
        assertArrayEquals(alice.exportResumptionPsk(), bob.exportResumptionPsk(),
                "both parties should derive the same RK and Ko");
        assertFalse(Arrays.equals(before, alice.exportResumptionPsk()), "ratchet should change RK and Ko");

        exchange(alice, bob, "after ratchet");
        exchange(bob, alice, "and back");
    }

    /**
     * A ratchet response is taken only while a ratchet message of our own is
     * unanswered, only with a valid key confirmation tag, and only once
     * (Section 12.4).
     */
    @Test
    void testRatchetResponseIsAuthenticated() throws Exception {
        Session[] sessions = createTestSessions();
        Session alice = sessions[0], bob = sessions[1];
        runKoEnhancement(alice, bob);

        Types.RatchetMessage unsolicited = new Types.RatchetMessage(
                null, Crypto.randBytes(32), null, Crypto.randBytes(1088), Crypto.randBytes(Constants.KEY_LEN));
        assertThrows(Dice52Exception.class, () -> alice.finalizeRatchet(unsolicited),
                "a ratchet response was accepted with no ratchet in progress");

        Types.RatchetMessage init = alice.initiateRatchet();

        // While the ratchet is in progress, a response is taken only with the
        // tag over the new keys, which needs the session's RK and Ko
        Types.RatchetMessage forged = new Types.RatchetMessage(
                null, Crypto.randBytes(32), null, Crypto.randBytes(1088), Crypto.randBytes(Constants.KEY_LEN));
        assertThrows(Dice52Exception.class, () -> alice.finalizeRatchet(forged),
                "a forged response to a ratchet in progress was accepted");

        Types.RatchetMessage response = bob.respondRatchet(init);
        Types.RatchetMessage badTag = new Types.RatchetMessage(
                null, response.ecdhPub, null, response.ct, Crypto.randBytes(Constants.KEY_LEN));
        assertThrows(Dice52Exception.class, () -> alice.finalizeRatchet(badTag),
                "a response with an altered confirmation tag was accepted");
        Types.RatchetMessage badEcdh = new Types.RatchetMessage(
                null, Crypto.randBytes(32), null, response.ct, response.confirm);
        assertThrows(Dice52Exception.class, () -> alice.finalizeRatchet(badEcdh),
                "a response with an altered X25519 key was accepted");
        Types.RatchetMessage noTag = new Types.RatchetMessage(null, response.ecdhPub, null, response.ct, null);
        assertThrows(Dice52Exception.class, () -> alice.finalizeRatchet(noTag),
                "a response with no confirmation tag was accepted");

        // The rejected responses changed nothing: the genuine one still completes
        alice.finalizeRatchet(response);
        assertThrows(Dice52Exception.class, () -> alice.finalizeRatchet(response),
                "a replayed ratchet response was accepted");

        assertEquals(1, alice.getEpoch());
        assertEquals(1, bob.getEpoch());
        exchange(alice, bob, "still in step");
    }

    @Test
    void testRatchetSignatureBoundToEpoch() throws Exception {
        Session[] sessions = createTestSessions();
        Session alice = sessions[0];
        Session bob = sessions[1];

        Types.RatchetMessage ratchetMsg = alice.initiateRatchet();
        Types.RatchetMessage response = bob.respondRatchet(ratchetMsg);
        alice.finalizeRatchet(response);

        // The same signed message replayed in the next epoch must be rejected
        assertThrows(Dice52Exception.InvalidRatchetSignature.class, () -> bob.respondRatchet(ratchetMsg));
    }

    @Test
    void testKoEnhancement() throws Exception {
        Session[] sessions = createTestSessions();
        Session alice = sessions[0];
        Session bob = sessions[1];

        // Both sessions should start without Ko enhancement
        assertFalse(alice.isKoEnhanced());
        assertFalse(bob.isKoEnhanced());

        // RK does not change here, so the resumption PSK stands in for Ko
        byte[] before = alice.exportResumptionPsk();
        runKoEnhancement(alice, bob);

        // Both sessions should now have enhanced Ko
        assertTrue(alice.isKoEnhanced());
        assertTrue(bob.isKoEnhanced());
        assertArrayEquals(alice.exportResumptionPsk(), bob.exportResumptionPsk(),
                "both parties should derive the same enhanced Ko");
        assertFalse(Arrays.equals(before, alice.exportResumptionPsk()), "enhancement should change Ko");

        // Verify they can still communicate
        exchange(alice, bob, "Post-enhancement message!");
    }

    @Test
    void testKoEnhancementRejectsRestart() throws Exception {
        Session[] sessions = createTestSessions();
        Session alice = sessions[0];
        Session bob = sessions[1];

        Types.KoCommitMessage aliceCommit = alice.koStartEnhancement();

        // A second start would encrypt a second commit under the same key and nonce
        assertThrows(Dice52Exception.KoEnhancementError.class, alice::koStartEnhancement);

        // Starting again after completion should fail too (already enhanced)
        Types.KoCommitMessage bobCommit = bob.koStartEnhancement();
        Types.KoRevealMessage aliceReveal = alice.koProcessCommit(bobCommit);
        Types.KoRevealMessage bobReveal = bob.koProcessCommit(aliceCommit);
        alice.koFinalize(bobReveal);
        bob.koFinalize(aliceReveal);
        assertThrows(Dice52Exception.KoEnhancementError.class, alice::koStartEnhancement);
    }

    @Test
    void testKoEnhancementRejectsReflection() throws Exception {
        Session alice = createTestSessions()[0];

        Types.KoCommitMessage aliceCommit = alice.koStartEnhancement();

        // An attacker returns Alice's own commit to her as if it were Bob's.
        // It was encrypted under Alice's key, so it must not open under Bob's.
        assertThrows(Dice52Exception.KoEnhancementError.class, () -> alice.koProcessCommit(aliceCommit));
    }

    @Test
    void testParanoidReenhancement() throws Exception {
        Session[] sessions = createTestSessions();
        Session alice = sessions[0];
        Session bob = sessions[1];

        Types.ParanoidConfig config = new Types.ParanoidConfig();
        config.enabled = true;
        config.koReenhanceInterval = 1;
        config.maxMessagesPerEpoch = 16;
        alice.setParanoidMode(config);
        bob.setParanoidMode(config);

        runKoEnhancement(alice, bob);
        runRatchet(alice, bob);

        assertTrue(alice.needsKoReenhancement());
        assertTrue(bob.needsKoReenhancement());
        assertThrows(Dice52Exception.KoEnhancementError.class,
                () -> alice.send("too early".getBytes(StandardCharsets.UTF_8)),
                "send must be refused while a Ko re-enhancement is due");

        Types.KoCommitMessage aliceCommit = alice.koStartReenhancement();
        Types.KoCommitMessage bobCommit = bob.koStartReenhancement();

        // A second start would encrypt a second commit under the same key and nonce
        assertThrows(Dice52Exception.KoEnhancementError.class, alice::koStartReenhancement);

        // Reflection must fail here too
        assertThrows(Dice52Exception.KoEnhancementError.class, () -> alice.koProcessReenhanceCommit(aliceCommit));

        Types.KoRevealMessage aliceReveal = alice.koProcessReenhanceCommit(bobCommit);
        Types.KoRevealMessage bobReveal = bob.koProcessReenhanceCommit(aliceCommit);
        alice.koFinalizeReenhancement(bobReveal);
        bob.koFinalizeReenhancement(aliceReveal);

        assertFalse(alice.needsKoReenhancement());
        assertFalse(bob.needsKoReenhancement());
        assertArrayEquals(alice.exportResumptionPsk(), bob.exportResumptionPsk(),
                "both parties should derive the same re-enhanced Ko");
        exchange(alice, bob, "after re-enhancement");
    }

    @Test
    void testResumptionPsk() throws Exception {
        Session[] sessions = createTestSessions();
        Session alice = sessions[0];
        Session bob = sessions[1];
        runKoEnhancement(alice, bob);

        byte[] pskAlice = alice.exportResumptionPsk();
        byte[] pskBob = bob.exportResumptionPsk();
        assertEquals(Constants.PSK_LEN, pskAlice.length);
        assertArrayEquals(pskAlice, pskBob, "both parties should export the same resumption PSK");

        runRatchet(alice, bob);
        assertFalse(Arrays.equals(pskAlice, alice.exportResumptionPsk()),
                "resumption PSK should change after a ratchet");

        // The exported value seeds Ko of the next session
        Session[] next = createTestSessions(pskAlice, pskBob);
        runKoEnhancement(next[0], next[1]);
        exchange(next[0], next[1], "resumed");
    }

    private static void check(String name, byte[] got, String want) {
        assertEquals(want, HexFormat.of().formatHex(got), name);
    }

    // Known-answer vectors for the key schedule (RFC Appendix A). Every client
    // implementation checks the same values.
    @Test
    void testKnownAnswerVectors() {
        byte[] ssPq = fill(0x01, 32), ssEcdh = fill(0x02, 32);
        byte[] kemPub = fill(0x03, 1184), ecdhPubR = fill(0x04, 32);
        byte[] kyberCt = fill(0x05, 1088), ecdhPubI = fill(0x06, 32);
        byte[] idI = fill(0x07, Constants.IDENTITY_PUBLIC_KEY_SIZE);
        byte[] idR = fill(0x08, Constants.IDENTITY_PUBLIC_KEY_SIZE);
        byte[] psk = fill(0x09, 32), rI = fill(0x0a, 32), rR = fill(0x0b, 32), ssRatchet = fill(0x0c, 32);
        int sessionId = 0x01020304;
        long epoch = 0, n = 5;
        byte dir = Constants.ROLE_INITIATOR;

        byte[] kc = Kdf.kemContext(kemPub, ecdhPubR, kyberCt, ecdhPubI);
        check("kem_context", kc, "ebf6908a757a552d616be2e7a33dd685e37d347bc733b73c45c3b893943a854e");

        byte[] ssHybrid = Kdf.deriveHybridSharedSecret(ssPq, ssEcdh, kc);
        check("ss_hybrid", ssHybrid, "2f91202633235a49ca23eb2573ddd53daaf53cab6e619d5a7696841a2466d5ad");

        byte[] th = Kdf.transcriptHash(idI, idR, kemPub, ecdhPubR, kyberCt, ecdhPubI);
        check("transcript_hash", th, "dc19854570d443d4640e113e9f6d82162f0d8e2a91ab9e73398b9f79346d047b");

        byte[] ss0 = Kdf.deriveHandshakeSecret(ssHybrid, th);
        check("ss0", ss0, "276fde9578d5fc682ad0d2a718a9d9de31df8ac49cadc35c633037ce4916328f");

        byte[][] noPsk = Kdf.deriveInitialKeys(ss0, null);
        byte[] rk = noPsk[0];
        check("rk", rk, "67e288ca554f24a93fc00ca8de46464b5d073847ef8ac608886dd36df2c18915");
        check("ko_no_psk", noPsk[1], "767ae26e0fa0f1521e47881a432e84ec1c7e2e39e366fc91a73d7d161253fcf5");

        byte[] ko = Kdf.deriveInitialKeys(ss0, psk)[1];
        check("ko", ko, "cdcf880089e3ba4474cb31d8c0a9cafecd4305a36df0863bb29e6bb7a4f57095");

        byte[][] chainKeys = Kdf.initChainKeys(rk, ko);
        check("cks", chainKeys[0], "66a92507bab110fd0b3c202f2c5fb63934561f11b93b19933bc71620bfd44cc9");
        check("ckr", chainKeys[1], "786123816c9ec3f47b84e81559c667199fb9f82e2d48850def487e98400ee136");

        check("associated_data", Kdf.associatedData(epoch, n, dir), "030000000000000000000000000000000501");

        byte[][] ckMk = Kdf.ckToMk(chainKeys[0], ko, n, dir);
        check("ck_next", ckMk[0], "bb10ed44318760afe18f478d8202e9c93d14f0b0d98212cad7a3aebcd435f4a4");
        check("mk", ckMk[1], "1cef43405771368fcfe124e98a8b002c4857e8e79ae915014fb063ac903aabfd");

        check("tk_initiator", Kdf.deriveKoCommitKey(rk, ko, Constants.ROLE_INITIATOR, epoch),
                "a18c68adc59ecfce7a3d928f6b8c948ab4ec883dc1280e1215176fe38a1929a5");
        check("tk_responder", Kdf.deriveKoCommitKey(rk, ko, Constants.ROLE_RESPONDER, epoch),
                "0fef373853f95036971163f68f08f59cb7a45e4cc52181e36c8718fb1bd904c2");
        check("commit_initiator", Kdf.commitEntropy(sessionId, Constants.ROLE_INITIATOR, epoch, rI),
                "d36f44eb6cf083f091f53c55cf46cb810a1d1784cfd835d8d2de29afa8dae226");

        byte[] koEnhanced = Kdf.deriveEnhancedKo(ko, rI, rR);
        check("ko_enhanced", koEnhanced, "819b2fb48dcf3344c7e2f2fb30f998817ae172286b07219b38a040f6f3b9ffee");

        byte[] rkRatchet = Kdf.ratchetRk(rk, ssRatchet, koEnhanced);
        check("rk_ratchet", rkRatchet, "54d7aaadf047ee4d97a47469e285ab76903958f3744f748a0d8b8d61ee30b8f3");

        byte[] koRatchet = Kdf.deriveKo(rkRatchet, koEnhanced);
        check("ko_ratchet", koRatchet, "077867b7c0371fcdeadfde56f4896253e85d971078811ef880a5ffe70ddba04a");

        check("ratchet_confirm", Kdf.ratchetConfirm(rkRatchet, koRatchet),
                "11d4d96364d1a7689f2581b8e7e433a499eb934fc2acb78282fbf01a1ebb3e11");
        check("resumption_psk", Kdf.deriveResumptionPsk(rkRatchet, koRatchet),
                "e1935b0830a596b6b4d6c75b434c5e2ae163e140caac06ba5d339b7368b717bc");
    }
}
