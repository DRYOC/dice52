package io.dice52;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.pqc.crypto.crystals.dilithium.*;
import org.bouncycastle.pqc.crypto.crystals.kyber.*;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.util.Arrays;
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
        final KyberPublicKeyParameters kemPub;
        final KyberPrivateKeyParameters kemPriv;
        final X25519PublicKeyParameters ecdhPub;
        final X25519PrivateKeyParameters ecdhPriv;
        final DilithiumPublicKeyParameters idPub;
        final DilithiumPrivateKeyParameters idPriv;

        Party() {
            AsymmetricCipherKeyPair kemKeys = Handshake.generateKemKeypair();
            kemPub = (KyberPublicKeyParameters) kemKeys.getPublic();
            kemPriv = (KyberPrivateKeyParameters) kemKeys.getPrivate();

            AsymmetricCipherKeyPair ecdhKeys = Handshake.generateX25519Keypair();
            ecdhPub = (X25519PublicKeyParameters) ecdhKeys.getPublic();
            ecdhPriv = (X25519PrivateKeyParameters) ecdhKeys.getPrivate();

            AsymmetricCipherKeyPair idKeys = Handshake.generateSigningKeypair();
            idPub = (DilithiumPublicKeyParameters) idKeys.getPublic();
            idPriv = (DilithiumPrivateKeyParameters) idKeys.getPrivate();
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

        exchange(sessions[0], sessions[1], "Quantum-safe hello!");
    }

    @Test
    void testMultipleMessages() throws Exception {
        Session[] sessions = createTestSessions();

        for (int i = 0; i < 5; i++) {
            exchange(sessions[0], sessions[1], "Message " + i);
        }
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
        DilithiumSigner signer = new DilithiumSigner();
        signer.init(true, eve.idPriv);
        Types.HandshakeMessage forged = new Types.HandshakeMessage(msg.kyberCt, msg.ecdhPub,
                signer.generateSignature(Kdf.concat(Constants.SIG_CONTEXT_HANDSHAKE, th)));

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

    @Test
    void testSessionWithMismatchedPsk() throws Exception {
        Session[] sessions = createTestSessions(
                Crypto.randBytes(Constants.PSK_LEN), Crypto.randBytes(Constants.PSK_LEN));

        Types.Message msg = sessions[0].send("hello".getBytes(StandardCharsets.UTF_8));
        assertThrows(Dice52Exception.DecryptionFailed.class, () -> sessions[1].receive(msg));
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
        byte[] idI = fill(0x07, 1952), idR = fill(0x08, 1952);
        byte[] psk = fill(0x09, 32), rI = fill(0x0a, 32), rR = fill(0x0b, 32), ssRatchet = fill(0x0c, 32);
        int sessionId = 0x01020304;
        long epoch = 0, n = 5;
        byte dir = 0;

        byte[] kc = Kdf.kemContext(kemPub, ecdhPubR, kyberCt, ecdhPubI);
        check("kem_context", kc, "ebf6908a757a552d616be2e7a33dd685e37d347bc733b73c45c3b893943a854e");

        byte[] ssHybrid = Kdf.deriveHybridSharedSecret(ssPq, ssEcdh, kc);
        check("ss_hybrid", ssHybrid, "2f91202633235a49ca23eb2573ddd53daaf53cab6e619d5a7696841a2466d5ad");

        byte[] th = Kdf.transcriptHash(idI, idR, kemPub, ecdhPubR, kyberCt, ecdhPubI);
        check("transcript_hash", th, "7d2375c84fe7e2dc16e72cc3bd2e8700ea54068fad44f93644c0cfecd6cb5a62");

        byte[] ss0 = Kdf.deriveHandshakeSecret(ssHybrid, th);
        check("ss0", ss0, "8637c9c8e62e38ae3a5921ed7531c0d6d636dd3adb34ee6e3185874f2dd595e5");

        byte[][] noPsk = Kdf.deriveInitialKeys(ss0, null);
        byte[] rk = noPsk[0];
        check("rk", rk, "9d9ba28038cf316f43d98b1e1ca2efb2deb92f154dd6fc96b5470a7155070280");
        check("ko_no_psk", noPsk[1], "33b2a45433f617f8d5756bef80236d75093e00ec5c9dd944b3d94e1ef197595f");

        byte[] ko = Kdf.deriveInitialKeys(ss0, psk)[1];
        check("ko", ko, "c97ef8b6197ef667e239417b0591f60f2629d866ef361d5d65a0c5fc7121a5ca");

        byte[][] chainKeys = Kdf.initChainKeys(rk, ko);
        check("cks", chainKeys[0], "3661a6af9baac21464ce846fb4fedd5e4fe04418abd7c06fbafa1eab00793463");
        check("ckr", chainKeys[1], "ce07c169720a0c584383b734aaadb85822a11ed0dcf8b6d85c0227c5a16d0207");

        byte[][] ckMk = Kdf.ckToMk(chainKeys[0], ko, n, dir);
        check("ck_next", ckMk[0], "a26e208c3ac69bcfa62e610e7e3a9756e2b0a2b6490106cdb4a1d9e603097db9");
        check("mk", ckMk[1], "7aac00baba8867704cd1194c941b55d98541d0ff824a73b7c2c100b82e242ff0");

        check("tk_initiator", Kdf.deriveKoCommitKey(rk, ko, Constants.ROLE_INITIATOR, epoch),
                "986117955a708048077101dfe7cc9b6707c532cdea7b287315455ac13b29eaad");
        check("tk_responder", Kdf.deriveKoCommitKey(rk, ko, Constants.ROLE_RESPONDER, epoch),
                "5b81cd6939f44d6a578287b513cc238985bd7211e10a28b92eb11bc963ff5c13");
        check("commit_initiator", Kdf.commitEntropy(sessionId, Constants.ROLE_INITIATOR, epoch, rI),
                "d36f44eb6cf083f091f53c55cf46cb810a1d1784cfd835d8d2de29afa8dae226");

        byte[] koEnhanced = Kdf.deriveEnhancedKo(ko, rI, rR);
        check("ko_enhanced", koEnhanced, "4ca992f8c43d2a392bff9a84293ae909f3fd321864d50b27e496f53574fa173f");

        byte[] rkRatchet = Kdf.ratchetRk(rk, ssRatchet, koEnhanced);
        check("rk_ratchet", rkRatchet, "6bfdccd72f835148db1f721d3aa7d956138de0df4d66cef82c99150bd0209f48");

        byte[] koRatchet = Kdf.deriveKo(rkRatchet, koEnhanced);
        check("ko_ratchet", koRatchet, "0c6f74f915634c9ba40146f9a2a7f9feaefa55decbece2c89d5c5d0337555a1b");

        check("resumption_psk", Kdf.deriveResumptionPsk(rkRatchet, koRatchet),
                "168daa8f5f91ae0e607919f3dbacc7c2604e85a926a0ce457ac2ef1bf0d315cf");
    }
}
