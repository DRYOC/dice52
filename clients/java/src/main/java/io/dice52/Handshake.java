package io.dice52;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.pqc.crypto.crystals.dilithium.*;
import org.bouncycastle.pqc.crypto.crystals.kyber.*;

import java.security.SecureRandom;

/**
 * Handshake protocol using hybrid KEM (Kyber768 + X25519) and Dilithium3.
 */
public class Handshake {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    // Kyber768 parameters
    public static final KyberParameters KYBER_PARAMS = KyberParameters.kyber768;

    // Dilithium3 parameters
    public static final DilithiumParameters DILITHIUM_PARAMS = DilithiumParameters.dilithium3;

    private Handshake() {
        // Utility class
    }

    /**
     * Generate a new X25519 key pair.
     * 
     * @return AsymmetricCipherKeyPair containing public and private keys
     */
    public static AsymmetricCipherKeyPair generateX25519Keypair() {
        X25519KeyPairGenerator gen = new X25519KeyPairGenerator();
        gen.init(new X25519KeyGenerationParameters(SECURE_RANDOM));
        return gen.generateKeyPair();
    }

    /**
     * Compute X25519 shared secret.
     */
    public static byte[] x25519SharedSecret(X25519PrivateKeyParameters ourPriv, X25519PublicKeyParameters peerPub) {
        X25519Agreement agreement = new X25519Agreement();
        agreement.init(ourPriv);
        byte[] secret = new byte[agreement.getAgreementSize()];
        agreement.calculateAgreement(peerPub, secret, 0);
        return secret;
    }

    /**
     * Result of hybrid encapsulation.
     */
    public static class HybridEncapsulationResult {
        public final byte[] hybridSharedSecret;
        public final byte[] kyberCiphertext;
        public final byte[] ecdhPub;
        public final X25519PrivateKeyParameters ecdhPriv;

        public HybridEncapsulationResult(byte[] hybridSharedSecret, byte[] kyberCiphertext,
                byte[] ecdhPub, X25519PrivateKeyParameters ecdhPriv) {
            this.hybridSharedSecret = hybridSharedSecret;
            this.kyberCiphertext = kyberCiphertext;
            this.ecdhPub = ecdhPub;
            this.ecdhPriv = ecdhPriv;
        }
    }

    /**
     * Generate a new Kyber768 key pair.
     * 
     * @return AsymmetricCipherKeyPair containing public and private keys
     */
    public static AsymmetricCipherKeyPair generateKemKeypair() {
        KyberKeyPairGenerator gen = new KyberKeyPairGenerator();
        gen.init(new KyberKeyGenerationParameters(SECURE_RANDOM, KYBER_PARAMS));
        return gen.generateKeyPair();
    }

    /**
     * Generate a new Dilithium3 key pair.
     * 
     * @return AsymmetricCipherKeyPair containing public and private keys
     */
    public static AsymmetricCipherKeyPair generateSigningKeypair() {
        DilithiumKeyPairGenerator gen = new DilithiumKeyPairGenerator();
        gen.init(new DilithiumKeyGenerationParameters(SECURE_RANDOM, DILITHIUM_PARAMS));
        return gen.generateKeyPair();
    }

    /**
     * Initiator encapsulate: Alice encapsulates to Bob's public key (Section 7).
     * 
     * @return EncapsulationResult containing shared secret and ciphertext
     */
    public static EncapsulationResult initiatorEncapsulate(KyberPublicKeyParameters peerPub) {
        KyberKEMGenerator kemGen = new KyberKEMGenerator(SECURE_RANDOM);
        org.bouncycastle.crypto.SecretWithEncapsulation encap = kemGen.generateEncapsulated(peerPub);
        return new EncapsulationResult(encap.getSecret(), encap.getEncapsulation());
    }

    /**
     * Responder decapsulate: Bob decapsulates using his private key (Section 7).
     */
    public static byte[] responderDecapsulate(KyberPrivateKeyParameters ourPriv, byte[] ct) {
        KyberKEMExtractor extractor = new KyberKEMExtractor(ourPriv);
        return extractor.extractSecret(ct);
    }

    /**
     * Sign the responder's Kyber and X25519 public keys with its identity key
     * (Section 4.1). The initiator verifies this signature before it
     * encapsulates, so it never sends a secret to keys the responder does not
     * own.
     *
     * Signed data: "Dice52-PQ-Signature/prekey" || KEMPub || ECDHPub
     */
    public static byte[] signPrekeys(
            DilithiumPrivateKeyParameters idPriv,
            KyberPublicKeyParameters kemPub,
            X25519PublicKeyParameters ecdhPub) {
        byte[] toSign = Kdf.concat(Constants.SIG_CONTEXT_PREKEY, kemPub.getEncoded(), ecdhPub.getEncoded());

        DilithiumSigner signer = new DilithiumSigner();
        signer.init(true, idPriv);
        return signer.generateSignature(toSign);
    }

    /**
     * Verify the responder's signature over its prekeys (Section 4.1).
     */
    public static boolean verifyPrekeys(
            DilithiumPublicKeyParameters idPub,
            KyberPublicKeyParameters kemPub,
            X25519PublicKeyParameters ecdhPub,
            byte[] sig) {
        byte[] toVerify = Kdf.concat(Constants.SIG_CONTEXT_PREKEY, kemPub.getEncoded(), ecdhPub.getEncoded());

        DilithiumSigner verifier = new DilithiumSigner();
        verifier.init(false, idPub);
        return verifier.verifySignature(toVerify, sig);
    }

    /**
     * Initiator handshake: verify the responder's prekeys, hybrid encapsulation
     * to them and sign the handshake transcript (Section 6.2). prekeySig is the
     * responder's signature over peerKem and peerEcdh, and peerId is the
     * responder's identity key. idPriv and idPub are the initiator's identity
     * key pair.
     *
     * @return HandshakeResult containing message, handshake secret SS0, and ECDH
     *         private key
     */
    public static HandshakeResult initiatorHandshake(
            KyberPublicKeyParameters peerKem,
            X25519PublicKeyParameters peerEcdh,
            byte[] prekeySig,
            DilithiumPublicKeyParameters peerId,
            DilithiumPrivateKeyParameters idPriv,
            DilithiumPublicKeyParameters idPub)
            throws Dice52Exception.InvalidHandshakeSignature {
        // Verify the responder's prekey signature
        if (!verifyPrekeys(peerId, peerKem, peerEcdh, prekeySig)) {
            throw new Dice52Exception.InvalidHandshakeSignature("Prekey signature verification failed");
        }

        byte[] peerKemBytes = peerKem.getEncoded();
        byte[] peerEcdhBytes = peerEcdh.getEncoded();

        // Generate ephemeral X25519 key pair
        AsymmetricCipherKeyPair ecdhKeyPair = generateX25519Keypair();
        X25519PublicKeyParameters ecdhPub = (X25519PublicKeyParameters) ecdhKeyPair.getPublic();
        X25519PrivateKeyParameters ecdhPriv = (X25519PrivateKeyParameters) ecdhKeyPair.getPrivate();
        byte[] ecdhPubBytes = ecdhPub.getEncoded();

        // Kyber encapsulation
        EncapsulationResult encapResult = initiatorEncapsulate(peerKem);

        // X25519 key agreement
        byte[] ssEcdh = x25519SharedSecret(ecdhPriv, peerEcdh);

        // Derive hybrid shared secret, bound to the public values of the exchange
        byte[] ssHybrid = Kdf.deriveHybridSharedSecret(encapResult.sharedSecret, ssEcdh,
                Kdf.kemContext(peerKemBytes, peerEcdhBytes, encapResult.ciphertext, ecdhPubBytes));

        // Sign the transcript hash, which covers both identities, the
        // responder's prekeys and both handshake values
        byte[] th = Kdf.transcriptHash(idPub.getEncoded(), peerId.getEncoded(), peerKemBytes, peerEcdhBytes,
                encapResult.ciphertext, ecdhPubBytes);
        byte[] toSign = Kdf.concat(Constants.SIG_CONTEXT_HANDSHAKE, th);

        DilithiumSigner signer = new DilithiumSigner();
        signer.init(true, idPriv);
        byte[] signature = signer.generateSignature(toSign);

        // Bind the shared secret to the transcript
        byte[] ss = Kdf.deriveHandshakeSecret(ssHybrid, th);

        Types.HandshakeMessage msg = new Types.HandshakeMessage(encapResult.ciphertext, ecdhPubBytes, signature);
        return new HandshakeResult(msg, ss, ecdhPriv);
    }

    /**
     * Responder handshake: verify signature and hybrid decapsulation (Section
     * 6.3). kemPub and ecdhPub are the responder's own prekeys, peerId is the
     * initiator's identity key and idPub is the responder's own identity key.
     *
     * @return handshake secret SS0
     */
    public static byte[] responderHandshake(
            Types.HandshakeMessage msg,
            KyberPrivateKeyParameters kemPriv,
            KyberPublicKeyParameters kemPub,
            X25519PrivateKeyParameters ecdhPriv,
            X25519PublicKeyParameters ecdhPub,
            DilithiumPublicKeyParameters peerId,
            DilithiumPublicKeyParameters idPub)
            throws Dice52Exception.InvalidHandshakeSignature {
        byte[] kemPubBytes = kemPub.getEncoded();
        byte[] ecdhPubBytes = ecdhPub.getEncoded();

        // Verify signature over the transcript hash
        byte[] th = Kdf.transcriptHash(peerId.getEncoded(), idPub.getEncoded(), kemPubBytes, ecdhPubBytes,
                msg.kyberCt, msg.ecdhPub);
        byte[] toVerify = Kdf.concat(Constants.SIG_CONTEXT_HANDSHAKE, th);

        DilithiumSigner verifier = new DilithiumSigner();
        verifier.init(false, peerId);

        if (!verifier.verifySignature(toVerify, msg.sig)) {
            throw new Dice52Exception.InvalidHandshakeSignature("Handshake signature verification failed");
        }

        // Decapsulate Kyber
        byte[] ssPq = responderDecapsulate(kemPriv, msg.kyberCt);

        // X25519 key agreement
        X25519PublicKeyParameters peerEcdhPub = new X25519PublicKeyParameters(msg.ecdhPub, 0);
        byte[] ssEcdh = x25519SharedSecret(ecdhPriv, peerEcdhPub);

        // Derive hybrid shared secret, then bind it to the transcript
        byte[] ssHybrid = Kdf.deriveHybridSharedSecret(ssPq, ssEcdh,
                Kdf.kemContext(kemPubBytes, ecdhPubBytes, msg.kyberCt, msg.ecdhPub));

        return Kdf.deriveHandshakeSecret(ssHybrid, th);
    }

    /**
     * Initiator hybrid encapsulate: Alice encapsulates to Bob's public keys.
     * This is the unauthenticated hybrid KEM on its own: it binds neither
     * identity. Use initiatorHandshake to establish a session.
     */
    public static HybridEncapsulationResult initiatorHybridEncapsulate(
            KyberPublicKeyParameters peerKem,
            X25519PublicKeyParameters peerEcdh) {
        // Generate ephemeral X25519 key pair
        AsymmetricCipherKeyPair ecdhKeyPair = generateX25519Keypair();
        X25519PublicKeyParameters ecdhPub = (X25519PublicKeyParameters) ecdhKeyPair.getPublic();
        X25519PrivateKeyParameters ecdhPriv = (X25519PrivateKeyParameters) ecdhKeyPair.getPrivate();
        byte[] ecdhPubBytes = ecdhPub.getEncoded();

        // Kyber encapsulation
        EncapsulationResult encapResult = initiatorEncapsulate(peerKem);

        // X25519 key agreement
        byte[] ssEcdh = x25519SharedSecret(ecdhPriv, peerEcdh);

        // Derive hybrid shared secret
        byte[] ssHybrid = Kdf.deriveHybridSharedSecret(encapResult.sharedSecret, ssEcdh,
                Kdf.kemContext(peerKem.getEncoded(), peerEcdh.getEncoded(), encapResult.ciphertext, ecdhPubBytes));

        return new HybridEncapsulationResult(ssHybrid, encapResult.ciphertext, ecdhPubBytes, ecdhPriv);
    }

    /**
     * Responder hybrid decapsulate: Bob decapsulates using his private keys.
     * kemPub and ecdhPub are Bob's own public keys, which the shared secret is
     * bound to.
     */
    public static byte[] responderHybridDecapsulate(
            KyberPrivateKeyParameters kemPriv,
            KyberPublicKeyParameters kemPub,
            X25519PrivateKeyParameters ecdhPriv,
            X25519PublicKeyParameters ecdhPub,
            byte[] kyberCt,
            byte[] peerEcdhPub) {
        // Decapsulate Kyber
        byte[] ssPq = responderDecapsulate(kemPriv, kyberCt);

        // X25519 key agreement
        X25519PublicKeyParameters peerPub = new X25519PublicKeyParameters(peerEcdhPub, 0);
        byte[] ssEcdh = x25519SharedSecret(ecdhPriv, peerPub);

        // Derive hybrid shared secret
        return Kdf.deriveHybridSharedSecret(ssPq, ssEcdh,
                Kdf.kemContext(kemPub.getEncoded(), ecdhPub.getEncoded(), kyberCt, peerEcdhPub));
    }

    /**
     * Result of KEM encapsulation.
     */
    public static class EncapsulationResult {
        public final byte[] sharedSecret;
        public final byte[] ciphertext;

        public EncapsulationResult(byte[] sharedSecret, byte[] ciphertext) {
            this.sharedSecret = sharedSecret;
            this.ciphertext = ciphertext;
        }
    }

    /**
     * Result of handshake initiation.
     */
    public static class HandshakeResult {
        public final Types.HandshakeMessage message;
        public final byte[] sharedSecret;
        public final X25519PrivateKeyParameters ecdhPriv;

        public HandshakeResult(Types.HandshakeMessage message, byte[] sharedSecret,
                X25519PrivateKeyParameters ecdhPriv) {
            this.message = message;
            this.sharedSecret = sharedSecret;
            this.ecdhPriv = ecdhPriv;
        }
    }
}
