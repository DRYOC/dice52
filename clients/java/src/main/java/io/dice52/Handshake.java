package io.dice52;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator;
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.pqc.crypto.mldsa.*;
import org.bouncycastle.pqc.crypto.mlkem.*;

import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Handshake protocol using hybrid KEM (ML-KEM-768 + X25519) and hybrid
 * signatures (ML-DSA-65 + Ed25519).
 */
public class Handshake {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    // ML-KEM-768 parameters (FIPS 203)
    public static final MLKEMParameters MLKEM_PARAMS = MLKEMParameters.ml_kem_768;

    // ML-DSA-65 parameters (FIPS 204), pure: not the pre-hash variant
    public static final MLDSAParameters MLDSA_PARAMS = MLDSAParameters.ml_dsa_65;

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
     * Generate a new ML-KEM-768 key pair.
     *
     * @return AsymmetricCipherKeyPair containing public and private keys
     */
    public static AsymmetricCipherKeyPair generateKemKeypair() {
        MLKEMKeyPairGenerator gen = new MLKEMKeyPairGenerator();
        gen.init(new MLKEMKeyGenerationParameters(SECURE_RANDOM, MLKEM_PARAMS));
        return gen.generateKeyPair();
    }

    /**
     * Generate a new ML-DSA-65 key pair.
     *
     * @return AsymmetricCipherKeyPair containing public and private keys
     */
    public static AsymmetricCipherKeyPair generateSigningKeypair() {
        MLDSAKeyPairGenerator gen = new MLDSAKeyPairGenerator();
        gen.init(new MLDSAKeyGenerationParameters(SECURE_RANDOM, MLDSA_PARAMS));
        return gen.generateKeyPair();
    }

    /**
     * Generate a hybrid identity key pair: one ML-DSA-65 key and one Ed25519
     * key (Section 4).
     *
     * @return AsymmetricCipherKeyPair containing a Types.IdentityPublicKey and
     *         a Types.IdentityPrivateKey
     */
    public static AsymmetricCipherKeyPair generateIdentity() {
        AsymmetricCipherKeyPair mldsa = generateSigningKeypair();

        Ed25519KeyPairGenerator gen = new Ed25519KeyPairGenerator();
        gen.init(new Ed25519KeyGenerationParameters(SECURE_RANDOM));
        AsymmetricCipherKeyPair ed25519 = gen.generateKeyPair();

        return new AsymmetricCipherKeyPair(
                new Types.IdentityPublicKey((MLDSAPublicKeyParameters) mldsa.getPublic(),
                        (Ed25519PublicKeyParameters) ed25519.getPublic()),
                new Types.IdentityPrivateKey((MLDSAPrivateKeyParameters) mldsa.getPrivate(),
                        (Ed25519PrivateKeyParameters) ed25519.getPrivate()));
    }

    /**
     * Sign data with both keys of a hybrid identity (Section 3.2):
     * Sig = Sig_mldsa || Sig_ed25519
     */
    static byte[] sign(Types.IdentityPrivateKey idPriv, byte[] data) {
        // Pure ML-DSA with hedged signing (FIPS 204). The context string is
        // empty, which is what MLDSASigner uses when it is not given a
        // ParametersWithContext.
        MLDSASigner mldsa = new MLDSASigner();
        mldsa.init(true, new ParametersWithRandom(idPriv.mldsa, SECURE_RANDOM));
        mldsa.update(data, 0, data.length);

        Ed25519Signer ed25519 = new Ed25519Signer();
        ed25519.init(true, idPriv.ed25519);
        ed25519.update(data, 0, data.length);

        try {
            return Kdf.concat(mldsa.generateSignature(), ed25519.generateSignature());
        } catch (org.bouncycastle.crypto.CryptoException e) {
            throw new RuntimeException("Signing failed", e);
        }
    }

    /**
     * Accept a hybrid signature only if both of its halves verify, so a forger
     * has to break ML-DSA and Ed25519 (Section 3.2).
     */
    static boolean verify(Types.IdentityPublicKey idPub, byte[] data, byte[] sig) {
        if (sig == null || sig.length != Constants.SIGNATURE_SIZE) {
            return false;
        }
        int mldsaLen = sig.length - Ed25519PrivateKeyParameters.SIGNATURE_SIZE;

        // Pure ML-DSA with an empty context string, as in sign
        MLDSASigner mldsa = new MLDSASigner();
        mldsa.init(false, idPub.mldsa);
        mldsa.update(data, 0, data.length);

        Ed25519Signer ed25519 = new Ed25519Signer();
        ed25519.init(false, idPub.ed25519);
        ed25519.update(data, 0, data.length);

        return mldsa.verifySignature(Arrays.copyOfRange(sig, 0, mldsaLen))
                && ed25519.verifySignature(Arrays.copyOfRange(sig, mldsaLen, sig.length));
    }

    /**
     * Initiator encapsulate: Alice encapsulates to Bob's public key (Section 7).
     *
     * @return EncapsulationResult containing shared secret and ciphertext
     */
    public static EncapsulationResult initiatorEncapsulate(MLKEMPublicKeyParameters peerPub) {
        MLKEMGenerator kemGen = new MLKEMGenerator(SECURE_RANDOM);
        org.bouncycastle.crypto.SecretWithEncapsulation encap = kemGen.generateEncapsulated(peerPub);
        return new EncapsulationResult(encap.getSecret(), encap.getEncapsulation());
    }

    /**
     * Responder decapsulate: Bob decapsulates using his private key (Section 7).
     */
    public static byte[] responderDecapsulate(MLKEMPrivateKeyParameters ourPriv, byte[] ct) {
        MLKEMExtractor extractor = new MLKEMExtractor(ourPriv);
        return extractor.extractSecret(ct);
    }

    /**
     * Sign the responder's ML-KEM and X25519 public keys with its identity key
     * (Section 4.1). The initiator verifies this signature before it
     * encapsulates, so it never sends a secret to keys the responder does not
     * own.
     *
     * Signed data: "Dice52-PQ-Signature/prekey" || KEMPub || ECDHPub
     */
    public static byte[] signPrekeys(
            Types.IdentityPrivateKey idPriv,
            MLKEMPublicKeyParameters kemPub,
            X25519PublicKeyParameters ecdhPub) {
        return sign(idPriv, Kdf.concat(Constants.SIG_CONTEXT_PREKEY, kemPub.getEncoded(), ecdhPub.getEncoded()));
    }

    /**
     * Verify the responder's signature over its prekeys (Section 4.1).
     */
    public static boolean verifyPrekeys(
            Types.IdentityPublicKey idPub,
            MLKEMPublicKeyParameters kemPub,
            X25519PublicKeyParameters ecdhPub,
            byte[] sig) {
        return verify(idPub, Kdf.concat(Constants.SIG_CONTEXT_PREKEY, kemPub.getEncoded(), ecdhPub.getEncoded()),
                sig);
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
            MLKEMPublicKeyParameters peerKem,
            X25519PublicKeyParameters peerEcdh,
            byte[] prekeySig,
            Types.IdentityPublicKey peerId,
            Types.IdentityPrivateKey idPriv,
            Types.IdentityPublicKey idPub)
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

        // ML-KEM encapsulation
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
        byte[] signature = sign(idPriv, Kdf.concat(Constants.SIG_CONTEXT_HANDSHAKE, th));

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
            MLKEMPrivateKeyParameters kemPriv,
            MLKEMPublicKeyParameters kemPub,
            X25519PrivateKeyParameters ecdhPriv,
            X25519PublicKeyParameters ecdhPub,
            Types.IdentityPublicKey peerId,
            Types.IdentityPublicKey idPub)
            throws Dice52Exception.InvalidHandshakeSignature {
        byte[] kemPubBytes = kemPub.getEncoded();
        byte[] ecdhPubBytes = ecdhPub.getEncoded();

        // Verify signature over the transcript hash
        byte[] th = Kdf.transcriptHash(peerId.getEncoded(), idPub.getEncoded(), kemPubBytes, ecdhPubBytes,
                msg.kyberCt, msg.ecdhPub);
        if (!verify(peerId, Kdf.concat(Constants.SIG_CONTEXT_HANDSHAKE, th), msg.sig)) {
            throw new Dice52Exception.InvalidHandshakeSignature("Handshake signature verification failed");
        }

        // Decapsulate ML-KEM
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
            MLKEMPublicKeyParameters peerKem,
            X25519PublicKeyParameters peerEcdh) {
        // Generate ephemeral X25519 key pair
        AsymmetricCipherKeyPair ecdhKeyPair = generateX25519Keypair();
        X25519PublicKeyParameters ecdhPub = (X25519PublicKeyParameters) ecdhKeyPair.getPublic();
        X25519PrivateKeyParameters ecdhPriv = (X25519PrivateKeyParameters) ecdhKeyPair.getPrivate();
        byte[] ecdhPubBytes = ecdhPub.getEncoded();

        // ML-KEM encapsulation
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
            MLKEMPrivateKeyParameters kemPriv,
            MLKEMPublicKeyParameters kemPub,
            X25519PrivateKeyParameters ecdhPriv,
            X25519PublicKeyParameters ecdhPub,
            byte[] kyberCt,
            byte[] peerEcdhPub) {
        // Decapsulate ML-KEM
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
