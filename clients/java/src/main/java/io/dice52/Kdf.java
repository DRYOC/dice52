package io.dice52;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * Key derivation functions using HKDF-SHA256.
 *
 * Key schedule rule (Section 7): the ordering key Ko is the HKDF salt of every
 * derivation that follows the handshake. Secrets being ratcheted are the input
 * keying material, and the info string carries public context only.
 */
public class Kdf {

    private Kdf() {
        // Utility class
    }

    /**
     * Derive a key using HKDF-SHA256 with no salt (Section 3.3).
     */
    public static byte[] hkdfExpand(byte[] secret, byte[] info) {
        return hkdfExpand(secret, info, Constants.KEY_LEN);
    }

    public static byte[] hkdfExpand(byte[] secret, byte[] info, int length) {
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(secret, null, info));
        byte[] out = new byte[length];
        hkdf.generateBytes(out, 0, length);
        return out;
    }

    /**
     * HKDF expand with salt. A null salt is equivalent to a salt of 32 zero
     * bytes (RFC 5869).
     */
    public static byte[] hkdfExpandWithSalt(byte[] secret, byte[] salt, byte[] info, int length) {
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(secret, salt, info));
        byte[] out = new byte[length];
        hkdf.generateBytes(out, 0, length);
        return out;
    }

    /**
     * Hash the public values of one hybrid encapsulation (Section 3.1): the
     * recipient's ML-KEM and X25519 public keys, the ML-KEM ciphertext and the
     * sender's ephemeral X25519 public key.
     *
     * KC = SHA-256("Dice52-KEM-Context" || KEMPub_r || ECDHPub_r || CT_pq ||
     * ECDHPub_e)
     */
    public static byte[] kemContext(byte[] kemPubRecipient, byte[] ecdhPubRecipient, byte[] kyberCt,
            byte[] ecdhPubSender) {
        return sha256(Constants.KEM_CONTEXT_INFO, kemPubRecipient, ecdhPubRecipient, kyberCt, ecdhPubSender);
    }

    /**
     * Derive hybrid shared secret from ML-KEM and X25519 shared secrets, bound to
     * the public values of the exchange (Section 3.1).
     *
     * SS_hybrid = HKDF(SS_pq || SS_ecdh, "Dice52-Hybrid-SS" || KC)
     */
    public static byte[] deriveHybridSharedSecret(byte[] ssPq, byte[] ssEcdh, byte[] kemContext) {
        byte[] combined = concat(ssPq, ssEcdh);
        return hkdfExpand(combined, concat(Constants.HYBRID_SS_INFO, kemContext));
    }

    /**
     * Hash both identities and every handshake value (Section 6.4).
     *
     * TH = SHA-256("Dice52-Transcript" || IK_i || IK_r || KEMPub_r || ECDHPub_r
     * || CT_pq || ECDHPub_i)
     */
    public static byte[] transcriptHash(byte[] idPubInitiator, byte[] idPubResponder, byte[] kemPubResponder,
            byte[] ecdhPubResponder, byte[] kyberCt, byte[] ecdhPubInitiator) {
        return sha256(Constants.TRANSCRIPT_INFO, idPubInitiator, idPubResponder, kemPubResponder,
                ecdhPubResponder, kyberCt, ecdhPubInitiator);
    }

    /**
     * Bind the hybrid shared secret to the handshake transcript, and so to both
     * identities (Section 6.4).
     *
     * SS0 = HKDF(SS_hybrid, "Dice52-Handshake-SS" || TH)
     */
    public static byte[] deriveHandshakeSecret(byte[] ssHybrid, byte[] transcriptHash) {
        return hkdfExpand(ssHybrid, concat(Constants.HANDSHAKE_SS_INFO, transcriptHash));
    }

    /**
     * Derive the ordering key for a new root key (Section 7, 12.5). At the
     * handshake prevKo is the pre-shared key, or null.
     *
     * Ko = HKDF(IKM = RK, salt = Ko_prev, "Dice52-Ko")
     */
    public static byte[] deriveKo(byte[] rk, byte[] prevKo) {
        return hkdfExpandWithSalt(rk, prevKo, Constants.KO_INFO, Constants.KEY_LEN);
    }

    /**
     * Derive RK and Ko from the handshake secret (Section 7). psk is an optional
     * 32-byte pre-shared key that seeds Ko; pass null for none. With a PSK, Ko
     * and every key derived under it stay secret even if the hybrid KEM is
     * broken.
     *
     * @return array of [root_key, ko]
     * @throws IllegalArgumentException if psk is present and not 32 bytes
     */
    public static byte[][] deriveInitialKeys(byte[] ss, byte[] psk) {
        if (psk != null && psk.length != 0 && psk.length != Constants.PSK_LEN) {
            throw new IllegalArgumentException("psk must be exactly 32 bytes");
        }
        byte[] rk = hkdfExpand(ss, Constants.RK_INFO);
        byte[] ko = deriveKo(rk, psk);
        return new byte[][] { rk, ko };
    }

    /**
     * Initialize CKs and CKr from RK and Ko (Section 8).
     *
     * @return array of [chain_key_send, chain_key_receive]
     */
    public static byte[][] initChainKeys(byte[] rk, byte[] ko) {
        // CKs = HKDF(IKM = RK, salt = Ko, "Dice52-CKs")
        byte[] cks = hkdfExpandWithSalt(rk, ko, Constants.CKS_INFO, Constants.KEY_LEN);

        // CKr = HKDF(IKM = RK, salt = Ko, "Dice52-CKr")
        byte[] ckr = hkdfExpandWithSalt(rk, ko, Constants.CKR_INFO, Constants.KEY_LEN);

        return new byte[][] { cks, ckr };
    }

    /**
     * Perform the root key step of a PQ ratchet (Section 12.5).
     */
    public static byte[] ratchetRk(byte[] oldRk, byte[] ss, byte[] ko) {
        // RK = HKDF(IKM = RK || SS, salt = Ko, "Dice52-RK-Ratchet")
        byte[] combined = concat(oldRk, ss);
        return hkdfExpandWithSalt(combined, ko, Constants.RK_RATCHET_INFO, Constants.KEY_LEN);
    }

    /**
     * Derive the tag that proves the responder of a ratchet holds the new keys
     * (Section 12.5). The initiator checks it before it replaces its own keys,
     * so a response from anyone else changes nothing.
     *
     * Confirm = HKDF(IKM = RK', salt = Ko', "Dice52-Ratchet-Confirm")
     */
    public static byte[] ratchetConfirm(byte[] newRk, byte[] newKo) {
        return hkdfExpandWithSalt(newRk, newKo, Constants.RATCHET_CONFIRM_INFO, Constants.KEY_LEN);
    }

    /**
     * Encode the AEAD associated data of a message (Section 10.1):
     * Version || Epoch || MessageNumber || dir
     *
     * dir is the role byte of the sender. A receiver passes its peer's role and
     * never takes it from the message.
     */
    public static byte[] associatedData(long epoch, long n, byte dir) {
        ByteBuffer buf = ByteBuffer.allocate(1 + 8 + 8 + 1);
        buf.put((byte) Constants.VERSION);
        buf.putLong(epoch);
        buf.putLong(n);
        buf.put(dir);
        return buf.array();
    }

    /**
     * Derive the next chain key and a direction-bound message key (Section 9).
     * dir is the role byte of the sender.
     *
     * CK_next || MK = HKDF(IKM = CK, salt = Ko, "Dice52-MK" || dir || n)
     *
     * @return array of [next_chain_key, message_key]
     */
    public static byte[][] ckToMk(byte[] ck, byte[] ko, long n, byte dir) {
        // Build info: MK_INFO || dir || n (8 bytes big-endian)
        ByteBuffer buf = ByteBuffer.allocate(Constants.MK_INFO.length + 1 + 8);
        buf.put(Constants.MK_INFO);
        buf.put(dir);
        buf.putLong(n);
        byte[] info = buf.array();

        byte[] out = hkdfExpandWithSalt(ck, ko, info, 64);

        byte[] nextCk = Arrays.copyOfRange(out, 0, 32);
        byte[] mk = Arrays.copyOfRange(out, 32, 64);

        return new byte[][] { nextCk, mk };
    }

    // ============================================================================
    // Ko Enhancement Functions (Section 7.1)
    // ============================================================================

    /**
     * Derive the temporary key one role uses to encrypt its commit and reveal
     * messages (Section 7.1.2). Each role has its own key, so the two parties
     * never encrypt under the same key and nonce.
     *
     * TK_role = HKDF(IKM = RK, salt = Ko, "Dice52-Ko-CommitKey" || role || epoch)
     */
    public static byte[] deriveKoCommitKey(byte[] rk, byte[] ko, byte role, long epoch) {
        // Build info: KO_COMMIT_KEY_INFO || role || epoch (8 bytes big-endian)
        ByteBuffer buf = ByteBuffer.allocate(Constants.KO_COMMIT_KEY_INFO.length + 1 + 8);
        buf.put(Constants.KO_COMMIT_KEY_INFO);
        buf.put(role);
        buf.putLong(epoch);

        return hkdfExpandWithSalt(rk, ko, buf.array(), Constants.KEY_LEN);
    }

    /**
     * Create a commitment to entropy, bound to the sender's role, the session
     * and the epoch (Section 7.1.2).
     *
     * Commit = SHA-256("Dice52-Ko-Commit" || role || SessionID || epoch || R)
     */
    public static byte[] commitEntropy(int sessionId, byte role, long epoch, byte[] entropy) {
        ByteBuffer buf = ByteBuffer.allocate(1 + 4 + 8);
        buf.put(role);
        buf.putInt(sessionId);
        buf.putLong(epoch);
        return sha256(Constants.KO_COMMIT_PREFIX, buf.array(), entropy);
    }

    /**
     * Verify an entropy commitment (Section 7.1.3).
     */
    public static boolean verifyCommit(int sessionId, byte role, long epoch, byte[] entropy, byte[] commit) {
        byte[] expected = commitEntropy(sessionId, role, epoch, entropy);
        return MessageDigest.isEqual(expected, commit);
    }

    /**
     * Mix the entropy contributed by both parties into Ko (Section 7.1.4).
     *
     * Ko = HKDF(IKM = R_initiator || R_responder, salt = Ko, "Dice52-Ko-Enhanced")
     */
    public static byte[] deriveEnhancedKo(byte[] ko, byte[] rInitiator, byte[] rResponder) {
        byte[] combined = concat(rInitiator, rResponder);
        return hkdfExpandWithSalt(combined, ko, Constants.KO_ENHANCED_INFO, Constants.KEY_LEN);
    }

    /**
     * Export a secret for use as the PSK of a later session between the same two
     * parties (Section 7.3).
     *
     * PSK_next = HKDF(IKM = RK, salt = Ko, "Dice52-Resumption-PSK")
     */
    public static byte[] deriveResumptionPsk(byte[] rk, byte[] ko) {
        return hkdfExpandWithSalt(rk, ko, Constants.RESUMPTION_PSK_INFO, Constants.KEY_LEN);
    }

    // ============================================================================
    // Helper methods
    // ============================================================================

    private static byte[] sha256(byte[]... parts) {
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            for (byte[] part : parts) {
                sha256.update(part);
            }
            return sha256.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }

    public static byte[] concat(byte[]... arrays) {
        int totalLength = 0;
        for (byte[] arr : arrays) {
            totalLength += arr.length;
        }
        byte[] result = new byte[totalLength];
        int offset = 0;
        for (byte[] arr : arrays) {
            System.arraycopy(arr, 0, result, offset, arr.length);
            offset += arr.length;
        }
        return result;
    }
}
