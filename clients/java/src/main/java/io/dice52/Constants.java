package io.dice52;

import java.nio.charset.StandardCharsets;

/**
 * Constants and protocol-specified info strings for the Dice52 protocol.
 */
public final class Constants {

    private Constants() {
        // Utility class
    }

    /** Protocol version */
    public static final int VERSION = 3;

    /** Key length in bytes */
    public static final int KEY_LEN = 32;

    /** Required length of a pre-shared key in bytes (Section 7) */
    public static final int PSK_LEN = 32;

    /** Section 14: Default maximum messages per epoch */
    public static final int DEFAULT_MAX_MESSAGES_PER_EPOCH = 33;

    // Protocol-specified info strings (Section 7, 8, 9)
    public static final byte[] RK_INFO = "Dice52-RK".getBytes(StandardCharsets.UTF_8);
    public static final byte[] KO_INFO = "Dice52-Ko".getBytes(StandardCharsets.UTF_8);
    public static final byte[] CKS_INFO = "Dice52-CKs".getBytes(StandardCharsets.UTF_8);
    public static final byte[] CKR_INFO = "Dice52-CKr".getBytes(StandardCharsets.UTF_8);
    public static final byte[] MK_INFO = "Dice52-MK".getBytes(StandardCharsets.UTF_8);

    // Ratchet info (Section 12)
    public static final byte[] RK_RATCHET_INFO = "Dice52-RK-Ratchet".getBytes(StandardCharsets.UTF_8);
    public static final byte[] RATCHET_CONFIRM_INFO = "Dice52-Ratchet-Confirm".getBytes(StandardCharsets.UTF_8);

    // Hybrid KEM info strings (Section 3.1, 3.4)
    public static final byte[] HYBRID_SS_INFO = "Dice52-Hybrid-SS".getBytes(StandardCharsets.UTF_8);
    public static final byte[] KEM_CONTEXT_INFO = "Dice52-KEM-Context".getBytes(StandardCharsets.UTF_8);

    // Handshake transcript binding (Section 6.4)
    public static final byte[] TRANSCRIPT_INFO = "Dice52-Transcript".getBytes(StandardCharsets.UTF_8);
    public static final byte[] HANDSHAKE_SS_INFO = "Dice52-Handshake-SS".getBytes(StandardCharsets.UTF_8);

    // X25519 key sizes
    public static final int X25519_PUBLIC_KEY_SIZE = 32;
    public static final int X25519_PRIVATE_KEY_SIZE = 32;

    // Ko enhancement info strings (Section 7.1)
    public static final byte[] KO_COMMIT_PREFIX = "Dice52-Ko-Commit".getBytes(StandardCharsets.UTF_8);
    public static final byte[] KO_COMMIT_KEY_INFO = "Dice52-Ko-CommitKey".getBytes(StandardCharsets.UTF_8);
    public static final byte[] KO_ENHANCED_INFO = "Dice52-Ko-Enhanced".getBytes(StandardCharsets.UTF_8);

    // Resumption PSK export (Section 7.3)
    public static final byte[] RESUMPTION_PSK_INFO = "Dice52-Resumption-PSK".getBytes(StandardCharsets.UTF_8);

    // Signature context (Section 4). Every signature uses the context followed
    // by a purpose label, so a signature made for one purpose is never valid
    // for another.
    public static final byte[] SIG_CONTEXT = "Dice52-PQ-Signature".getBytes(StandardCharsets.UTF_8);
    public static final byte[] SIG_CONTEXT_PREKEY = "Dice52-PQ-Signature/prekey".getBytes(StandardCharsets.UTF_8);
    public static final byte[] SIG_CONTEXT_HANDSHAKE = "Dice52-PQ-Signature/handshake"
            .getBytes(StandardCharsets.UTF_8);
    public static final byte[] SIG_CONTEXT_RATCHET = "Dice52-PQ-Signature/ratchet".getBytes(StandardCharsets.UTF_8);

    // Role bytes: who a party was in the handshake. They separate the two
    // directions of the Ko commit-reveal exchange (Section 7.1) and of the
    // application messages (Section 9).
    public static final byte ROLE_INITIATOR = 0x01;
    public static final byte ROLE_RESPONDER = 0x02;

    // Sizes of the hybrid identity key and signature (Section 3.2): the
    // Dilithium3 part followed by the Ed25519 part. Bouncy Castle 1.78.1 makes
    // Dilithium3 signatures of 3309 bytes, not the 3293 of the round 3 scheme.
    public static final int IDENTITY_PUBLIC_KEY_SIZE = 1952 + 32;
    public static final int SIGNATURE_SIZE = 3309 + 64;
}
