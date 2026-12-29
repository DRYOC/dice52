package io.dice52;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.modes.ChaCha20Poly1305;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;
import org.bouncycastle.pqc.crypto.crystals.kyber.*;

import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Session state for a Dice52 PQ ratchet session.
 */
public class Session {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final ReentrantLock lock = new ReentrantLock();

    private byte[] rk; // Root key
    private byte[] ko; // Ordering key
    private byte[] cks; // Chain key send
    private byte[] ckr; // Chain key receive

    private long ns; // Send message counter
    private long nr; // Receive message counter
    private long epoch; // Epoch counter

    private KyberPublicKeyParameters kemPub; // Our KEM public key
    private KyberPrivateKeyParameters kemPriv; // Our KEM private key
    private X25519PublicKeyParameters ecdhPub; // Our X25519 public key for hybrid KEM
    private X25519PrivateKeyParameters ecdhPriv; // Our X25519 private key for hybrid KEM
    private Types.IdentityPublicKey idPub; // Our identity public key
    private Types.IdentityPrivateKey idPriv; // Our identity private key
    private Types.IdentityPublicKey peerId; // Peer's identity public key

    private final int sessionId;

    private Types.KoEnhancementState koEnhancement;
    private boolean koEnhanced;
    private final boolean isInitiator;

    private Types.ParanoidConfig paranoidConfig;
    private long lastKoEnhancedEpoch;
    private boolean pendingKoReenhance;

    // A ratchet message was sent and its response is awaited (Section 12.4)
    private boolean ratchetPending;

    public Session(
            int sessionId,
            byte[] rk,
            byte[] ko,
            byte[] cks,
            byte[] ckr,
            KyberPublicKeyParameters kemPub,
            KyberPrivateKeyParameters kemPriv,
            Types.IdentityPublicKey idPub,
            Types.IdentityPrivateKey idPriv,
            Types.IdentityPublicKey peerId,
            boolean isInitiator) {
        this.sessionId = sessionId;
        this.rk = rk;
        this.ko = ko;
        this.cks = cks;
        this.ckr = ckr;
        this.kemPub = kemPub;
        this.kemPriv = kemPriv;

        // Generate initial X25519 keypair for hybrid KEM
        AsymmetricCipherKeyPair ecdhKeyPair = Handshake.generateX25519Keypair();
        this.ecdhPub = (X25519PublicKeyParameters) ecdhKeyPair.getPublic();
        this.ecdhPriv = (X25519PrivateKeyParameters) ecdhKeyPair.getPrivate();

        this.idPub = idPub;
        this.idPriv = idPriv;
        this.peerId = peerId;
        this.isInitiator = isInitiator;

        this.ns = 0;
        this.nr = 0;
        this.epoch = 0;

        this.koEnhancement = null;
        this.koEnhanced = false;

        this.paranoidConfig = new Types.ParanoidConfig();
        this.lastKoEnhancedEpoch = 0;
        this.pendingKoReenhance = false;
    }

    /**
     * Create a new session with explicit X25519 keys for hybrid KEM.
     */
    public Session(
            int sessionId,
            byte[] rk,
            byte[] ko,
            byte[] cks,
            byte[] ckr,
            KyberPublicKeyParameters kemPub,
            KyberPrivateKeyParameters kemPriv,
            X25519PublicKeyParameters ecdhPub,
            X25519PrivateKeyParameters ecdhPriv,
            X25519PublicKeyParameters peerEcdhPub,
            Types.IdentityPublicKey idPub,
            Types.IdentityPrivateKey idPriv,
            Types.IdentityPublicKey peerId,
            boolean isInitiator) {
        this.sessionId = sessionId;
        this.rk = rk;
        this.ko = ko;
        this.cks = cks;
        this.ckr = ckr;
        this.kemPub = kemPub;
        this.kemPriv = kemPriv;

        // Use provided X25519 keys
        this.ecdhPub = ecdhPub;
        this.ecdhPriv = ecdhPriv;
        // peerEcdhPub is stored for future hybrid ratchets

        this.idPub = idPub;
        this.idPriv = idPriv;
        this.peerId = peerId;
        this.isInitiator = isInitiator;

        this.ns = 0;
        this.nr = 0;
        this.epoch = 0;

        this.koEnhancement = null;
        this.koEnhanced = false;

        this.paranoidConfig = new Types.ParanoidConfig();
        this.lastKoEnhancedEpoch = 0;
        this.pendingKoReenhance = false;
    }

    public void setParanoidMode(Types.ParanoidConfig config) throws Dice52Exception.ConfigError {
        config.validate();
        lock.lock();
        try {
            this.paranoidConfig = config;
        } finally {
            lock.unlock();
        }
    }

    public Types.ParanoidConfig getParanoidConfig() {
        lock.lock();
        try {
            return paranoidConfig;
        } finally {
            lock.unlock();
        }
    }

    public boolean isParanoidMode() {
        lock.lock();
        try {
            return paranoidConfig.enabled;
        } finally {
            lock.unlock();
        }
    }

    public boolean needsKoReenhancement() {
        lock.lock();
        try {
            return pendingKoReenhance;
        } finally {
            lock.unlock();
        }
    }

    private int getMaxMessagesPerEpoch() {
        if (paranoidConfig.enabled && paranoidConfig.maxMessagesPerEpoch > 0) {
            return paranoidConfig.maxMessagesPerEpoch;
        }
        return Constants.DEFAULT_MAX_MESSAGES_PER_EPOCH;
    }

    /**
     * Send encrypts and sends a message (Section 11).
     */
    public Types.Message send(byte[] pt)
            throws Dice52Exception.EpochExhausted, Dice52Exception.KoEnhancementError {
        lock.lock();
        try {
            // Section 14: Enforce epoch limit
            int maxMessages = getMaxMessagesPerEpoch();
            if (ns >= maxMessages) {
                throw new Dice52Exception.EpochExhausted("Epoch exhausted: rekey required");
            }

            // Section 7.1: no application message before the ordering key is
            // enhanced, or while a re-enhancement is due (Section 7.2.2). The
            // commit-reveal also confirms that the peer derived the same keys.
            if (!koEnhanced || pendingKoReenhance) {
                throw new Dice52Exception.KoEnhancementError("Ko enhancement required before sending");
            }

            // Section 9: the message key is bound to the sender's role
            byte dir = localRole();
            byte[][] ckMk = Kdf.ckToMk(cks, ko, ns, dir);
            cks = ckMk[0];
            byte[] mk = ckMk[1];

            // Section 10.1: AD covers version, epoch, message number and direction
            Types.Header header = new Types.Header(Constants.VERSION, epoch, ns);
            byte[] ct = Crypto.encrypt(mk, sessionId, epoch, ns, Kdf.associatedData(epoch, ns, dir), pt);
            Crypto.zeroBytes(mk);
            ns++;

            return new Types.Message(
                    Base64.getEncoder().encodeToString(header.toJson()),
                    Base64.getEncoder().encodeToString(ct));
        } finally {
            lock.unlock();
        }
    }

    /**
     * Receive decrypts a received message (Section 12).
     */
    public byte[] receive(Types.Message msg) throws Dice52Exception {
        lock.lock();
        try {
            Types.Header header = Types.Header.fromJson(Base64.getDecoder().decode(msg.header));

            if (header.version != Constants.VERSION) {
                throw new Dice52Exception("Unsupported protocol version");
            }

            // Section 16: Message numbers must be monotonically increasing
            if (header.msgNum < nr) {
                throw new Dice52Exception.ReplayDetected("Message number too low");
            }

            byte[] ct = Base64.getDecoder().decode(msg.body);

            // Enforce epoch match on receive
            if (header.epoch != epoch) {
                throw new Dice52Exception.EpochMismatch("Epoch mismatch");
            }

            // Section 13: no message number at or beyond the epoch limit. This also
            // bounds the work an unauthenticated header can cause below.
            if (header.msgNum >= Constants.DEFAULT_MAX_MESSAGES_PER_EPOCH) {
                throw new Dice52Exception.EpochExhausted("Message number beyond the epoch limit");
            }

            // Section 11: derive MK on a copy of the chain, stepping over the numbers
            // of lost messages. The direction is the peer's role, taken from the
            // session and not from the message. CKr and Nr are replaced only once
            // the AEAD has accepted the message.
            byte dir = peerRole();
            byte[] ck = ckr;
            for (long n = nr; n < header.msgNum; n++) {
                byte[][] skipped = Kdf.ckToMk(ck, ko, n, dir);
                Crypto.zeroBytes(skipped[1]); // Key of a lost message, never used
                ck = skipped[0];
            }
            byte[][] ckMk = Kdf.ckToMk(ck, ko, header.msgNum, dir);
            byte[] mk = ckMk[1];

            byte[] pt = Crypto.decrypt(mk, sessionId, header.epoch, header.msgNum,
                    Kdf.associatedData(header.epoch, header.msgNum, dir), ct);
            Crypto.zeroBytes(mk);

            ckr = ckMk[0];
            nr = header.msgNum + 1;
            return pt;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Derive the keys a ratchet with shared secret ss leads to, and their
     * confirmation tag, without changing the session (Section 12.5).
     *
     * @return array of [root_key, ko, confirm]
     */
    private byte[][] ratchetKeys(byte[] ss) {
        // The old Ko keys both derivations, so entropy that entered through Ko
        // (PSK, commit-reveal contributions) carries into the new RK and Ko.
        byte[] newRk = Kdf.ratchetRk(rk, ss, ko);
        byte[] newKo = Kdf.deriveKo(newRk, ko);
        return new byte[][] { newRk, newKo, Kdf.ratchetConfirm(newRk, newKo) };
    }

    // Move the session to the keys of a PQ ratchet step (Section 12.5)
    private void applyRatchet(byte[] newRk, byte[] newKo, boolean asInitiator) {
        rk = newRk;
        ko = newKo;

        // Reinitialize chain keys
        byte[][] chainKeys = Kdf.initChainKeys(rk, ko);
        if (asInitiator) {
            // Ratchet initiator: CKs sends, CKr receives
            cks = chainKeys[0];
            ckr = chainKeys[1];
        } else {
            // Ratchet responder: swap keys (responder's send = initiator's receive)
            cks = chainKeys[1];
            ckr = chainKeys[0];
        }
        ns = 0;
        nr = 0;
        epoch++;
        ratchetPending = false; // An offer made in the previous epoch is void

        // Paranoid mode: Check if Ko re-enhancement is needed
        if (paranoidConfig.enabled && paranoidConfig.koReenhanceInterval > 0) {
            long epochsSinceLastEnhance = epoch - lastKoEnhancedEpoch;
            if (epochsSinceLastEnhance >= paranoidConfig.koReenhanceInterval) {
                pendingKoReenhance = true;
            }
        }
    }

    // Role byte of this party
    private byte localRole() {
        return isInitiator ? Constants.ROLE_INITIATOR : Constants.ROLE_RESPONDER;
    }

    // Role byte of the peer
    private byte peerRole() {
        return isInitiator ? Constants.ROLE_RESPONDER : Constants.ROLE_INITIATOR;
    }

    /**
     * Build the data signed by a ratchet initiator (Section 12.2):
     * "Dice52-PQ-Signature/ratchet" || SessionID || Epoch || KEMPub || ECDHPub
     */
    private static byte[] ratchetSignedData(int sessionId, long epoch, byte[] kemPub, byte[] ecdhPub) {
        ByteBuffer buf = ByteBuffer.allocate(4 + 8);
        buf.putInt(sessionId);
        buf.putLong(epoch);
        return Kdf.concat(Constants.SIG_CONTEXT_RATCHET, buf.array(), kemPub, ecdhPub);
    }

    /**
     * Initiate a hybrid PQ ratchet with a hybrid signature (Section 12.2).
     */
    public Types.RatchetMessage initiateRatchet() {
        lock.lock();
        try {
            // Generate new Kyber key pair
            AsymmetricCipherKeyPair keypair = Handshake.generateKemKeypair();
            kemPub = (KyberPublicKeyParameters) keypair.getPublic();
            kemPriv = (KyberPrivateKeyParameters) keypair.getPrivate();

            // Generate new X25519 key pair
            AsymmetricCipherKeyPair ecdhKeypair = Handshake.generateX25519Keypair();
            ecdhPub = (X25519PublicKeyParameters) ecdhKeypair.getPublic();
            ecdhPriv = (X25519PrivateKeyParameters) ecdhKeypair.getPrivate();

            // Get public key bytes
            byte[] pubKeyBytes = kemPub.getEncoded();
            byte[] ecdhPubBytes = ecdhPub.getEncoded();

            // Sign both public keys, bound to this session and epoch so the
            // signed message cannot be replayed in another session or epoch
            byte[] signature = Handshake.sign(idPriv,
                    ratchetSignedData(sessionId, epoch, pubKeyBytes, ecdhPubBytes));
            ratchetPending = true;

            return new Types.RatchetMessage(pubKeyBytes, ecdhPubBytes, signature, null, null);
        } finally {
            lock.unlock();
        }
    }

    /**
     * Respond to initiator's hybrid ratchet message (Section 12.3).
     */
    public Types.RatchetMessage respondRatchet(Types.RatchetMessage msg)
            throws Dice52Exception.InvalidRatchetSignature, Dice52Exception.KemError {
        lock.lock();
        try {
            if (msg.pubKey == null || msg.sig == null || msg.ecdhPub == null) {
                throw new Dice52Exception.KemError("Missing public key, signature, or ECDH key");
            }

            // Verify signature over SessionID || Epoch || KEMPub || ECDHPub
            if (!Handshake.verify(peerId, ratchetSignedData(sessionId, epoch, msg.pubKey, msg.ecdhPub), msg.sig)) {
                throw new Dice52Exception.InvalidRatchetSignature("Ratchet signature verification failed");
            }

            // Parse peer's public keys
            KyberPublicKeyParameters peerKemPub = new KyberPublicKeyParameters(Handshake.KYBER_PARAMS, msg.pubKey);
            X25519PublicKeyParameters peerEcdhPub = new X25519PublicKeyParameters(msg.ecdhPub, 0);

            // Generate ephemeral X25519 key pair for response
            AsymmetricCipherKeyPair respEcdhKeypair = Handshake.generateX25519Keypair();
            X25519PublicKeyParameters respEcdhPub = (X25519PublicKeyParameters) respEcdhKeypair.getPublic();
            X25519PrivateKeyParameters respEcdhPriv = (X25519PrivateKeyParameters) respEcdhKeypair.getPrivate();

            // Kyber encapsulation
            KyberKEMGenerator kemGen = new KyberKEMGenerator(SECURE_RANDOM);
            org.bouncycastle.crypto.SecretWithEncapsulation encap = kemGen.generateEncapsulated(peerKemPub);

            // X25519 key agreement
            byte[] ssEcdh = Handshake.x25519SharedSecret(respEcdhPriv, peerEcdhPub);

            // Derive hybrid shared secret, bound to the public values of the exchange
            byte[] respEcdhPubBytes = respEcdhPub.getEncoded();
            byte[] ssHybrid = Kdf.deriveHybridSharedSecret(encap.getSecret(), ssEcdh,
                    Kdf.kemContext(msg.pubKey, msg.ecdhPub, encap.getEncapsulation(), respEcdhPubBytes));

            // The tag over the new keys lets the initiator tell this response from
            // a forged one before it replaces its own keys
            byte[][] keys = ratchetKeys(ssHybrid);
            applyRatchet(keys[0], keys[1], false); // Responder

            return new Types.RatchetMessage(null, respEcdhPubBytes, null, encap.getEncapsulation(), keys[2]);
        } finally {
            lock.unlock();
        }
    }

    /**
     * Finalize the hybrid ratchet on the initiator side (Section 12.4).
     */
    public void finalizeRatchet(Types.RatchetMessage msg) throws Dice52Exception.KemError {
        lock.lock();
        try {
            // Take a response only while our own ratchet message is unanswered, so
            // that an unsolicited or replayed one cannot move the session to new keys
            if (!ratchetPending) {
                throw new Dice52Exception.KemError("No ratchet in progress");
            }

            if (msg.ct == null || msg.ecdhPub == null) {
                throw new Dice52Exception.KemError("Missing ciphertext or ECDH key");
            }

            // Decapsulate Kyber ciphertext
            KyberKEMExtractor extractor = new KyberKEMExtractor(kemPriv);
            byte[] ssPq = extractor.extractSecret(msg.ct);

            // X25519 key agreement with responder's ephemeral public key
            X25519PublicKeyParameters peerEcdhPub = new X25519PublicKeyParameters(msg.ecdhPub, 0);
            byte[] ssEcdh = Handshake.x25519SharedSecret(ecdhPriv, peerEcdhPub);

            // Derive hybrid shared secret, bound to the public values of the exchange
            byte[] ssHybrid = Kdf.deriveHybridSharedSecret(ssPq, ssEcdh,
                    Kdf.kemContext(kemPub.getEncoded(), ecdhPub.getEncoded(), msg.ct, msg.ecdhPub));

            // Decapsulation accepts any ciphertext, so the shared secret alone proves
            // nothing. Only the peer, who holds RK and Ko, can produce the tag over
            // the new keys: check it before anything changes, and leave the ratchet
            // pending on failure so the genuine response can still arrive.
            byte[][] keys = ratchetKeys(ssHybrid);
            if (!MessageDigest.isEqual(keys[2], msg.confirm)) {
                throw new Dice52Exception.KemError("Ratchet confirmation invalid");
            }

            applyRatchet(keys[0], keys[1], true); // Initiator
        } finally {
            lock.unlock();
        }
    }

    public long getEpoch() {
        lock.lock();
        try {
            return epoch;
        } finally {
            lock.unlock();
        }
    }

    public int getSessionId() {
        return sessionId;
    }

    public boolean isKoEnhanced() {
        lock.lock();
        try {
            return koEnhanced;
        } finally {
            lock.unlock();
        }
    }

    // =========================================================================
    // Ko Enhancement Protocol (Section 7.1)
    // =========================================================================

    /**
     * Start Ko enhancement: generate local entropy and create commit message.
     * The temporary keys come from the session's own RK and Ko, so the handshake
     * secret does not have to be kept after the initial keys are derived.
     */
    public Types.KoCommitMessage koStartEnhancement() throws Dice52Exception.KoEnhancementError {
        lock.lock();
        try {
            if (koEnhanced) {
                throw new Dice52Exception.KoEnhancementError("Ko already enhanced");
            }

            // A second start would encrypt a new commit under the same key and nonce
            if (koEnhancement != null) {
                throw new Dice52Exception.KoEnhancementError("Ko enhancement already in progress");
            }

            // Generate local entropy
            byte[] localEntropy = Crypto.randBytes(32);

            // Derive one temporary key per direction
            byte[] tk = Kdf.deriveKoCommitKey(rk, ko, localRole(), epoch);
            byte[] peerTk = Kdf.deriveKoCommitKey(rk, ko, peerRole(), epoch);

            // Create commitment
            byte[] localCommit = Kdf.commitEntropy(sessionId, localRole(), epoch, localEntropy);

            // Encrypt commitment with our TK (nonce = 0 for commit)
            byte[] nonce = new byte[12];
            byte[] commitCt = encryptWithAead(tk, nonce, "ko-commit".getBytes(), localCommit);

            // Store state
            koEnhancement = new Types.KoEnhancementState();
            koEnhancement.tk = tk;
            koEnhancement.peerTk = peerTk;
            koEnhancement.localEntropy = localEntropy;
            koEnhancement.localCommit = localCommit;

            return new Types.KoCommitMessage(commitCt);
        } finally {
            lock.unlock();
        }
    }

    /**
     * Process received commit and create reveal message.
     */
    public Types.KoRevealMessage koProcessCommit(Types.KoCommitMessage peerCommitMsg)
            throws Dice52Exception.KoEnhancementError {
        lock.lock();
        try {
            if (koEnhancement == null) {
                throw new Dice52Exception.KoEnhancementError("Enhancement not started");
            }

            // Decrypt peer's commit with the peer's TK. A commit reflected back to
            // its sender fails here, because it was encrypted under our own TK.
            byte[] nonce = new byte[12];
            byte[] peerCommit = decryptWithAead(koEnhancement.peerTk, nonce,
                    "ko-commit".getBytes(), peerCommitMsg.commitCt);

            if (peerCommit.length != 32) {
                throw new Dice52Exception.KoEnhancementError("Invalid commit length");
            }

            koEnhancement.peerCommit = peerCommit;

            // Create reveal (encrypt our entropy with our TK, nonce = 1)
            byte[] revealNonce = new byte[12];
            revealNonce[11] = 1;
            byte[] revealCt = encryptWithAead(koEnhancement.tk, revealNonce,
                    "ko-reveal".getBytes(), koEnhancement.localEntropy);

            return new Types.KoRevealMessage(revealCt);
        } finally {
            lock.unlock();
        }
    }

    /**
     * Finalize Ko enhancement with peer's reveal.
     */
    public void koFinalize(Types.KoRevealMessage peerRevealMsg)
            throws Dice52Exception.KoEnhancementError, Dice52Exception.KoCommitMismatch {
        lock.lock();
        try {
            if (koEnhancement == null) {
                throw new Dice52Exception.KoEnhancementError("Enhancement not started");
            }

            if (koEnhancement.peerCommit == null) {
                throw new Dice52Exception.KoEnhancementError("Peer commit not received");
            }

            // Decrypt peer's reveal with the peer's TK
            byte[] revealNonce = new byte[12];
            revealNonce[11] = 1;
            byte[] peerEntropy = decryptWithAead(koEnhancement.peerTk, revealNonce,
                    "ko-reveal".getBytes(), peerRevealMsg.revealCt);

            if (peerEntropy.length != 32) {
                throw new Dice52Exception.KoEnhancementError("Invalid reveal length");
            }

            // Verify commit against the peer's role
            if (!Kdf.verifyCommit(sessionId, peerRole(), epoch, peerEntropy, koEnhancement.peerCommit)) {
                throw new Dice52Exception.KoCommitMismatch("Ko commit verification failed");
            }

            // Determine initiator/responder entropy order
            byte[] rInitiator, rResponder;
            if (isInitiator) {
                rInitiator = koEnhancement.localEntropy;
                rResponder = peerEntropy;
            } else {
                rInitiator = peerEntropy;
                rResponder = koEnhancement.localEntropy;
            }

            // Derive enhanced Ko
            ko = Kdf.deriveEnhancedKo(ko, rInitiator, rResponder);

            // Clear sensitive state
            koEnhancement.zero();
            koEnhancement = null;
            koEnhanced = true;

            // Track when Ko was last enhanced
            lastKoEnhancedEpoch = epoch;
            pendingKoReenhance = false;
        } finally {
            lock.unlock();
        }
    }

    // =========================================================================
    // Paranoid Mode Ko Re-enhancement (Section 7.2)
    // =========================================================================

    /**
     * Start Ko re-enhancement during paranoid mode.
     */
    public Types.KoCommitMessage koStartReenhancement() throws Dice52Exception.KoEnhancementError {
        lock.lock();
        try {
            if (!paranoidConfig.enabled) {
                throw new Dice52Exception.KoEnhancementError("Paranoid mode not enabled");
            }

            if (!pendingKoReenhance) {
                throw new Dice52Exception.KoEnhancementError("Ko re-enhancement not needed");
            }

            // A second start would encrypt a new commit under the same key and nonce
            if (koEnhancement != null) {
                throw new Dice52Exception.KoEnhancementError("Ko enhancement already in progress");
            }

            // Generate local entropy
            byte[] localEntropy = Crypto.randBytes(32);

            // Derive one temporary key per direction from the current RK and Ko,
            // which chain every earlier secret of the session
            byte[] tk = Kdf.deriveKoCommitKey(rk, ko, localRole(), epoch);
            byte[] peerTk = Kdf.deriveKoCommitKey(rk, ko, peerRole(), epoch);

            // Create commitment
            byte[] localCommit = Kdf.commitEntropy(sessionId, localRole(), epoch, localEntropy);

            // Encrypt commitment with our TK (nonce = 0 for commit)
            byte[] nonce = new byte[12];
            byte[] commitCt = encryptWithAead(tk, nonce,
                    "ko-reenhance-commit".getBytes(), localCommit);

            // Store state
            koEnhancement = new Types.KoEnhancementState();
            koEnhancement.tk = tk;
            koEnhancement.peerTk = peerTk;
            koEnhancement.localEntropy = localEntropy;
            koEnhancement.localCommit = localCommit;

            return new Types.KoCommitMessage(commitCt);
        } finally {
            lock.unlock();
        }
    }

    /**
     * Process received re-enhancement commit.
     */
    public Types.KoRevealMessage koProcessReenhanceCommit(Types.KoCommitMessage peerCommitMsg)
            throws Dice52Exception.KoEnhancementError {
        lock.lock();
        try {
            if (koEnhancement == null) {
                throw new Dice52Exception.KoEnhancementError("Re-enhancement not started");
            }

            // Decrypt peer's commit with the peer's TK
            byte[] nonce = new byte[12];
            byte[] peerCommit = decryptWithAead(koEnhancement.peerTk, nonce,
                    "ko-reenhance-commit".getBytes(), peerCommitMsg.commitCt);

            if (peerCommit.length != 32) {
                throw new Dice52Exception.KoEnhancementError("Invalid commit length");
            }

            koEnhancement.peerCommit = peerCommit;

            // Create reveal (encrypt our entropy with our TK, nonce = 1)
            byte[] revealNonce = new byte[12];
            revealNonce[11] = 1;
            byte[] revealCt = encryptWithAead(koEnhancement.tk, revealNonce,
                    "ko-reenhance-reveal".getBytes(), koEnhancement.localEntropy);

            return new Types.KoRevealMessage(revealCt);
        } finally {
            lock.unlock();
        }
    }

    /**
     * Finalize Ko re-enhancement.
     */
    public void koFinalizeReenhancement(Types.KoRevealMessage peerRevealMsg)
            throws Dice52Exception.KoEnhancementError, Dice52Exception.KoCommitMismatch {
        lock.lock();
        try {
            if (koEnhancement == null) {
                throw new Dice52Exception.KoEnhancementError("Re-enhancement not started");
            }

            if (koEnhancement.peerCommit == null) {
                throw new Dice52Exception.KoEnhancementError("Peer commit not received");
            }

            // Decrypt peer's reveal with the peer's TK
            byte[] revealNonce = new byte[12];
            revealNonce[11] = 1;
            byte[] peerEntropy = decryptWithAead(koEnhancement.peerTk, revealNonce,
                    "ko-reenhance-reveal".getBytes(), peerRevealMsg.revealCt);

            if (peerEntropy.length != 32) {
                throw new Dice52Exception.KoEnhancementError("Invalid reveal length");
            }

            // Verify commit against the peer's role
            if (!Kdf.verifyCommit(sessionId, peerRole(), epoch, peerEntropy, koEnhancement.peerCommit)) {
                throw new Dice52Exception.KoCommitMismatch("Ko re-enhancement commit verification failed");
            }

            // Determine initiator/responder entropy order
            byte[] rInitiator, rResponder;
            if (isInitiator) {
                rInitiator = koEnhancement.localEntropy;
                rResponder = peerEntropy;
            } else {
                rInitiator = peerEntropy;
                rResponder = koEnhancement.localEntropy;
            }

            // Derive re-enhanced Ko
            ko = Kdf.deriveEnhancedKo(ko, rInitiator, rResponder);

            // Clear state
            koEnhancement.zero();
            koEnhancement = null;
            lastKoEnhancedEpoch = epoch;
            pendingKoReenhance = false;
        } finally {
            lock.unlock();
        }
    }

    // =========================================================================
    // Resumption PSK (Section 7.3)
    // =========================================================================

    /**
     * Export a secret for use as the PSK of a later session with the same peer.
     * Both parties must call it at the same point of the session (same epoch,
     * same Ko enhancement state) to obtain the same value.
     */
    public byte[] exportResumptionPsk() {
        lock.lock();
        try {
            return Kdf.deriveResumptionPsk(rk, ko);
        } finally {
            lock.unlock();
        }
    }

    // =========================================================================
    // Helper methods for AEAD encryption
    // =========================================================================

    private byte[] encryptWithAead(byte[] key, byte[] nonce, byte[] ad, byte[] pt)
            throws Dice52Exception.KoEnhancementError {
        try {
            ChaCha20Poly1305 cipher = new ChaCha20Poly1305();
            cipher.init(true, new AEADParameters(new KeyParameter(key), 128, nonce, ad));
            byte[] output = new byte[cipher.getOutputSize(pt.length)];
            int len = cipher.processBytes(pt, 0, pt.length, output, 0);
            cipher.doFinal(output, len);
            return output;
        } catch (Exception e) {
            throw new Dice52Exception.KoEnhancementError("Encryption failed: " + e.getMessage());
        }
    }

    private byte[] decryptWithAead(byte[] key, byte[] nonce, byte[] ad, byte[] ct)
            throws Dice52Exception.KoEnhancementError {
        try {
            ChaCha20Poly1305 cipher = new ChaCha20Poly1305();
            cipher.init(false, new AEADParameters(new KeyParameter(key), 128, nonce, ad));
            byte[] output = new byte[cipher.getOutputSize(ct.length)];
            int len = cipher.processBytes(ct, 0, ct.length, output, 0);
            cipher.doFinal(output, len);
            return output;
        } catch (Exception e) {
            throw new Dice52Exception.KoEnhancementError("Decryption failed: " + e.getMessage());
        }
    }
}
