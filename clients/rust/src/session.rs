//! Session management for Dice52 protocol.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use parking_lot::Mutex;
use pqcrypto_mlkem::mlkem768;
use pqcrypto_traits::kem::{Ciphertext, PublicKey as KemPublicKey, SharedSecret};

use crate::crypto::{decrypt, encrypt, rand_bytes, zero_bytes};
use crate::error::{Dice52Error, Result};
use crate::handshake::{
    generate_kem_keypair, generate_x25519_keypair, sign, verify, x25519_shared_secret,
};
use crate::kdf::{
    associated_data, ck_to_mk, commit_entropy, constant_time_eq, derive_enhanced_ko,
    derive_hybrid_shared_secret, derive_ko, derive_ko_commit_key, derive_resumption_psk,
    init_chain_keys, kem_context, ratchet_confirm, ratchet_rk, verify_commit,
};
use crate::types::{
    Header, IdentityPrivateKey, IdentityPublicKey, KoCommitMessage, KoEnhancementState,
    KoRevealMessage, Message, ParanoidConfig, RatchetMessage, DEFAULT_MAX_MESSAGES_PER_EPOCH,
    ROLE_INITIATOR, ROLE_RESPONDER, SIG_CONTEXT_RATCHET, VERSION,
};

/// Builds the data signed by a ratchet initiator (Section 12.2):
/// "Dice52-PQ-Signature/ratchet" || SessionID || Epoch || KEMPub || ECDHPub
fn ratchet_signed_data(session_id: u32, epoch: u64, kem_pub: &[u8], ecdh_pub: &[u8]) -> Vec<u8> {
    let mut data = SIG_CONTEXT_RATCHET.to_vec();
    data.extend_from_slice(&session_id.to_be_bytes());
    data.extend_from_slice(&epoch.to_be_bytes());
    data.extend_from_slice(kem_pub);
    data.extend_from_slice(ecdh_pub);
    data
}

/// Session state for a Dice52 PQ ratchet session
pub struct Session {
    inner: Mutex<SessionInner>,
}

struct SessionInner {
    /// Root key
    rk: [u8; 32],
    /// Chain key for sending
    cks: [u8; 32],
    /// Chain key for receiving
    ckr: [u8; 32],
    /// Ko value for ordering
    ko: [u8; 32],

    /// Send message counter
    ns: u64,
    /// Receive message counter
    nr: u64,
    /// Epoch counter
    epoch: u64,

    /// Our KEM private key (ML-KEM)
    kem_priv: mlkem768::SecretKey,
    /// Our KEM public key (ML-KEM)
    kem_pub: mlkem768::PublicKey,

    /// A ratchet message was sent and its response is awaited (Section 12.4)
    ratchet_pending: bool,

    /// Our X25519 private key for hybrid KEM
    ecdh_priv: Vec<u8>,
    /// Our X25519 public key for hybrid KEM
    ecdh_pub: Vec<u8>,

    /// Our identity private key (hybrid: ML-DSA + Ed25519)
    id_priv: IdentityPrivateKey,
    /// Our identity public key - kept for potential future use
    #[allow(dead_code)]
    id_pub: IdentityPublicKey,
    /// Peer's identity public key
    peer_id: IdentityPublicKey,

    /// Session ID
    session_id: u32,

    /// Ko enhancement state (present during enhancement phase)
    ko_enhancement: Option<KoEnhancementState>,

    /// Whether Ko has been enhanced
    ko_enhanced: bool,

    /// Whether this session is the initiator
    is_initiator: bool,

    /// Paranoid mode configuration (Section 7.2)
    paranoid_config: ParanoidConfig,

    /// Epoch when Ko was last enhanced
    last_ko_enhanced_epoch: u64,

    /// Flag indicating Ko re-enhancement is needed
    pending_ko_reenhance: bool,
}

impl Session {
    /// Create a new session with the given parameters
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session_id: u32,
        rk: [u8; 32],
        ko: [u8; 32],
        cks: [u8; 32],
        ckr: [u8; 32],
        kem_pub: mlkem768::PublicKey,
        kem_priv: mlkem768::SecretKey,
        id_pub: IdentityPublicKey,
        id_priv: IdentityPrivateKey,
        peer_id: IdentityPublicKey,
    ) -> Self {
        Self::new_with_role(
            session_id, rk, ko, cks, ckr, kem_pub, kem_priv, id_pub, id_priv, peer_id, true,
        )
    }

    /// Create a new session with explicit initiator/responder role
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_role(
        session_id: u32,
        rk: [u8; 32],
        ko: [u8; 32],
        cks: [u8; 32],
        ckr: [u8; 32],
        kem_pub: mlkem768::PublicKey,
        kem_priv: mlkem768::SecretKey,
        id_pub: IdentityPublicKey,
        id_priv: IdentityPrivateKey,
        peer_id: IdentityPublicKey,
        is_initiator: bool,
    ) -> Self {
        // Generate initial X25519 keypair
        let (ecdh_pub, ecdh_priv) = generate_x25519_keypair();

        Self {
            inner: Mutex::new(SessionInner {
                rk,
                cks,
                ckr,
                ko,
                ns: 0,
                nr: 0,
                epoch: 0,
                kem_priv,
                kem_pub,
                ratchet_pending: false,
                ecdh_priv,
                ecdh_pub,
                id_priv,
                id_pub,
                peer_id,
                session_id,
                ko_enhancement: None,
                ko_enhanced: false,
                is_initiator,
                paranoid_config: ParanoidConfig::default(),
                last_ko_enhanced_epoch: 0,
                pending_ko_reenhance: false,
            }),
        }
    }

    /// Create a new session with explicit X25519 keys for hybrid KEM
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_ecdh(
        session_id: u32,
        rk: [u8; 32],
        ko: [u8; 32],
        cks: [u8; 32],
        ckr: [u8; 32],
        kem_pub: mlkem768::PublicKey,
        kem_priv: mlkem768::SecretKey,
        ecdh_pub: Vec<u8>,
        ecdh_priv: Vec<u8>,
        _peer_ecdh_pub: Vec<u8>, // Stored for future ratchets
        id_pub: IdentityPublicKey,
        id_priv: IdentityPrivateKey,
        peer_id: IdentityPublicKey,
        is_initiator: bool,
    ) -> Self {
        Self {
            inner: Mutex::new(SessionInner {
                rk,
                cks,
                ckr,
                ko,
                ns: 0,
                nr: 0,
                epoch: 0,
                kem_priv,
                kem_pub,
                ratchet_pending: false,
                ecdh_priv,
                ecdh_pub,
                id_priv,
                id_pub,
                peer_id,
                session_id,
                ko_enhancement: None,
                ko_enhanced: false,
                is_initiator,
                paranoid_config: ParanoidConfig::default(),
                last_ko_enhanced_epoch: 0,
                pending_ko_reenhance: false,
            }),
        }
    }

    /// Enable paranoid mode with the given configuration
    pub fn set_paranoid_mode(&self, config: ParanoidConfig) -> Result<()> {
        config
            .validate()
            .map_err(|e| Dice52Error::ConfigError(e.to_string()))?;
        self.inner.lock().paranoid_config = config;
        Ok(())
    }

    /// Get the current paranoid mode configuration
    pub fn get_paranoid_config(&self) -> ParanoidConfig {
        self.inner.lock().paranoid_config.clone()
    }

    /// Check if paranoid mode is enabled
    pub fn is_paranoid_mode(&self) -> bool {
        self.inner.lock().paranoid_config.enabled
    }

    /// Check if Ko re-enhancement is pending
    pub fn needs_ko_reenhancement(&self) -> bool {
        self.inner.lock().pending_ko_reenhance
    }

    /// Get the effective max messages per epoch
    fn get_max_messages_per_epoch(inner: &SessionInner) -> u64 {
        if inner.paranoid_config.enabled && inner.paranoid_config.max_messages_per_epoch > 0 {
            inner.paranoid_config.max_messages_per_epoch
        } else {
            DEFAULT_MAX_MESSAGES_PER_EPOCH
        }
    }

    /// Send encrypts and sends a message (Section 11)
    pub fn send(&self, pt: &[u8]) -> Result<Message> {
        let mut inner = self.inner.lock();

        // Section 14: Enforce epoch limit (configurable in paranoid mode)
        let max_messages = Self::get_max_messages_per_epoch(&inner);
        if inner.ns >= max_messages {
            return Err(Dice52Error::EpochExhausted);
        }

        // Section 7.1: no application message before the ordering key is
        // enhanced, or while a re-enhancement is due (Section 7.2.2). The
        // commit-reveal also confirms that the peer derived the same keys.
        if !inner.ko_enhanced || inner.pending_ko_reenhance {
            return Err(Dice52Error::KoEnhancementError(
                "Ko enhancement required before sending".into(),
            ));
        }

        // Section 9: the message key is bound to the sender's role
        let (dir, _) = Self::roles(&inner);
        let (next_ck, mut mk) = ck_to_mk(&inner.cks, &inner.ko, inner.ns, dir);
        inner.cks = next_ck;

        // Section 10.1: AD covers version, epoch, message number and direction
        let header = Header {
            version: VERSION,
            epoch: inner.epoch,
            msg_num: inner.ns,
        };
        let header = serde_json::to_vec(&header).expect("Header serialization should not fail");
        let ad = associated_data(inner.epoch, inner.ns, dir);

        let ct = encrypt(&mk, inner.session_id, inner.epoch, inner.ns, &ad, pt);
        zero_bytes(&mut mk); // Zero message key after use
        inner.ns += 1;

        Ok(Message {
            header: BASE64.encode(&header),
            body: BASE64.encode(&ct),
        })
    }

    /// Receive decrypts a received message (Section 12)
    pub fn receive(&self, msg: &Message) -> Result<Vec<u8>> {
        let mut inner = self.inner.lock();

        let header = BASE64
            .decode(&msg.header)
            .map_err(|e| Dice52Error::InvalidHeaderEncoding(e.to_string()))?;

        let header: Header = serde_json::from_slice(&header)
            .map_err(|e| Dice52Error::InvalidHeaderFormat(e.to_string()))?;

        if header.version != VERSION {
            return Err(Dice52Error::InvalidHeaderFormat(
                "unsupported protocol version".into(),
            ));
        }

        // Section 16: Message numbers must be monotonically increasing
        if header.msg_num < inner.nr {
            return Err(Dice52Error::ReplayDetected);
        }

        let ct = BASE64
            .decode(&msg.body)
            .map_err(|e| Dice52Error::InvalidBodyEncoding(e.to_string()))?;

        // Enforce epoch match on receive
        if header.epoch != inner.epoch {
            return Err(Dice52Error::EpochMismatch);
        }

        // Section 13: no message number at or beyond the epoch limit. This also
        // bounds the work an unauthenticated header can cause below.
        if header.msg_num >= DEFAULT_MAX_MESSAGES_PER_EPOCH {
            return Err(Dice52Error::EpochExhausted);
        }

        // Section 11: derive MK on a copy of the chain, stepping over the numbers
        // of lost messages. The direction is the peer's role, taken from the
        // session and not from the message. CKr and Nr are replaced only once
        // the AEAD has accepted the message.
        let (_, dir) = Self::roles(&inner);
        let mut ck = inner.ckr;
        for n in inner.nr..header.msg_num {
            let (next, mut skipped) = ck_to_mk(&ck, &inner.ko, n, dir);
            zero_bytes(&mut skipped); // Key of a lost message, never used
            ck = next;
        }
        let (next_ck, mut mk) = ck_to_mk(&ck, &inner.ko, header.msg_num, dir);

        let pt = decrypt(
            &mk,
            inner.session_id,
            header.epoch,
            header.msg_num,
            &associated_data(header.epoch, header.msg_num, dir),
            &ct,
        );
        zero_bytes(&mut mk); // Zero message key after use
        let pt = pt?;

        inner.ckr = next_ck;
        inner.nr = header.msg_num + 1;
        Ok(pt)
    }

    /// Initiate a hybrid PQ ratchet with ML-DSA signature (Section 12.2)
    pub fn initiate_ratchet(&self) -> Result<RatchetMessage> {
        let mut inner = self.inner.lock();

        // Generate new ML-KEM key pair
        let (pub_key, priv_key) = generate_kem_keypair();
        inner.kem_priv = priv_key;
        inner.kem_pub = pub_key;

        // Generate new X25519 key pair
        let (ecdh_pub, ecdh_priv) = generate_x25519_keypair();
        inner.ecdh_priv = ecdh_priv;
        inner.ecdh_pub = ecdh_pub.clone();
        inner.ratchet_pending = true;

        // Sign both public keys, bound to this session and epoch so the
        // signed message cannot be replayed in another session or epoch
        let pub_bytes = inner.kem_pub.as_bytes();
        let to_sign = ratchet_signed_data(inner.session_id, inner.epoch, pub_bytes, &ecdh_pub);

        let sig = sign(&inner.id_priv, &to_sign);

        Ok(RatchetMessage {
            pub_key: Some(pub_bytes.to_vec()),
            ecdh_pub: Some(ecdh_pub),
            sig: Some(sig),
            ct: None,
            confirm: None,
        })
    }

    /// Respond to initiator's hybrid ratchet message (Section 12.3)
    pub fn respond_ratchet(&self, msg: &RatchetMessage) -> Result<RatchetMessage> {
        let mut inner = self.inner.lock();

        let pub_key_bytes = msg.pub_key.as_ref().ok_or(Dice52Error::KemError(
            "missing public key in ratchet message".into(),
        ))?;
        let peer_ecdh_pub = msg.ecdh_pub.as_ref().ok_or(Dice52Error::KemError(
            "missing ECDH public key in ratchet message".into(),
        ))?;
        let sig_bytes = msg
            .sig
            .as_ref()
            .ok_or(Dice52Error::InvalidRatchetSignature)?;

        // Verify signature over SessionID || Epoch || KEMPub || ECDHPub
        let to_verify =
            ratchet_signed_data(inner.session_id, inner.epoch, pub_key_bytes, peer_ecdh_pub);

        if !verify(&inner.peer_id, &to_verify, sig_bytes) {
            return Err(Dice52Error::InvalidRatchetSignature);
        }

        // Parse peer's new ML-KEM public key
        let peer_pub = mlkem768::PublicKey::from_bytes(pub_key_bytes)
            .map_err(|_| Dice52Error::KeyParseError("invalid KEM public key".into()))?;

        // Generate ephemeral X25519 key pair for response
        let (ecdh_pub, ecdh_priv) = generate_x25519_keypair();

        // ML-KEM encapsulation
        let (ss_pq, ct) = mlkem768::encapsulate(&peer_pub);

        // X25519 key agreement
        let ss_ecdh = x25519_shared_secret(&ecdh_priv, peer_ecdh_pub)?;

        // Derive hybrid shared secret, bound to the public values of the exchange
        let ss_hybrid = derive_hybrid_shared_secret(
            ss_pq.as_bytes(),
            &ss_ecdh,
            &kem_context(pub_key_bytes, peer_ecdh_pub, ct.as_bytes(), &ecdh_pub),
        );

        // The tag over the new keys lets the initiator tell this response from
        // a forged one before it replaces its own keys
        let (rk, ko, confirm) = Self::ratchet_keys(&inner, &ss_hybrid);
        Self::apply_ratchet_inner(&mut inner, rk, ko, false); // Responder

        Ok(RatchetMessage {
            pub_key: None,
            ecdh_pub: Some(ecdh_pub),
            sig: None,
            ct: Some(ct.as_bytes().to_vec()),
            confirm: Some(confirm.to_vec()),
        })
    }

    /// Finalize the hybrid ratchet on the initiator side (Section 12.4)
    pub fn finalize_ratchet(&self, msg: &RatchetMessage) -> Result<()> {
        let mut inner = self.inner.lock();

        // Take a response only while our own ratchet message is unanswered, so
        // that an unsolicited or replayed one cannot move the session to new keys
        if !inner.ratchet_pending {
            return Err(Dice52Error::KemError("no ratchet in progress".into()));
        }

        let ct_bytes = msg.ct.as_ref().ok_or(Dice52Error::KemError(
            "missing ciphertext in ratchet message".into(),
        ))?;
        let peer_ecdh_pub = msg.ecdh_pub.as_ref().ok_or(Dice52Error::KemError(
            "missing ECDH public key in ratchet response".into(),
        ))?;

        // Decapsulate ML-KEM ciphertext
        let ct = mlkem768::Ciphertext::from_bytes(ct_bytes)
            .map_err(|_| Dice52Error::KemError("invalid ciphertext".into()))?;

        let ss_pq = mlkem768::decapsulate(&ct, &inner.kem_priv);

        // X25519 key agreement with responder's ephemeral public key
        let ss_ecdh = x25519_shared_secret(&inner.ecdh_priv, peer_ecdh_pub)?;

        // Derive hybrid shared secret, bound to the public values of the exchange
        let ss_hybrid = derive_hybrid_shared_secret(
            ss_pq.as_bytes(),
            &ss_ecdh,
            &kem_context(
                inner.kem_pub.as_bytes(),
                &inner.ecdh_pub,
                ct_bytes,
                peer_ecdh_pub,
            ),
        );

        // Decapsulation accepts any ciphertext, so the shared secret alone proves
        // nothing. Only the peer, who holds RK and Ko, can produce the tag over
        // the new keys: check it before anything changes, and leave the ratchet
        // pending on failure so the genuine response can still arrive.
        let (rk, ko, confirm) = Self::ratchet_keys(&inner, &ss_hybrid);
        if !constant_time_eq(&confirm, msg.confirm.as_deref().unwrap_or_default()) {
            return Err(Dice52Error::KemError("ratchet confirmation invalid".into()));
        }

        Self::apply_ratchet_inner(&mut inner, rk, ko, true); // Initiator
        Ok(())
    }

    /// Derives the keys a ratchet with shared secret ss leads to, and their
    /// confirmation tag, without changing the session (Section 12.5)
    fn ratchet_keys(inner: &SessionInner, ss: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
        // The old Ko keys both derivations, so entropy that entered through Ko
        // (PSK, commit-reveal contributions) carries into the new RK and Ko.
        let rk = ratchet_rk(&inner.rk, ss, &inner.ko);
        let ko = derive_ko(&rk, &inner.ko);
        (rk, ko, ratchet_confirm(&rk, &ko))
    }

    /// Moves the session to the keys of a PQ ratchet step (Section 12.5)
    fn apply_ratchet_inner(
        inner: &mut SessionInner,
        rk: [u8; 32],
        ko: [u8; 32],
        as_initiator: bool,
    ) {
        inner.rk = rk;
        inner.ko = ko;

        // Reinitialize chain keys
        let (cks, ckr) = init_chain_keys(&inner.rk, &inner.ko);
        if as_initiator {
            // Ratchet initiator: CKs sends, CKr receives
            inner.cks = cks;
            inner.ckr = ckr;
        } else {
            // Ratchet responder: swap keys (responder's send = initiator's receive)
            inner.cks = ckr;
            inner.ckr = cks;
        }
        inner.ns = 0;
        inner.nr = 0;
        inner.epoch += 1;
        inner.ratchet_pending = false; // An offer made in the previous epoch is void

        // Paranoid mode: Check if Ko re-enhancement is needed (Section 7.2)
        if inner.paranoid_config.enabled && inner.paranoid_config.ko_reenhance_interval > 0 {
            let epochs_since_last_enhance = inner.epoch - inner.last_ko_enhanced_epoch;
            if epochs_since_last_enhance >= inner.paranoid_config.ko_reenhance_interval {
                inner.pending_ko_reenhance = true;
            }
        }
    }

    /// Role byte of this party and of its peer
    fn roles(inner: &SessionInner) -> (u8, u8) {
        if inner.is_initiator {
            (ROLE_INITIATOR, ROLE_RESPONDER)
        } else {
            (ROLE_RESPONDER, ROLE_INITIATOR)
        }
    }

    /// Get current epoch
    pub fn epoch(&self) -> u64 {
        self.inner.lock().epoch
    }

    /// Get session ID
    pub fn session_id(&self) -> u32 {
        self.inner.lock().session_id
    }

    /// Check if Ko has been enhanced
    pub fn is_ko_enhanced(&self) -> bool {
        self.inner.lock().ko_enhanced
    }

    // =========================================================================
    // Ko Enhancement Protocol (Section 7.1)
    // =========================================================================

    /// Start Ko enhancement: generate local entropy and create commit message
    ///
    /// The temporary keys come from the session's own RK and Ko, so the handshake
    /// secret does not have to be kept after the initial keys are derived.
    ///
    /// # Returns
    /// Commit message to send to peer
    pub fn ko_start_enhancement(&self) -> Result<KoCommitMessage> {
        use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit, Nonce};

        let mut inner = self.inner.lock();

        if inner.ko_enhanced {
            return Err(Dice52Error::KoEnhancementError(
                "Ko already enhanced".into(),
            ));
        }

        // A second start would encrypt a new commit under the same key and nonce
        if inner.ko_enhancement.is_some() {
            return Err(Dice52Error::KoEnhancementError(
                "Ko enhancement already in progress".into(),
            ));
        }

        // Generate local entropy
        let entropy_vec = rand_bytes(32);
        let mut local_entropy = [0u8; 32];
        local_entropy.copy_from_slice(&entropy_vec);

        // Derive one temporary key per direction
        let (local_role, peer_role) = Self::roles(&inner);
        let tk = derive_ko_commit_key(&inner.rk, &inner.ko, local_role, inner.epoch);
        let peer_tk = derive_ko_commit_key(&inner.rk, &inner.ko, peer_role, inner.epoch);

        // Create commitment
        let local_commit =
            commit_entropy(inner.session_id, local_role, inner.epoch, &local_entropy);

        // Encrypt commitment with our TK (nonce = 0 for commit)
        let cipher = ChaCha20Poly1305::new_from_slice(&tk).expect("Invalid key length");
        let nonce = Nonce::from([0u8; 12]);
        let commit_ct = cipher
            .encrypt(
                &nonce,
                chacha20poly1305::aead::Payload {
                    msg: &local_commit,
                    aad: b"ko-commit",
                },
            )
            .map_err(|e| Dice52Error::KoEnhancementError(format!("encryption failed: {}", e)))?;

        // Store state
        inner.ko_enhancement = Some(KoEnhancementState {
            tk,
            peer_tk,
            local_entropy,
            local_commit,
            peer_commit: None,
            peer_entropy: None,
        });

        Ok(KoCommitMessage { commit_ct })
    }

    /// Process received commit and create reveal message
    ///
    /// # Arguments
    /// * `peer_commit_msg` - Commit message received from peer
    ///
    /// # Returns
    /// Reveal message to send to peer
    pub fn ko_process_commit(&self, peer_commit_msg: &KoCommitMessage) -> Result<KoRevealMessage> {
        use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit, Nonce};

        let mut inner = self.inner.lock();

        let state = inner
            .ko_enhancement
            .as_mut()
            .ok_or_else(|| Dice52Error::KoEnhancementError("enhancement not started".into()))?;

        // Decrypt peer's commit with the peer's TK. A commit reflected back to
        // its sender fails here, because it was encrypted under our own TK.
        let peer_cipher =
            ChaCha20Poly1305::new_from_slice(&state.peer_tk).expect("Invalid key length");
        let nonce = Nonce::from([0u8; 12]);
        let peer_commit_bytes = peer_cipher
            .decrypt(
                &nonce,
                chacha20poly1305::aead::Payload {
                    msg: &peer_commit_msg.commit_ct,
                    aad: b"ko-commit",
                },
            )
            .map_err(|e| {
                Dice52Error::KoEnhancementError(format!("commit decryption failed: {}", e))
            })?;

        let mut peer_commit = [0u8; 32];
        if peer_commit_bytes.len() != 32 {
            return Err(Dice52Error::KoEnhancementError(
                "invalid commit length".into(),
            ));
        }
        peer_commit.copy_from_slice(&peer_commit_bytes);
        state.peer_commit = Some(peer_commit);

        // Create reveal (encrypt our entropy with our TK, nonce = 1)
        let cipher = ChaCha20Poly1305::new_from_slice(&state.tk).expect("Invalid key length");
        let reveal_nonce = Nonce::from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let reveal_ct = cipher
            .encrypt(
                &reveal_nonce,
                chacha20poly1305::aead::Payload {
                    msg: &state.local_entropy,
                    aad: b"ko-reveal",
                },
            )
            .map_err(|e| {
                Dice52Error::KoEnhancementError(format!("reveal encryption failed: {}", e))
            })?;

        Ok(KoRevealMessage { reveal_ct })
    }

    /// Finalize Ko enhancement with peer's reveal
    ///
    /// # Arguments
    /// * `peer_reveal_msg` - Reveal message received from peer
    pub fn ko_finalize(&self, peer_reveal_msg: &KoRevealMessage) -> Result<()> {
        use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit, Nonce};

        let mut inner = self.inner.lock();

        // The state is kept until the exchange succeeds, so a failed finalize
        // cannot be followed by a second start under the same key and nonce
        let state = inner
            .ko_enhancement
            .as_ref()
            .ok_or_else(|| Dice52Error::KoEnhancementError("enhancement not started".into()))?;

        let peer_commit = state
            .peer_commit
            .ok_or_else(|| Dice52Error::KoEnhancementError("peer commit not received".into()))?;

        // Decrypt peer's reveal with the peer's TK
        let cipher = ChaCha20Poly1305::new_from_slice(&state.peer_tk).expect("Invalid key length");
        let reveal_nonce = Nonce::from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let peer_entropy_bytes = cipher
            .decrypt(
                &reveal_nonce,
                chacha20poly1305::aead::Payload {
                    msg: &peer_reveal_msg.reveal_ct,
                    aad: b"ko-reveal",
                },
            )
            .map_err(|e| {
                Dice52Error::KoEnhancementError(format!("reveal decryption failed: {}", e))
            })?;

        if peer_entropy_bytes.len() != 32 {
            return Err(Dice52Error::KoEnhancementError(
                "invalid reveal length".into(),
            ));
        }

        // Verify commit against the peer's role
        let (_, peer_role) = Self::roles(&inner);
        if !verify_commit(
            inner.session_id,
            peer_role,
            inner.epoch,
            &peer_entropy_bytes,
            &peer_commit,
        ) {
            return Err(Dice52Error::KoCommitMismatch);
        }

        // Determine initiator/responder entropy order
        let (r_initiator, r_responder) = if inner.is_initiator {
            (&state.local_entropy[..], &peer_entropy_bytes[..])
        } else {
            (&peer_entropy_bytes[..], &state.local_entropy[..])
        };

        // Derive enhanced Ko
        inner.ko = derive_enhanced_ko(&inner.ko, r_initiator, r_responder);

        // Zero all sensitive state data before dropping
        if let Some(mut state) = inner.ko_enhancement.take() {
            state.zeroize_all();
        }

        // Note: We do NOT reinitialize chain keys here.
        // Ko is used in message key derivation (ck_to_mk), so updating Ko
        // is sufficient. Chain keys will continue to evolve naturally.
        // Reinitializing would break the asymmetric chain key assignment
        // between initiator and responder.

        inner.ko_enhanced = true;

        // Track when Ko was last enhanced (for paranoid mode)
        inner.last_ko_enhanced_epoch = inner.epoch;
        inner.pending_ko_reenhance = false;

        Ok(())
    }

    // =========================================================================
    // Paranoid Mode Ko Re-enhancement (Section 7.2)
    // =========================================================================

    /// Start Ko re-enhancement during paranoid mode
    /// This should be called after a ratchet when needs_ko_reenhancement() returns true
    pub fn ko_start_reenhancement(&self) -> Result<KoCommitMessage> {
        use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit, Nonce};

        let mut inner = self.inner.lock();

        if !inner.paranoid_config.enabled {
            return Err(Dice52Error::KoEnhancementError(
                "paranoid mode not enabled".into(),
            ));
        }

        if !inner.pending_ko_reenhance {
            return Err(Dice52Error::KoEnhancementError(
                "Ko re-enhancement not needed".into(),
            ));
        }

        // A second start would encrypt a new commit under the same key and nonce
        if inner.ko_enhancement.is_some() {
            return Err(Dice52Error::KoEnhancementError(
                "Ko enhancement already in progress".into(),
            ));
        }

        // Generate local entropy
        let entropy_vec = rand_bytes(32);
        let mut local_entropy = [0u8; 32];
        local_entropy.copy_from_slice(&entropy_vec);

        // Derive one temporary key per direction from the current RK and Ko,
        // which chain every earlier secret of the session
        let (local_role, peer_role) = Self::roles(&inner);
        let tk = derive_ko_commit_key(&inner.rk, &inner.ko, local_role, inner.epoch);
        let peer_tk = derive_ko_commit_key(&inner.rk, &inner.ko, peer_role, inner.epoch);

        // Create commitment
        let local_commit =
            commit_entropy(inner.session_id, local_role, inner.epoch, &local_entropy);

        // Encrypt commitment with our TK (nonce = 0 for commit)
        let cipher = ChaCha20Poly1305::new_from_slice(&tk).expect("Invalid key length");
        let nonce = Nonce::from([0u8; 12]);
        let commit_ct = cipher
            .encrypt(
                &nonce,
                chacha20poly1305::aead::Payload {
                    msg: &local_commit,
                    aad: b"ko-reenhance-commit",
                },
            )
            .map_err(|e| Dice52Error::KoEnhancementError(format!("encryption failed: {}", e)))?;

        // Store state
        inner.ko_enhancement = Some(KoEnhancementState {
            tk,
            peer_tk,
            local_entropy,
            local_commit,
            peer_commit: None,
            peer_entropy: None,
        });

        Ok(KoCommitMessage { commit_ct })
    }

    /// Process received re-enhancement commit
    pub fn ko_process_reenhance_commit(
        &self,
        peer_commit_msg: &KoCommitMessage,
    ) -> Result<KoRevealMessage> {
        use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit, Nonce};

        let mut inner = self.inner.lock();

        let state = inner
            .ko_enhancement
            .as_mut()
            .ok_or_else(|| Dice52Error::KoEnhancementError("re-enhancement not started".into()))?;

        // Decrypt peer's commit with the peer's TK
        let peer_cipher =
            ChaCha20Poly1305::new_from_slice(&state.peer_tk).expect("Invalid key length");
        let nonce = Nonce::from([0u8; 12]);
        let peer_commit_bytes = peer_cipher
            .decrypt(
                &nonce,
                chacha20poly1305::aead::Payload {
                    msg: &peer_commit_msg.commit_ct,
                    aad: b"ko-reenhance-commit",
                },
            )
            .map_err(|e| {
                Dice52Error::KoEnhancementError(format!("commit decryption failed: {}", e))
            })?;

        let mut peer_commit = [0u8; 32];
        if peer_commit_bytes.len() != 32 {
            return Err(Dice52Error::KoEnhancementError(
                "invalid commit length".into(),
            ));
        }
        peer_commit.copy_from_slice(&peer_commit_bytes);
        state.peer_commit = Some(peer_commit);

        // Create reveal (encrypt our entropy with our TK, nonce = 1)
        let cipher = ChaCha20Poly1305::new_from_slice(&state.tk).expect("Invalid key length");
        let reveal_nonce = Nonce::from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let reveal_ct = cipher
            .encrypt(
                &reveal_nonce,
                chacha20poly1305::aead::Payload {
                    msg: &state.local_entropy,
                    aad: b"ko-reenhance-reveal",
                },
            )
            .map_err(|e| {
                Dice52Error::KoEnhancementError(format!("reveal encryption failed: {}", e))
            })?;

        Ok(KoRevealMessage { reveal_ct })
    }

    /// Finalize Ko re-enhancement
    pub fn ko_finalize_reenhancement(&self, peer_reveal_msg: &KoRevealMessage) -> Result<()> {
        use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit, Nonce};

        let mut inner = self.inner.lock();

        // The state is kept until the exchange succeeds, so a failed finalize
        // cannot be followed by a second start under the same key and nonce
        let state = inner
            .ko_enhancement
            .as_ref()
            .ok_or_else(|| Dice52Error::KoEnhancementError("re-enhancement not started".into()))?;

        let peer_commit = state
            .peer_commit
            .ok_or_else(|| Dice52Error::KoEnhancementError("peer commit not received".into()))?;

        // Decrypt peer's reveal with the peer's TK
        let cipher = ChaCha20Poly1305::new_from_slice(&state.peer_tk).expect("Invalid key length");
        let reveal_nonce = Nonce::from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let peer_entropy_bytes = cipher
            .decrypt(
                &reveal_nonce,
                chacha20poly1305::aead::Payload {
                    msg: &peer_reveal_msg.reveal_ct,
                    aad: b"ko-reenhance-reveal",
                },
            )
            .map_err(|e| {
                Dice52Error::KoEnhancementError(format!("reveal decryption failed: {}", e))
            })?;

        if peer_entropy_bytes.len() != 32 {
            return Err(Dice52Error::KoEnhancementError(
                "invalid reveal length".into(),
            ));
        }

        // Verify commit against the peer's role
        let (_, peer_role) = Self::roles(&inner);
        if !verify_commit(
            inner.session_id,
            peer_role,
            inner.epoch,
            &peer_entropy_bytes,
            &peer_commit,
        ) {
            return Err(Dice52Error::KoCommitMismatch);
        }

        // Determine initiator/responder entropy order
        let (r_initiator, r_responder) = if inner.is_initiator {
            (&state.local_entropy[..], &peer_entropy_bytes[..])
        } else {
            (&peer_entropy_bytes[..], &state.local_entropy[..])
        };

        // Derive re-enhanced Ko
        inner.ko = derive_enhanced_ko(&inner.ko, r_initiator, r_responder);

        // Zero all sensitive state data
        if let Some(mut state) = inner.ko_enhancement.take() {
            state.zeroize_all();
        }

        // Clear state
        inner.last_ko_enhanced_epoch = inner.epoch;
        inner.pending_ko_reenhance = false;

        Ok(())
    }

    // =========================================================================
    // Resumption PSK (Section 7.3)
    // =========================================================================

    /// Export a secret for use as the PSK of a later session with the same peer
    ///
    /// Both parties must call it at the same point of the session (same epoch,
    /// same Ko enhancement state) to obtain the same value.
    pub fn export_resumption_psk(&self) -> [u8; 32] {
        let inner = self.inner.lock();
        derive_resumption_psk(&inner.rk, &inner.ko)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::tests::{new_test_party, run_handshake, TestParty};
    use crate::kdf::derive_initial_keys;
    use crate::types::{KEY_LEN, PSK_LEN};

    fn new_test_session(
        own: &TestParty,
        peer: &TestParty,
        ss: &[u8],
        psk: Option<&[u8]>,
        initiator: bool,
    ) -> Session {
        let (rk, ko) = derive_initial_keys(ss, psk).unwrap();
        let (mut cks, mut ckr) = init_chain_keys(&rk, &ko);
        if !initiator {
            // Responder's send = initiator's receive
            std::mem::swap(&mut cks, &mut ckr);
        }

        Session::new_with_ecdh(
            1,
            rk,
            ko,
            cks,
            ckr,
            own.kem_pub,
            own.kem_priv,
            own.ecdh_pub.clone(),
            own.ecdh_priv.clone(),
            peer.ecdh_pub.clone(),
            own.id_pub.clone(),
            own.id_priv.clone(),
            peer.id_pub.clone(),
            initiator,
        )
    }

    /// Runs the authenticated handshake and builds both sessions. Each side
    /// gets its own PSK so tests can make them disagree.
    fn create_test_sessions_with_psk(
        psk_alice: Option<&[u8]>,
        psk_bob: Option<&[u8]>,
    ) -> (Session, Session) {
        let a = new_test_party();
        let b = new_test_party();
        let (ss_alice, ss_bob) = run_handshake(&a, &b);

        (
            new_test_session(&a, &b, &ss_alice, psk_alice, true),
            new_test_session(&b, &a, &ss_bob, psk_bob, false),
        )
    }

    fn create_test_sessions() -> (Session, Session) {
        create_test_sessions_with_psk(None, None)
    }

    /// Runs the full commit-reveal exchange between two sessions
    fn run_ko_enhancement(alice: &Session, bob: &Session) {
        let alice_commit = alice.ko_start_enhancement().unwrap();
        let bob_commit = bob.ko_start_enhancement().unwrap();
        let alice_reveal = alice.ko_process_commit(&bob_commit).unwrap();
        let bob_reveal = bob.ko_process_commit(&alice_commit).unwrap();
        alice.ko_finalize(&bob_reveal).unwrap();
        bob.ko_finalize(&alice_reveal).unwrap();
    }

    /// Runs a full ratchet initiated by a
    fn run_ratchet(a: &Session, b: &Session) {
        let init = a.initiate_ratchet().unwrap();
        let resp = b.respond_ratchet(&init).unwrap();
        a.finalize_ratchet(&resp).unwrap();
    }

    /// Sends one message from sender to receiver and checks it round-trips
    fn exchange(sender: &Session, receiver: &Session, plaintext: &str) {
        let msg = sender.send(plaintext.as_bytes()).unwrap();
        assert_eq!(receiver.receive(&msg).unwrap(), plaintext.as_bytes());
    }

    /// Returns the session's current (RK, Ko)
    fn keys(session: &Session) -> ([u8; 32], [u8; 32]) {
        let inner = session.inner.lock();
        (inner.rk, inner.ko)
    }

    #[test]
    fn test_send_receive() {
        let (alice, bob) = create_test_sessions();
        run_ko_enhancement(&alice, &bob);

        let plaintext = b"Quantum-safe hello!";
        let msg = alice.send(plaintext).unwrap();
        let decrypted = bob.receive(&msg).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_multiple_messages() {
        let (alice, bob) = create_test_sessions();
        run_ko_enhancement(&alice, &bob);

        for i in 0..5 {
            let plaintext = format!("Message {}", i);
            let msg = alice.send(plaintext.as_bytes()).unwrap();
            let decrypted = bob.receive(&msg).unwrap();
            assert_eq!(decrypted, plaintext.as_bytes());
        }
    }

    /// A message that fails authentication must leave the receiver as it was
    /// (Section 11). Before, one forged message replaced the receiving chain
    /// key and moved the counter, and every later genuine message failed.
    #[test]
    fn test_forged_message_leaves_session_intact() {
        let (alice, bob) = create_test_sessions();
        run_ko_enhancement(&alice, &bob);
        exchange(&alice, &bob, "before the forgery");

        let limit = DEFAULT_MAX_MESSAGES_PER_EPOCH;
        for n in [1, 7, limit - 1, limit] {
            let header = Header {
                version: VERSION,
                epoch: 0,
                msg_num: n,
            };
            let forged = Message {
                header: BASE64.encode(serde_json::to_vec(&header).unwrap()),
                body: BASE64.encode(rand_bytes(32)),
            };
            assert!(
                bob.receive(&forged).is_err(),
                "forged message number {n} accepted"
            );
        }

        exchange(&alice, &bob, "after the forgery");
    }

    /// Lost messages are stepped over and late ones are rejected (Sections 11, 14)
    #[test]
    fn test_receive_skips_lost_messages() {
        let (alice, bob) = create_test_sessions();
        run_ko_enhancement(&alice, &bob);

        let lost = alice.send(b"lost").unwrap();
        alice.send(b"also lost").unwrap();
        exchange(&alice, &bob, "arrives");

        assert!(
            bob.receive(&lost).is_err(),
            "a message older than one already received must be rejected"
        );
        exchange(&alice, &bob, "next");
    }

    #[test]
    fn test_ko_enhancement() {
        let (alice, bob) = create_test_sessions();

        // Both sessions should start without Ko enhancement
        assert!(!alice.is_ko_enhanced());
        assert!(!bob.is_ko_enhanced());

        let (_, ko_before) = keys(&alice);
        run_ko_enhancement(&alice, &bob);

        // Both sessions should now have enhanced Ko
        assert!(alice.is_ko_enhanced());
        assert!(bob.is_ko_enhanced());

        // Both parties should derive the same enhanced Ko, and it should change
        assert_eq!(keys(&alice), keys(&bob));
        assert_ne!(keys(&alice).1, ko_before);

        // Verify they can still communicate
        exchange(&alice, &bob, "Post-enhancement message!");
    }

    #[test]
    fn test_ko_enhancement_prevents_double_enhancement() {
        let (alice, bob) = create_test_sessions();

        // Complete full enhancement
        run_ko_enhancement(&alice, &bob);

        // Starting again should fail (already enhanced)
        let result = alice.ko_start_enhancement();
        assert!(result.is_err());
    }

    #[test]
    fn test_ko_enhancement_rejects_restart() {
        let (alice, _bob) = create_test_sessions();

        alice.ko_start_enhancement().unwrap();

        // A second start would encrypt a second commit under the same key and nonce
        assert!(alice.ko_start_enhancement().is_err());
    }

    #[test]
    fn test_ko_enhancement_commit_mismatch() {
        let (alice, bob) = create_test_sessions();

        // Start enhancement
        let _alice_commit = alice.ko_start_enhancement().unwrap();
        let bob_commit = bob.ko_start_enhancement().unwrap();

        // Alice processes Bob's commit
        let _alice_reveal = alice.ko_process_commit(&bob_commit).unwrap();

        // Create a fake reveal with wrong entropy
        let fake_reveal = KoRevealMessage {
            reveal_ct: vec![0u8; 48], // Wrong ciphertext
        };

        // Finalization should fail due to decryption error or commit mismatch
        let result = alice.ko_finalize(&fake_reveal);
        assert!(result.is_err());

        // The failed finalize leaves the enhancement in progress, so a restart
        // is still rejected
        assert!(alice.ko_start_enhancement().is_err());
    }

    #[test]
    fn test_ko_enhancement_rejects_reflection() {
        let (alice, _bob) = create_test_sessions();

        let alice_commit = alice.ko_start_enhancement().unwrap();

        // An attacker returns Alice's own commit to her as if it were Bob's.
        // It was encrypted under Alice's key, so it must not open under Bob's.
        assert!(alice.ko_process_commit(&alice_commit).is_err());
    }

    #[test]
    fn test_ko_enhancement_directions_use_different_keys() {
        let (alice, bob) = create_test_sessions();

        let alice_commit = alice.ko_start_enhancement().unwrap();
        let bob_commit = bob.ko_start_enhancement().unwrap();

        let (a, b) = (alice.inner.lock(), bob.inner.lock());
        let a = a.ko_enhancement.as_ref().unwrap();
        let b = b.ko_enhancement.as_ref().unwrap();

        // The two parties must not encrypt under the same temporary key
        assert_ne!(a.tk, b.tk);
        // Each party's sending key is the other's receiving key
        assert_eq!(a.tk, b.peer_tk);
        assert_eq!(b.tk, a.peer_tk);
        // Commit messages should have the same length
        assert_eq!(alice_commit.commit_ct.len(), bob_commit.commit_ct.len());
    }

    #[test]
    fn test_session_with_psk() {
        let psk = rand_bytes(PSK_LEN);

        let (alice, bob) = create_test_sessions_with_psk(Some(&psk), Some(&psk));
        run_ko_enhancement(&alice, &bob);
        exchange(&alice, &bob, "protected by the PSK");
        run_ratchet(&alice, &bob);
        exchange(&alice, &bob, "still protected after a ratchet");
    }

    /// The commit-reveal runs under keys derived from Ko, so two parties that hold
    /// different PSKs cannot complete it, and neither sends a message.
    #[test]
    fn test_session_with_mismatched_psk() {
        let (psk_alice, psk_bob) = (rand_bytes(PSK_LEN), rand_bytes(PSK_LEN));
        let (alice, bob) = create_test_sessions_with_psk(Some(&psk_alice), Some(&psk_bob));

        let alice_commit = alice.ko_start_enhancement().unwrap();
        let bob_commit = bob.ko_start_enhancement().unwrap();
        assert!(
            alice.ko_process_commit(&bob_commit).is_err(),
            "alice accepted a commit made under another PSK"
        );
        assert!(
            bob.ko_process_commit(&alice_commit).is_err(),
            "bob accepted a commit made under another PSK"
        );
        assert!(
            alice.send(b"hello").is_err(),
            "send must be refused while Ko enhancement has not completed"
        );
    }

    /// Section 7.1: no application message before the ordering key is enhanced
    #[test]
    fn test_send_requires_ko_enhancement() {
        let (alice, bob) = create_test_sessions();

        assert!(
            matches!(
                alice.send(b"too early"),
                Err(Dice52Error::KoEnhancementError(_))
            ),
            "send must be refused before Ko enhancement"
        );
        run_ko_enhancement(&alice, &bob);
        exchange(&alice, &bob, "after enhancement");
        exchange(&bob, &alice, "and back");
    }

    /// With a PSK, knowing the handshake secret is not enough to derive the keys:
    /// an attacker who recovers SS₀ and holds no PSK computes a different Ko.
    #[test]
    fn test_psk_survives_handshake_secret_compromise() {
        let psk = rand_bytes(PSK_LEN);
        let a = new_test_party();
        let b = new_test_party();
        let (ss_alice, ss_bob) = run_handshake(&a, &b);

        let alice = new_test_session(&a, &b, &ss_alice, Some(&psk), true);
        let bob = new_test_session(&b, &a, &ss_bob, Some(&psk), false);
        let attacker = new_test_session(&b, &a, &ss_bob, None, false);
        run_ko_enhancement(&alice, &bob);

        let msg = alice.send(b"secret").unwrap();
        // An attacker with SS₀ but no PSK must not decrypt
        assert!(attacker.receive(&msg).is_err());
        assert_eq!(bob.receive(&msg).unwrap(), b"secret");
    }

    #[test]
    fn test_ratchet() {
        let (alice, bob) = create_test_sessions();
        run_ko_enhancement(&alice, &bob);
        exchange(&alice, &bob, "before ratchet");

        let (rk_before, ko_before) = keys(&alice);
        run_ratchet(&alice, &bob);

        assert_eq!((alice.epoch(), bob.epoch()), (1, 1));
        // Both parties should derive the same RK and Ko
        assert_eq!(keys(&alice), keys(&bob));
        // Ratchet should change RK and Ko
        let (rk, ko) = keys(&alice);
        assert_ne!(rk, rk_before);
        assert_ne!(ko, ko_before);

        exchange(&alice, &bob, "after ratchet");
        exchange(&bob, &alice, "and back");
    }

    /// A ratchet response is taken only while a ratchet message of our own is
    /// unanswered, only with a valid key confirmation tag, and only once
    /// (Section 12.4).
    #[test]
    fn test_ratchet_response_is_authenticated() {
        let (alice, bob) = create_test_sessions();
        run_ko_enhancement(&alice, &bob);

        let random_response = || RatchetMessage {
            pub_key: None,
            ecdh_pub: Some(rand_bytes(32)),
            sig: None,
            ct: Some(rand_bytes(1088)),
            confirm: Some(rand_bytes(KEY_LEN)),
        };
        assert!(
            alice.finalize_ratchet(&random_response()).is_err(),
            "a ratchet response was accepted with no ratchet in progress"
        );

        let init = alice.initiate_ratchet().unwrap();

        // While the ratchet is in progress, a response is taken only with the
        // tag over the new keys, which needs the session's RK and Ko
        assert!(
            alice.finalize_ratchet(&random_response()).is_err(),
            "a forged response to a ratchet in progress was accepted"
        );

        let resp = bob.respond_ratchet(&init).unwrap();
        for (name, altered) in [
            (
                "confirmation tag",
                RatchetMessage {
                    confirm: Some(rand_bytes(KEY_LEN)),
                    ..resp.clone()
                },
            ),
            (
                "X25519 key",
                RatchetMessage {
                    ecdh_pub: Some(rand_bytes(32)),
                    ..resp.clone()
                },
            ),
            (
                "no tag",
                RatchetMessage {
                    confirm: None,
                    ..resp.clone()
                },
            ),
        ] {
            assert!(
                alice.finalize_ratchet(&altered).is_err(),
                "a response with an altered {name} was accepted"
            );
        }

        // The rejected responses changed nothing: the genuine one still completes
        alice.finalize_ratchet(&resp).unwrap();
        assert!(
            alice.finalize_ratchet(&resp).is_err(),
            "a replayed ratchet response was accepted"
        );

        assert_eq!((alice.epoch(), bob.epoch()), (1, 1));
        exchange(&alice, &bob, "still in step");
    }

    #[test]
    fn test_ratchet_signature_bound_to_epoch() {
        let (alice, bob) = create_test_sessions();

        let init = alice.initiate_ratchet().unwrap();
        let resp = bob.respond_ratchet(&init).unwrap();
        alice.finalize_ratchet(&resp).unwrap();

        // The same signed message replayed in the next epoch must be rejected
        assert!(matches!(
            bob.respond_ratchet(&init),
            Err(Dice52Error::InvalidRatchetSignature)
        ));
    }

    #[test]
    fn test_paranoid_reenhancement() {
        let (alice, bob) = create_test_sessions();
        let config = ParanoidConfig {
            enabled: true,
            ko_reenhance_interval: 1,
            max_messages_per_epoch: 16,
        };
        alice.set_paranoid_mode(config.clone()).unwrap();
        bob.set_paranoid_mode(config).unwrap();

        run_ko_enhancement(&alice, &bob);
        run_ratchet(&alice, &bob);

        // Both sessions should need Ko re-enhancement after the ratchet
        assert!(alice.needs_ko_reenhancement());
        assert!(bob.needs_ko_reenhancement());
        assert!(
            alice.send(b"too early").is_err(),
            "send must be refused while a Ko re-enhancement is due"
        );

        let alice_commit = alice.ko_start_reenhancement().unwrap();
        let bob_commit = bob.ko_start_reenhancement().unwrap();

        // Reflection must fail here too
        assert!(alice.ko_process_reenhance_commit(&alice_commit).is_err());

        let alice_reveal = alice.ko_process_reenhance_commit(&bob_commit).unwrap();
        let bob_reveal = bob.ko_process_reenhance_commit(&alice_commit).unwrap();
        alice.ko_finalize_reenhancement(&bob_reveal).unwrap();
        bob.ko_finalize_reenhancement(&alice_reveal).unwrap();

        // Re-enhancement should clear the pending flag
        assert!(!alice.needs_ko_reenhancement());
        assert!(!bob.needs_ko_reenhancement());
        // Both parties should derive the same re-enhanced Ko
        assert_eq!(keys(&alice), keys(&bob));
        exchange(&alice, &bob, "after re-enhancement");
    }

    #[test]
    fn test_resumption_psk() {
        let (alice, bob) = create_test_sessions();
        run_ko_enhancement(&alice, &bob);

        let psk_alice = alice.export_resumption_psk();
        let psk_bob = bob.export_resumption_psk();
        assert_eq!(psk_alice.len(), PSK_LEN);
        // Both parties should export the same resumption PSK
        assert_eq!(psk_alice, psk_bob);
        // The resumption PSK must not equal a session key
        let (rk, ko) = keys(&alice);
        assert_ne!(psk_alice, rk);
        assert_ne!(psk_alice, ko);

        // The resumption PSK should change after a ratchet
        run_ratchet(&alice, &bob);
        assert_ne!(psk_alice, alice.export_resumption_psk());

        // The exported value seeds Ko of the next session
        let (next1, next2) = create_test_sessions_with_psk(Some(&psk_alice), Some(&psk_bob));
        run_ko_enhancement(&next1, &next2);
        exchange(&next1, &next2, "resumed");
    }
}
