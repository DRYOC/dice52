//! Constants and types for the Dice52 protocol.

use ed25519_dalek::{SigningKey, VerifyingKey, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH};
use pqcrypto_mldsa::mldsa65;
use pqcrypto_traits::sign::PublicKey as SignPublicKey;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::Dice52Error;

/// Protocol version
pub const VERSION: u8 = 3;

/// Protocol-specified info strings (Section 7, 8, 9)
pub const RK_INFO: &[u8] = b"Dice52-RK";
pub const KO_INFO: &[u8] = b"Dice52-Ko";
pub const CKS_INFO: &[u8] = b"Dice52-CKs";
pub const CKR_INFO: &[u8] = b"Dice52-CKr";
pub const MK_INFO: &[u8] = b"Dice52-MK";

/// Ratchet info (Section 12)
pub const RK_RATCHET_INFO: &[u8] = b"Dice52-RK-Ratchet";
pub const RATCHET_CONFIRM_INFO: &[u8] = b"Dice52-Ratchet-Confirm";

/// Hybrid KEM info strings (Section 3.1, 3.4)
pub const HYBRID_SS_INFO: &[u8] = b"Dice52-Hybrid-SS";
pub const KEM_CONTEXT_INFO: &[u8] = b"Dice52-KEM-Context";

/// Handshake transcript binding (Section 6.4)
pub const TRANSCRIPT_INFO: &[u8] = b"Dice52-Transcript";
pub const HANDSHAKE_SS_INFO: &[u8] = b"Dice52-Handshake-SS";

/// X25519 key sizes
pub const X25519_PUBLIC_KEY_SIZE: usize = 32;
pub const X25519_PRIVATE_KEY_SIZE: usize = 32;

/// Ko enhancement info strings (Section 7.1)
pub const KO_COMMIT_PREFIX: &[u8] = b"Dice52-Ko-Commit";
pub const KO_COMMIT_KEY_INFO: &[u8] = b"Dice52-Ko-CommitKey";
pub const KO_ENHANCED_INFO: &[u8] = b"Dice52-Ko-Enhanced";

/// Resumption PSK export (Section 7.3)
pub const RESUMPTION_PSK_INFO: &[u8] = b"Dice52-Resumption-PSK";

/// Signature context (Section 4). Every signature uses the context
/// followed by a purpose label, so a signature made for one purpose
/// is never valid for another.
pub const SIG_CONTEXT: &[u8] = b"Dice52-PQ-Signature";
pub const SIG_CONTEXT_PREKEY: &[u8] = b"Dice52-PQ-Signature/prekey";
pub const SIG_CONTEXT_HANDSHAKE: &[u8] = b"Dice52-PQ-Signature/handshake";
pub const SIG_CONTEXT_RATCHET: &[u8] = b"Dice52-PQ-Signature/ratchet";

/// Role bytes: who a party was in the handshake. They separate the two
/// directions of the Ko commit-reveal exchange (Section 7.1) and of the
/// application messages (Section 9).
pub const ROLE_INITIATOR: u8 = 0x01;
pub const ROLE_RESPONDER: u8 = 0x02;

/// Sizes of the hybrid identity key and signature (Section 3.2)
pub const IDENTITY_PUBLIC_KEY_SIZE: usize = mldsa65::public_key_bytes() + PUBLIC_KEY_LENGTH;
pub const SIGNATURE_SIZE: usize = mldsa65::signature_bytes() + SIGNATURE_LENGTH;

/// Key length in bytes
pub const KEY_LEN: usize = 32;

/// Required length of a pre-shared key (Section 7)
pub const PSK_LEN: usize = 32;

/// Section 14: Default maximum messages per epoch
pub const DEFAULT_MAX_MESSAGES_PER_EPOCH: u64 = 33;

/// For backwards compatibility
pub const MAX_MESSAGES_PER_EPOCH: u64 = DEFAULT_MAX_MESSAGES_PER_EPOCH;

/// Paranoid mode configuration (Section 7.2)
#[derive(Clone, Debug)]
pub struct ParanoidConfig {
    /// Whether paranoid mode is enabled
    pub enabled: bool,
    /// How often to re-run Ko commit-reveal (in epochs)
    /// Value of 0 means never re-enhance after initial enhancement
    pub ko_reenhance_interval: u64,
    /// Override for max messages per epoch (must be 1-33)
    pub max_messages_per_epoch: u64,
}

impl Default for ParanoidConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ko_reenhance_interval: 0,
            max_messages_per_epoch: DEFAULT_MAX_MESSAGES_PER_EPOCH,
        }
    }
}

impl ParanoidConfig {
    /// Create a new paranoid config with sensible defaults
    pub fn new() -> Self {
        Self {
            enabled: true,
            ko_reenhance_interval: 10,  // Re-enhance Ko every 10 epochs
            max_messages_per_epoch: 16, // Reduced from 33 to 16
        }
    }

    /// Validate the configuration
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.max_messages_per_epoch < 1 {
            return Err("max_messages_per_epoch must be >= 1");
        }
        if self.max_messages_per_epoch > 33 {
            return Err("max_messages_per_epoch must be <= 33");
        }
        Ok(())
    }
}

/// Handshake message for initial key exchange (Section 6.2)
/// Now includes X25519 public key for hybrid KEM
#[derive(Clone, Debug)]
pub struct HandshakeMessage {
    /// ML-KEM ciphertext
    pub kyber_ct: Vec<u8>,
    /// X25519 ephemeral public key (32 bytes)
    pub ecdh_pub: Vec<u8>,
    /// Signature over the handshake transcript hash (Section 6.4)
    pub sig: Vec<u8>,
}

/// Encrypted message with header and body
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Message {
    /// Base64-encoded header (JSON)
    pub header: String,
    /// Base64-encoded ciphertext
    pub body: String,
}

/// Ratchet message for hybrid PQ ratchet key exchange (Section 12)
#[derive(Clone, Debug)]
pub struct RatchetMessage {
    /// New KEM public key (for initiator)
    pub pub_key: Option<Vec<u8>>,
    /// X25519 public key (32 bytes)
    pub ecdh_pub: Option<Vec<u8>>,
    /// Signature over session_id || epoch || pub_key || ecdh_pub
    pub sig: Option<Vec<u8>>,
    /// KEM ciphertext (for responder)
    pub ct: Option<Vec<u8>>,
    /// Key confirmation tag over the new keys (for responder)
    pub confirm: Option<Vec<u8>>,
}

/// Header carries the public fields of a message. The associated data is
/// built from them and from the sender's role (Section 10.1).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Header {
    /// Protocol version
    #[serde(rename = "v")]
    pub version: u8,
    /// Epoch number
    #[serde(rename = "e")]
    pub epoch: u64,
    /// Message number
    #[serde(rename = "n")]
    pub msg_num: u64,
}

/// A party's long-term hybrid verification key (Section 4)
#[derive(Clone)]
pub struct IdentityPublicKey {
    /// ML-DSA public key
    pub mldsa: mldsa65::PublicKey,
    /// Ed25519 public key
    pub ed25519: VerifyingKey,
}

impl IdentityPublicKey {
    /// Returns the encoding that is hashed into the handshake transcript:
    /// IK = MLDSA_pub || Ed25519_pub (Section 3.2)
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = self.mldsa.as_bytes().to_vec();
        bytes.extend_from_slice(self.ed25519.as_bytes());
        bytes
    }

    /// Decodes an identity public key from the encoding `to_bytes` returns
    pub fn from_bytes(ik: &[u8]) -> Result<Self, Dice52Error> {
        if ik.len() != IDENTITY_PUBLIC_KEY_SIZE {
            return Err(Dice52Error::KeyParseError(
                "invalid identity public key length".into(),
            ));
        }
        let (mldsa, ed25519) = ik.split_at(mldsa65::public_key_bytes());
        Ok(Self {
            mldsa: mldsa65::PublicKey::from_bytes(mldsa)
                .map_err(|e| Dice52Error::KeyParseError(e.to_string()))?,
            ed25519: VerifyingKey::try_from(ed25519)
                .map_err(|e| Dice52Error::KeyParseError(e.to_string()))?,
        })
    }
}

/// A party's long-term hybrid signing key (Section 4)
#[derive(Clone)]
pub struct IdentityPrivateKey {
    /// ML-DSA private key
    pub mldsa: mldsa65::SecretKey,
    /// Ed25519 private key
    pub ed25519: SigningKey,
}

/// Ko enhancement commit message (Section 7.1.2)
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KoCommitMessage {
    /// Encrypted SHA-256 commitment to local entropy
    pub commit_ct: Vec<u8>,
}

/// Ko enhancement reveal message (Section 7.1.3)
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KoRevealMessage {
    /// Encrypted local entropy value
    pub reveal_ct: Vec<u8>,
}

/// State for Ko enhancement protocol
/// Implements Zeroize to securely clear sensitive data when dropped
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KoEnhancementState {
    /// Temporary key for the commit/reveal messages we send
    pub tk: [u8; 32],
    /// Temporary key for the commit/reveal messages we receive
    pub peer_tk: [u8; 32],
    /// Our local entropy
    pub local_entropy: [u8; 32],
    /// Our commitment
    pub local_commit: [u8; 32],
    /// Peer's commitment (set after receiving)
    #[zeroize(skip)]
    pub peer_commit: Option<[u8; 32]>,
    /// Peer's entropy (set after reveal)
    #[zeroize(skip)]
    pub peer_entropy: Option<[u8; 32]>,
}

impl KoEnhancementState {
    /// Manually zeroize all fields including Options
    pub fn zeroize_all(&mut self) {
        self.tk.zeroize();
        self.peer_tk.zeroize();
        self.local_entropy.zeroize();
        self.local_commit.zeroize();
        if let Some(ref mut c) = self.peer_commit {
            c.zeroize();
        }
        if let Some(ref mut e) = self.peer_entropy {
            e.zeroize();
        }
        self.peer_commit = None;
        self.peer_entropy = None;
    }
}
