//! # Dice52
//!
//! Dice52 is a quantum-safe ratchet protocol using hybrid KEM (ML-KEM + X25519) for key
//! encapsulation and hybrid signatures (ML-DSA + Ed25519).
//!
//! ## Features
//!
//! - **Hybrid KEM**: Combines ML-KEM-768 (post-quantum) with X25519 (classical) for defense-in-depth
//! - **Hybrid signatures**: ML-DSA-65 (post-quantum) and Ed25519 (classical), both must verify
//! - Forward secrecy via ratcheting
//! - Per-message fresh keys
//! - ChaCha20-Poly1305 AEAD encryption
//!
//! The hybrid KEM construction ensures that the shared secret remains secure provided
//! at least one of the component KEMs remains secure.
//!
//! ## Example
//!
//! ```rust,ignore
//! use dice52::{Session, derive_initial_keys, init_chain_keys};
//! use dice52::{initiator_handshake, responder_handshake, sign_prekeys};
//!
//! // See examples in the repository for full usage
//! ```

mod crypto;
mod error;
mod handshake;
mod kdf;
mod session;
mod types;

pub use crypto::{decrypt, encrypt, rand_bytes, zero_bytes};
pub use error::{Dice52Error, Result};
pub use handshake::{
    generate_identity, generate_kem_keypair, generate_signing_keypair, generate_x25519_keypair,
    initiator_encapsulate, initiator_handshake, initiator_hybrid_encapsulate,
    responder_decapsulate, responder_handshake, responder_hybrid_decapsulate, sign_prekeys,
    verify_prekeys, x25519_shared_secret, HybridEncapsulateResult,
};
pub use kdf::{
    associated_data, ck_to_mk, commit_entropy, derive_enhanced_ko, derive_handshake_secret,
    derive_hybrid_shared_secret, derive_initial_keys, derive_ko, derive_ko_commit_key,
    derive_resumption_psk, init_chain_keys, kem_context, ratchet_confirm, ratchet_rk,
    transcript_hash, verify_commit,
};
pub use session::Session;
pub use types::{
    HandshakeMessage, Header, IdentityPrivateKey, IdentityPublicKey, KoCommitMessage,
    KoEnhancementState, KoRevealMessage, Message, ParanoidConfig, RatchetMessage, CKR_INFO,
    CKS_INFO, DEFAULT_MAX_MESSAGES_PER_EPOCH, HANDSHAKE_SS_INFO, HYBRID_SS_INFO,
    IDENTITY_PUBLIC_KEY_SIZE, KEM_CONTEXT_INFO, KEY_LEN, KO_COMMIT_KEY_INFO, KO_COMMIT_PREFIX,
    KO_ENHANCED_INFO, KO_INFO, MAX_MESSAGES_PER_EPOCH, MK_INFO, PSK_LEN, RATCHET_CONFIRM_INFO,
    RESUMPTION_PSK_INFO, RK_INFO, RK_RATCHET_INFO, ROLE_INITIATOR, ROLE_RESPONDER, SIGNATURE_SIZE,
    SIG_CONTEXT, SIG_CONTEXT_HANDSHAKE, SIG_CONTEXT_PREKEY, SIG_CONTEXT_RATCHET, TRANSCRIPT_INFO,
    VERSION, X25519_PRIVATE_KEY_SIZE, X25519_PUBLIC_KEY_SIZE,
};
