"""
Dice52-PQ: Post-Quantum Ratcheting Protocol

A quantum-safe ratchet protocol using hybrid KEM (ML-KEM + X25519) for key
encapsulation and hybrid signatures (ML-DSA + Ed25519).

Features:
- Hybrid KEM: Combines ML-KEM-768 (post-quantum) with X25519 (classical)
- Hybrid signatures: Combines ML-DSA-65 (post-quantum) with Ed25519 (classical)
- Forward secrecy via ratcheting
- Per-message fresh keys
- ChaCha20-Poly1305 AEAD encryption

The hybrid KEM ensures that the shared secret remains secure provided
at least one of the component KEMs remains secure.
"""

from .types import (
    VERSION,
    KEY_LEN,
    PSK_LEN,
    DEFAULT_MAX_MESSAGES_PER_EPOCH,
    RK_INFO,
    KO_INFO,
    CKS_INFO,
    CKR_INFO,
    MK_INFO,
    RK_RATCHET_INFO,
    RATCHET_CONFIRM_INFO,
    HYBRID_SS_INFO,
    KEM_CONTEXT_INFO,
    TRANSCRIPT_INFO,
    HANDSHAKE_SS_INFO,
    X25519_PUBLIC_KEY_SIZE,
    X25519_PRIVATE_KEY_SIZE,
    KO_COMMIT_PREFIX,
    KO_COMMIT_KEY_INFO,
    KO_ENHANCED_INFO,
    RESUMPTION_PSK_INFO,
    SIG_CONTEXT,
    SIG_CONTEXT_PREKEY,
    SIG_CONTEXT_HANDSHAKE,
    SIG_CONTEXT_RATCHET,
    ROLE_INITIATOR,
    ROLE_RESPONDER,
    IDENTITY_PUBLIC_KEY_SIZE,
    SIGNATURE_SIZE,
    ParanoidConfig,
    HandshakeMessage,
    Message,
    RatchetMessage,
    Header,
    IdentityPublicKey,
    IdentityPrivateKey,
    KoCommitMessage,
    KoRevealMessage,
)
from .crypto import encrypt, decrypt, rand_bytes, zero_bytes
from .kdf import (
    derive_initial_keys,
    init_chain_keys,
    ratchet_rk,
    ratchet_confirm,
    associated_data,
    ck_to_mk,
    derive_ko,
    derive_ko_commit_key,
    commit_entropy,
    verify_commit,
    derive_enhanced_ko,
    derive_resumption_psk,
    derive_hybrid_shared_secret,
    kem_context,
    transcript_hash,
    derive_handshake_secret,
)
from .handshake import (
    generate_kem_keypair,
    generate_identity,
    generate_x25519_keypair,
    initiator_encapsulate,
    responder_decapsulate,
    sign_prekeys,
    verify_prekeys,
    initiator_handshake,
    responder_handshake,
    initiator_hybrid_encapsulate,
    responder_hybrid_decapsulate,
    x25519_shared_secret,
)
from .session import Session
from .error import Dice52Error

__version__ = "0.3.1"
__all__ = [
    # Constants
    "VERSION",
    "KEY_LEN",
    "PSK_LEN",
    "DEFAULT_MAX_MESSAGES_PER_EPOCH",
    "RK_INFO",
    "KO_INFO",
    "CKS_INFO",
    "CKR_INFO",
    "MK_INFO",
    "RK_RATCHET_INFO",
    "RATCHET_CONFIRM_INFO",
    "HYBRID_SS_INFO",
    "KEM_CONTEXT_INFO",
    "TRANSCRIPT_INFO",
    "HANDSHAKE_SS_INFO",
    "X25519_PUBLIC_KEY_SIZE",
    "X25519_PRIVATE_KEY_SIZE",
    "KO_COMMIT_PREFIX",
    "KO_COMMIT_KEY_INFO",
    "KO_ENHANCED_INFO",
    "RESUMPTION_PSK_INFO",
    "SIG_CONTEXT",
    "SIG_CONTEXT_PREKEY",
    "SIG_CONTEXT_HANDSHAKE",
    "SIG_CONTEXT_RATCHET",
    "ROLE_INITIATOR",
    "ROLE_RESPONDER",
    "IDENTITY_PUBLIC_KEY_SIZE",
    "SIGNATURE_SIZE",
    # Types
    "ParanoidConfig",
    "HandshakeMessage",
    "Message",
    "RatchetMessage",
    "Header",
    "IdentityPublicKey",
    "IdentityPrivateKey",
    "KoCommitMessage",
    "KoRevealMessage",
    # Crypto
    "encrypt",
    "decrypt",
    "rand_bytes",
    "zero_bytes",
    # KDF
    "derive_initial_keys",
    "init_chain_keys",
    "ratchet_rk",
    "ratchet_confirm",
    "associated_data",
    "ck_to_mk",
    "derive_ko",
    "derive_ko_commit_key",
    "commit_entropy",
    "verify_commit",
    "derive_enhanced_ko",
    "derive_resumption_psk",
    "derive_hybrid_shared_secret",
    "kem_context",
    "transcript_hash",
    "derive_handshake_secret",
    # Handshake
    "generate_kem_keypair",
    "generate_identity",
    "generate_x25519_keypair",
    "initiator_encapsulate",
    "responder_decapsulate",
    "sign_prekeys",
    "verify_prekeys",
    "initiator_handshake",
    "responder_handshake",
    "initiator_hybrid_encapsulate",
    "responder_hybrid_decapsulate",
    "x25519_shared_secret",
    # Session
    "Session",
    # Error
    "Dice52Error",
]

