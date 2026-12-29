"""Handshake protocol using hybrid KEM (ML-KEM-768 + X25519) and hybrid signatures (ML-DSA-65 + Ed25519)."""

from typing import Tuple

from kyber_py.ml_kem import ML_KEM_768
from dilithium_py.ml_dsa import ML_DSA_65
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from .types import (
    HandshakeMessage,
    RatchetMessage,
    IdentityPublicKey,
    IdentityPrivateKey,
    SIGNATURE_SIZE,
    SIG_CONTEXT_PREKEY,
    SIG_CONTEXT_HANDSHAKE,
)
from .kdf import (
    derive_hybrid_shared_secret,
    kem_context,
    transcript_hash,
    derive_handshake_secret,
)
from .error import InvalidHandshakeSignature, KemError


def generate_x25519_keypair() -> Tuple[bytes, bytes]:
    """
    Generate a new X25519 key pair.
    
    Returns:
        Tuple of (public_key, private_key)
    """
    private_key = X25519PrivateKey.generate()
    public_key = private_key.public_key()
    return (
        public_key.public_bytes_raw(),
        private_key.private_bytes_raw()
    )


def x25519_shared_secret(our_priv: bytes, peer_pub: bytes) -> bytes:
    """
    Compute X25519 shared secret.
    
    Args:
        our_priv: Our X25519 private key (32 bytes)
        peer_pub: Peer's X25519 public key (32 bytes)
        
    Returns:
        Shared secret (32 bytes)
    """
    private_key = X25519PrivateKey.from_private_bytes(our_priv)
    public_key = X25519PublicKey.from_public_bytes(peer_pub)
    return private_key.exchange(public_key)


def generate_kem_keypair() -> Tuple[bytes, bytes]:
    """
    Generate a new ML-KEM-768 key pair.

    Returns:
        Tuple of (public_key, private_key)
    """
    public_key, private_key = ML_KEM_768.keygen()
    return public_key, private_key


def generate_identity() -> Tuple[IdentityPublicKey, IdentityPrivateKey]:
    """
    Generate a hybrid identity key pair: one ML-DSA-65 key and one
    Ed25519 key (Section 4).

    Returns:
        Tuple of (public_key, private_key)
    """
    mldsa_pub, mldsa_priv = ML_DSA_65.keygen()
    ed_priv = Ed25519PrivateKey.generate()
    return (
        IdentityPublicKey(mldsa=mldsa_pub, ed25519=ed_priv.public_key().public_bytes_raw()),
        IdentityPrivateKey(mldsa=mldsa_priv, ed25519=ed_priv.private_bytes_raw()),
    )


def sign(id_priv: IdentityPrivateKey, data: bytes) -> bytes:
    """
    Sign data with both keys of a hybrid identity (Section 3.2).

    Sig = Sig_mldsa || Sig_ed25519
    """
    # Pure ML-DSA with an empty context string and hedged signing
    # (FIPS 204): the defaults of ML_DSA_65.sign
    return (
        ML_DSA_65.sign(id_priv.mldsa, data)
        + Ed25519PrivateKey.from_private_bytes(id_priv.ed25519).sign(data)
    )


def verify(id_pub: IdentityPublicKey, data: bytes, sig: bytes) -> bool:
    """
    Accept a hybrid signature only if both of its halves verify, so a forger
    has to break ML-DSA and Ed25519 (Section 3.2).
    """
    if len(sig) != SIGNATURE_SIZE:
        return False
    try:
        # The Ed25519 signature is the last 64 bytes
        if not ML_DSA_65.verify(id_pub.mldsa, data, sig[:-64]):
            return False
        Ed25519PublicKey.from_public_bytes(id_pub.ed25519).verify(sig[-64:], data)
        return True
    except (IndexError, ValueError, InvalidSignature):
        # dilithium_py raises on a malformed key, cryptography on a
        # malformed key or an invalid signature
        return False


def initiator_encapsulate(peer_pub: bytes) -> Tuple[bytes, bytes]:
    """
    Initiator encapsulate: Alice encapsulates to Bob's public key (Section 7).
    
    Args:
        peer_pub: Peer's ML-KEM public key
        
    Returns:
        Tuple of (shared_secret, ciphertext)
    """
    shared_secret, ciphertext = ML_KEM_768.encaps(peer_pub)
    return shared_secret, ciphertext


def responder_decapsulate(our_priv: bytes, ct: bytes) -> bytes:
    """
    Responder decapsulate: Bob decapsulates using his private key (Section 7).
    
    Args:
        our_priv: Our ML-KEM private key
        ct: Received ciphertext
        
    Returns:
        Shared secret
    """
    shared_secret = ML_KEM_768.decaps(our_priv, ct)
    return shared_secret


def sign_prekeys(id_priv: IdentityPrivateKey, kem_pub: bytes, ecdh_pub: bytes) -> bytes:
    """
    Sign the responder's ML-KEM and X25519 public keys with its identity key (Section 4.1).

    The initiator verifies this signature before it encapsulates, so it never
    sends a secret to keys the responder does not own.
    Signed data: "Dice52-PQ-Signature/prekey" || KEMPub || ECDHPub

    Args:
        id_priv: Responder's identity private key
        kem_pub: Responder's ML-KEM public key
        ecdh_pub: Responder's X25519 public key

    Returns:
        Prekey signature
    """
    return sign(id_priv, SIG_CONTEXT_PREKEY + kem_pub + ecdh_pub)


def verify_prekeys(id_pub: IdentityPublicKey, kem_pub: bytes, ecdh_pub: bytes, sig: bytes) -> bool:
    """
    Verify the responder's signature over its prekeys (Section 4.1).

    Args:
        id_pub: Responder's identity public key
        kem_pub: Responder's ML-KEM public key
        ecdh_pub: Responder's X25519 public key
        sig: Prekey signature

    Returns:
        True if the signature is valid
    """
    return verify(id_pub, SIG_CONTEXT_PREKEY + kem_pub + ecdh_pub, sig)


def initiator_handshake(
    peer_kem: bytes,
    peer_ecdh: bytes,
    prekey_sig: bytes,
    peer_id: IdentityPublicKey,
    id_priv: IdentityPrivateKey,
    id_pub: IdentityPublicKey,
) -> Tuple[HandshakeMessage, bytes, bytes]:
    """
    Initiator handshake: verify peer's prekeys, hybrid encapsulation to them
    and sign the handshake transcript (Section 6.2).

    Args:
        peer_kem: Peer's ML-KEM public key
        peer_ecdh: Peer's X25519 public key
        prekey_sig: Peer's signature over peer_kem and peer_ecdh
        peer_id: Peer's identity public key
        id_priv: Our identity private key for signing
        id_pub: Our identity public key

    Returns:
        Tuple of (handshake_message, handshake_secret, our_ecdh_private_key)

    Raises:
        InvalidHandshakeSignature: If the prekey signature verification fails
    """
    # Verify the responder's prekey signature
    if not verify_prekeys(peer_id, peer_kem, peer_ecdh, prekey_sig):
        raise InvalidHandshakeSignature("Prekey signature verification failed")

    # Generate ephemeral X25519 key pair
    ecdh_pub, ecdh_priv = generate_x25519_keypair()

    # ML-KEM encapsulation
    ss_pq, ct = initiator_encapsulate(peer_kem)

    # X25519 key agreement
    ss_ecdh = x25519_shared_secret(ecdh_priv, peer_ecdh)

    # Derive hybrid shared secret, bound to the public values of the exchange
    ss_hybrid = derive_hybrid_shared_secret(
        ss_pq, ss_ecdh, kem_context(peer_kem, peer_ecdh, ct, ecdh_pub)
    )

    # Sign the transcript hash, which covers both identities,
    # the responder's prekeys and both handshake values
    th = transcript_hash(id_pub.to_bytes(), peer_id.to_bytes(), peer_kem, peer_ecdh, ct, ecdh_pub)
    signature = sign(id_priv, SIG_CONTEXT_HANDSHAKE + th)

    # Bind the shared secret to the transcript
    ss = derive_handshake_secret(ss_hybrid, th)

    return HandshakeMessage(kyber_ct=ct, ecdh_pub=ecdh_pub, sig=signature), ss, ecdh_priv


def responder_handshake(
    msg: HandshakeMessage,
    kem_priv: bytes,
    kem_pub: bytes,
    ecdh_priv: bytes,
    ecdh_pub: bytes,
    peer_id: IdentityPublicKey,
    id_pub: IdentityPublicKey,
) -> bytes:
    """
    Responder handshake: verify signature and hybrid decapsulation (Section 6.3).

    Args:
        msg: Received handshake message
        kem_priv: Our ML-KEM private key
        kem_pub: Our ML-KEM public key
        ecdh_priv: Our X25519 private key
        ecdh_pub: Our X25519 public key
        peer_id: Peer's identity public key for verification
        id_pub: Our identity public key

    Returns:
        Handshake secret

    Raises:
        InvalidHandshakeSignature: If signature verification fails
    """
    # Verify signature over the transcript hash
    th = transcript_hash(
        peer_id.to_bytes(), id_pub.to_bytes(), kem_pub, ecdh_pub, msg.kyber_ct, msg.ecdh_pub
    )

    if not verify(peer_id, SIG_CONTEXT_HANDSHAKE + th, msg.sig):
        raise InvalidHandshakeSignature("Handshake signature verification failed")

    # Decapsulate ML-KEM
    ss_pq = responder_decapsulate(kem_priv, msg.kyber_ct)

    # X25519 key agreement
    ss_ecdh = x25519_shared_secret(ecdh_priv, msg.ecdh_pub)

    # Derive hybrid shared secret, then bind it to the transcript
    ss_hybrid = derive_hybrid_shared_secret(
        ss_pq, ss_ecdh, kem_context(kem_pub, ecdh_pub, msg.kyber_ct, msg.ecdh_pub)
    )

    return derive_handshake_secret(ss_hybrid, th)


def initiator_hybrid_encapsulate(peer_kem: bytes, peer_ecdh: bytes) -> Tuple[bytes, bytes, bytes, bytes]:
    """
    Initiator hybrid encapsulate: Alice encapsulates to Bob's public keys.

    This is the unauthenticated hybrid KEM on its own: it binds neither identity.
    Use initiator_handshake to establish a session.

    Args:
        peer_kem: Peer's ML-KEM public key
        peer_ecdh: Peer's X25519 public key
        
    Returns:
        Tuple of (hybrid_shared_secret, kyber_ciphertext, our_ecdh_pub, our_ecdh_priv)
    """
    # Generate ephemeral X25519 key pair
    ecdh_pub, ecdh_priv = generate_x25519_keypair()
    
    # ML-KEM encapsulation
    ss_pq, ct = initiator_encapsulate(peer_kem)
    
    # X25519 key agreement
    ss_ecdh = x25519_shared_secret(ecdh_priv, peer_ecdh)
    
    # Derive hybrid shared secret
    ss_hybrid = derive_hybrid_shared_secret(
        ss_pq, ss_ecdh, kem_context(peer_kem, peer_ecdh, ct, ecdh_pub)
    )

    return ss_hybrid, ct, ecdh_pub, ecdh_priv


def responder_hybrid_decapsulate(
    kem_priv: bytes,
    kem_pub: bytes,
    ecdh_priv: bytes,
    ecdh_pub: bytes,
    kyber_ct: bytes,
    peer_ecdh_pub: bytes
) -> bytes:
    """
    Responder hybrid decapsulate: Bob decapsulates using his private keys.

    Args:
        kem_priv: Our ML-KEM private key
        kem_pub: Our ML-KEM public key, which the shared secret is bound to
        ecdh_priv: Our X25519 private key
        ecdh_pub: Our X25519 public key, which the shared secret is bound to
        kyber_ct: Received ML-KEM ciphertext
        peer_ecdh_pub: Peer's X25519 public key
        
    Returns:
        Hybrid shared secret
    """
    # Decapsulate ML-KEM
    ss_pq = responder_decapsulate(kem_priv, kyber_ct)
    
    # X25519 key agreement
    ss_ecdh = x25519_shared_secret(ecdh_priv, peer_ecdh_pub)
    
    # Derive hybrid shared secret
    ss_hybrid = derive_hybrid_shared_secret(
        ss_pq, ss_ecdh, kem_context(kem_pub, ecdh_pub, kyber_ct, peer_ecdh_pub)
    )

    return ss_hybrid
