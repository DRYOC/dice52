"""Key derivation functions using HKDF-SHA256."""

import hashlib
import hmac
from typing import Optional, Tuple

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF

from .types import (
    VERSION,
    KEY_LEN,
    PSK_LEN,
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
    KO_COMMIT_PREFIX,
    KO_COMMIT_KEY_INFO,
    KO_ENHANCED_INFO,
    RESUMPTION_PSK_INFO,
)


# Key schedule rule (Section 7): the ordering key Ko is the HKDF salt of
# every derivation that follows the handshake. Secrets being ratcheted are
# the input keying material, and the info string carries public context only.


def hkdf_expand(secret: bytes, info: bytes, length: int = KEY_LEN) -> bytes:
    """Derive a key using HKDF-SHA256 with no salt (Section 3.3)."""
    return HKDF(secret, length, salt=b"", num_keys=1, hashmod=SHA256, context=info)


def hkdf_expand_with_salt(secret: bytes, salt: bytes, info: bytes, length: int = KEY_LEN) -> bytes:
    """
    Derive a key using HKDF-SHA256 with the given salt.

    An empty salt is equivalent to a salt of 32 zero bytes (RFC 5869).
    """
    return HKDF(secret, length, salt=salt, num_keys=1, hashmod=SHA256, context=info)


def kem_context(
    kem_pub_recipient: bytes,
    ecdh_pub_recipient: bytes,
    kyber_ct: bytes,
    ecdh_pub_sender: bytes,
) -> bytes:
    """
    Hash the public values of one hybrid encapsulation (Section 3.1).

    KC = SHA-256("Dice52-KEM-Context" || KEMPub_r || ECDHPub_r || CT_pq || ECDHPub_e)

    Args:
        kem_pub_recipient: Recipient's ML-KEM public key
        ecdh_pub_recipient: Recipient's X25519 public key
        kyber_ct: ML-KEM ciphertext
        ecdh_pub_sender: Sender's ephemeral X25519 public key

    Returns:
        KEM context (32 bytes)
    """
    h = hashlib.sha256()
    h.update(KEM_CONTEXT_INFO)
    h.update(kem_pub_recipient)
    h.update(ecdh_pub_recipient)
    h.update(kyber_ct)
    h.update(ecdh_pub_sender)
    return h.digest()


def derive_hybrid_shared_secret(ss_pq: bytes, ss_ecdh: bytes, kem_context: bytes) -> bytes:
    """
    Combine ML-KEM and X25519 shared secrets and bind them to the public
    values of the exchange (Section 3.1).

    SS_hybrid = HKDF(SS_pq || SS_ecdh, "Dice52-Hybrid-SS" || KC)

    Args:
        ss_pq: Post-quantum (ML-KEM) shared secret
        ss_ecdh: Classical (X25519) shared secret
        kem_context: KEM context of the encapsulation

    Returns:
        Combined hybrid shared secret
    """
    combined = ss_pq + ss_ecdh
    return hkdf_expand(combined, HYBRID_SS_INFO + kem_context)


def transcript_hash(
    id_pub_initiator: bytes,
    id_pub_responder: bytes,
    kem_pub_responder: bytes,
    ecdh_pub_responder: bytes,
    kyber_ct: bytes,
    ecdh_pub_initiator: bytes,
) -> bytes:
    """
    Hash both identities and every handshake value (Section 6.4).

    TH = SHA-256("Dice52-Transcript" || IK_i || IK_r || KEMPub_r || ECDHPub_r || CT_pq || ECDHPub_i)

    Args:
        id_pub_initiator: Initiator's identity public key
        id_pub_responder: Responder's identity public key
        kem_pub_responder: Responder's ML-KEM prekey
        ecdh_pub_responder: Responder's X25519 prekey
        kyber_ct: ML-KEM ciphertext
        ecdh_pub_initiator: Initiator's ephemeral X25519 public key

    Returns:
        Transcript hash (32 bytes)
    """
    h = hashlib.sha256()
    h.update(TRANSCRIPT_INFO)
    h.update(id_pub_initiator)
    h.update(id_pub_responder)
    h.update(kem_pub_responder)
    h.update(ecdh_pub_responder)
    h.update(kyber_ct)
    h.update(ecdh_pub_initiator)
    return h.digest()


def derive_handshake_secret(ss_hybrid: bytes, th: bytes) -> bytes:
    """
    Bind the hybrid shared secret to the handshake transcript, and so to
    both identities (Section 6.4).

    SS0 = HKDF(SS_hybrid, "Dice52-Handshake-SS" || TH)

    Args:
        ss_hybrid: Hybrid shared secret
        th: Transcript hash

    Returns:
        Handshake secret
    """
    return hkdf_expand(ss_hybrid, HANDSHAKE_SS_INFO + th)


def derive_ko(rk: bytes, prev_ko: Optional[bytes]) -> bytes:
    """
    Derive the ordering key for a new root key (Section 7, 12.5).

    Ko = HKDF(IKM = RK, salt = Ko_prev, "Dice52-Ko")
    At the handshake Ko_prev is the pre-shared key, or absent.

    Args:
        rk: Root key
        prev_ko: Previous Ko value, or None for no salt

    Returns:
        New Ko value
    """
    return hkdf_expand_with_salt(rk, prev_ko or b"", KO_INFO)


def derive_initial_keys(ss: bytes, psk: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """
    Derive RK and Ko from the handshake secret (Section 7).

    With a PSK, Ko and every key derived under it stay secret even if the
    hybrid KEM is broken.

    Args:
        ss: Handshake secret
        psk: Optional 32-byte pre-shared key that seeds Ko

    Returns:
        Tuple of (root_key, ko)

    Raises:
        ValueError: If a PSK is given that is not exactly 32 bytes
    """
    if psk and len(psk) != PSK_LEN:
        raise ValueError("psk must be exactly 32 bytes")
    rk = hkdf_expand(ss, RK_INFO)
    ko = derive_ko(rk, psk)
    return rk, ko


def init_chain_keys(rk: bytes, ko: bytes) -> Tuple[bytes, bytes]:
    """
    Initialize CKs and CKr from RK and Ko (Section 8).

    Args:
        rk: Root key
        ko: Ko value

    Returns:
        Tuple of (chain_key_send, chain_key_receive)
    """
    # CKs = HKDF(IKM = RK, salt = Ko, "Dice52-CKs")
    cks = hkdf_expand_with_salt(rk, ko, CKS_INFO)
    # CKr = HKDF(IKM = RK, salt = Ko, "Dice52-CKr")
    ckr = hkdf_expand_with_salt(rk, ko, CKR_INFO)
    return cks, ckr


def ratchet_rk(old_rk: bytes, ss: bytes, ko: bytes) -> bytes:
    """
    Perform the root key step of a PQ ratchet (Section 12.5).

    Args:
        old_rk: Previous root key
        ss: New shared secret from ratchet
        ko: Current Ko value

    Returns:
        New root key
    """
    # RK = HKDF(IKM = RK || SS, salt = Ko, "Dice52-RK-Ratchet")
    combined = old_rk + ss
    return hkdf_expand_with_salt(combined, ko, RK_RATCHET_INFO)


def ratchet_confirm(new_rk: bytes, new_ko: bytes) -> bytes:
    """
    Derive the tag that proves the responder of a ratchet holds the new keys
    (Section 12.5). The initiator checks it before it replaces its own keys,
    so a response from anyone else changes nothing.

    Confirm = HKDF(IKM = RK', salt = Ko', "Dice52-Ratchet-Confirm")

    Args:
        new_rk: Root key after the ratchet
        new_ko: Ko value after the ratchet

    Returns:
        Key confirmation tag (32 bytes)
    """
    return hkdf_expand_with_salt(new_rk, new_ko, RATCHET_CONFIRM_INFO)


def associated_data(epoch: int, n: int, dir_byte: int) -> bytes:
    """
    Encode the AEAD associated data of a message (Section 10.1).

    AD = Version || Epoch || MessageNumber || dir

    Args:
        epoch: Epoch number
        n: Message number
        dir_byte: Role byte of the sender. A receiver passes its peer's role
            and never takes it from the message.

    Returns:
        Associated data (18 bytes)
    """
    return bytes([VERSION]) + epoch.to_bytes(8, 'big') + n.to_bytes(8, 'big') + bytes([dir_byte])


def ck_to_mk(ck: bytes, ko: bytes, n: int, dir_byte: int) -> Tuple[bytes, bytes]:
    """
    Derive the next chain key and a direction-bound message key (Section 9).

    CK_next || MK = HKDF(IKM = CK, salt = Ko, "Dice52-MK" || dir || n)

    Args:
        ck: Current chain key
        ko: Ko value
        n: Message number
        dir_byte: Role byte of the sender

    Returns:
        Tuple of (next_chain_key, message_key)
    """
    # Build info: MK_INFO || dir || n (8 bytes big-endian)
    info = MK_INFO + bytes([dir_byte]) + n.to_bytes(8, 'big')

    out = hkdf_expand_with_salt(ck, ko, info, 64)

    return out[:32], out[32:]


# ============================================================================
# Ko Enhancement Functions (Section 7.1)
# ============================================================================

def derive_ko_commit_key(rk: bytes, ko: bytes, role: int, epoch: int) -> bytes:
    """
    Derive the temporary key one role uses to encrypt its commit and reveal
    messages (Section 7.1.2). Each role has its own key, so the two parties
    never encrypt under the same key and nonce.

    TK_role = HKDF(IKM = RK, salt = Ko, "Dice52-Ko-CommitKey" || role || epoch)

    Args:
        rk: Root key
        ko: Ko value
        role: Role byte of the party that encrypts with this key
        epoch: Current epoch

    Returns:
        Temporary key for encrypting commits and reveals
    """
    info = KO_COMMIT_KEY_INFO + bytes([role]) + epoch.to_bytes(8, 'big')
    return hkdf_expand_with_salt(rk, ko, info)


def commit_entropy(session_id: int, role: int, epoch: int, entropy: bytes) -> bytes:
    """
    Create a commitment to entropy, bound to the sender's role, the session
    and the epoch (Section 7.1.2).

    Commit = SHA-256("Dice52-Ko-Commit" || role || SessionID || epoch || R)

    Args:
        session_id: Session identifier
        role: Role byte of the committing party
        epoch: Current epoch
        entropy: Local random entropy (32 bytes)

    Returns:
        SHA-256 commitment
    """
    h = hashlib.sha256()
    h.update(KO_COMMIT_PREFIX)
    h.update(bytes([role]))
    h.update(session_id.to_bytes(4, 'big'))
    h.update(epoch.to_bytes(8, 'big'))
    h.update(entropy)
    return h.digest()


def verify_commit(session_id: int, role: int, epoch: int, entropy: bytes, commit: bytes) -> bool:
    """
    Verify an entropy commitment (Section 7.1.3).

    Args:
        session_id: Session identifier
        role: Role byte of the committing party
        epoch: Current epoch
        entropy: Revealed entropy
        commit: Previously received commitment

    Returns:
        True if commitment is valid
    """
    expected = commit_entropy(session_id, role, epoch, entropy)
    return hmac.compare_digest(expected, commit)


def derive_enhanced_ko(ko: bytes, r_initiator: bytes, r_responder: bytes) -> bytes:
    """
    Mix the entropy contributed by both parties into Ko (Section 7.1.4).

    Ko = HKDF(IKM = R_initiator || R_responder, salt = Ko, "Dice52-Ko-Enhanced")

    Args:
        ko: Current Ko value
        r_initiator: Initiator's random contribution
        r_responder: Responder's random contribution

    Returns:
        Enhanced Ko with independent entropy
    """
    combined = r_initiator + r_responder
    return hkdf_expand_with_salt(combined, ko, KO_ENHANCED_INFO)


def derive_resumption_psk(rk: bytes, ko: bytes) -> bytes:
    """
    Export a secret for use as the PSK of a later session between the same
    two parties (Section 7.3).

    PSK_next = HKDF(IKM = RK, salt = Ko, "Dice52-Resumption-PSK")

    Args:
        rk: Root key
        ko: Ko value

    Returns:
        Resumption PSK (32 bytes)
    """
    return hkdf_expand_with_salt(rk, ko, RESUMPTION_PSK_INFO)

