"""Constants and types for the Dice52 protocol."""

from dataclasses import dataclass, field
from typing import Optional
import json


# Protocol version
VERSION: int = 3

# Key length in bytes
KEY_LEN: int = 32

# Required length of a pre-shared key (Section 7)
PSK_LEN: int = 32

# Section 14: Default maximum messages per epoch
DEFAULT_MAX_MESSAGES_PER_EPOCH: int = 33

# Protocol-specified info strings (Section 7, 8, 9)
RK_INFO: bytes = b"Dice52-RK"
KO_INFO: bytes = b"Dice52-Ko"
CKS_INFO: bytes = b"Dice52-CKs"
CKR_INFO: bytes = b"Dice52-CKr"
MK_INFO: bytes = b"Dice52-MK"

# Ratchet info (Section 12)
RK_RATCHET_INFO: bytes = b"Dice52-RK-Ratchet"
RATCHET_CONFIRM_INFO: bytes = b"Dice52-Ratchet-Confirm"

# Hybrid KEM info strings (Section 3.1, 3.4)
HYBRID_SS_INFO: bytes = b"Dice52-Hybrid-SS"
KEM_CONTEXT_INFO: bytes = b"Dice52-KEM-Context"

# Handshake transcript binding (Section 6.4)
TRANSCRIPT_INFO: bytes = b"Dice52-Transcript"
HANDSHAKE_SS_INFO: bytes = b"Dice52-Handshake-SS"

# X25519 key sizes
X25519_PUBLIC_KEY_SIZE: int = 32
X25519_PRIVATE_KEY_SIZE: int = 32

# Ko enhancement info strings (Section 7.1)
KO_COMMIT_PREFIX: bytes = b"Dice52-Ko-Commit"
KO_COMMIT_KEY_INFO: bytes = b"Dice52-Ko-CommitKey"
KO_ENHANCED_INFO: bytes = b"Dice52-Ko-Enhanced"

# Resumption PSK export (Section 7.3)
RESUMPTION_PSK_INFO: bytes = b"Dice52-Resumption-PSK"

# Signature context (Section 4). Every signature uses the context
# followed by a purpose label, so a signature made for one purpose
# is never valid for another.
SIG_CONTEXT: bytes = b"Dice52-PQ-Signature"
SIG_CONTEXT_PREKEY: bytes = SIG_CONTEXT + b"/prekey"
SIG_CONTEXT_HANDSHAKE: bytes = SIG_CONTEXT + b"/handshake"
SIG_CONTEXT_RATCHET: bytes = SIG_CONTEXT + b"/ratchet"

# Role bytes: who a party was in the handshake. They separate the two
# directions of the Ko commit-reveal exchange (Section 7.1) and of the
# application messages (Section 9).
ROLE_INITIATOR: int = 0x01
ROLE_RESPONDER: int = 0x02

# Sizes of the hybrid identity key and signature (Section 3.2):
# the ML-DSA-65 part followed by the Ed25519 part
IDENTITY_PUBLIC_KEY_SIZE: int = 1952 + 32
SIGNATURE_SIZE: int = 3309 + 64


@dataclass
class ParanoidConfig:
    """Paranoid mode configuration (Section 7.2)."""
    
    enabled: bool = False
    ko_reenhance_interval: int = 0  # 0 = never re-enhance after initial
    max_messages_per_epoch: int = DEFAULT_MAX_MESSAGES_PER_EPOCH
    
    @classmethod
    def default(cls) -> "ParanoidConfig":
        """Return a sensible default paranoid configuration."""
        return cls(
            enabled=True,
            ko_reenhance_interval=10,  # Re-enhance Ko every 10 epochs
            max_messages_per_epoch=16,  # Reduced from 33 to 16
        )
    
    def validate(self) -> None:
        """Validate the configuration, raises ValueError if invalid."""
        if self.max_messages_per_epoch < 1:
            raise ValueError("max_messages_per_epoch must be >= 1")
        if self.max_messages_per_epoch > 33:
            raise ValueError("max_messages_per_epoch must be <= 33")


@dataclass
class HandshakeMessage:
    """Handshake message for initial key exchange (Section 6.2).
    Now includes X25519 public key for hybrid KEM.
    """
    
    kyber_ct: bytes  # ML-KEM ciphertext
    ecdh_pub: bytes  # X25519 ephemeral public key (32 bytes)
    sig: bytes  # Signature over the handshake transcript hash (Section 6.4)


@dataclass
class Message:
    """Encrypted message with header and body."""
    
    header: str  # Base64-encoded header (JSON)
    body: str  # Base64-encoded ciphertext


@dataclass
class RatchetMessage:
    """Ratchet message for hybrid PQ ratchet key exchange (Section 12)."""
    
    pub_key: Optional[bytes] = None  # New KEM public key (for initiator)
    ecdh_pub: Optional[bytes] = None  # X25519 public key (32 bytes)
    sig: Optional[bytes] = None  # Signature over session ID || epoch || pub_key || ecdh_pub
    ct: Optional[bytes] = None  # KEM ciphertext (for responder)
    confirm: Optional[bytes] = None  # Key confirmation tag over the new keys (for responder)


@dataclass
class Header:
    """
    Header carries the public fields of a message. The associated data is
    built from them and from the sender's role (Section 10.1).
    """

    version: int  # Protocol version
    epoch: int  # Epoch number
    msg_num: int  # Message number

    def to_json(self) -> bytes:
        """Serialize header to JSON bytes."""
        return json.dumps({
            "v": self.version,
            "e": self.epoch,
            "n": self.msg_num,
        }).encode()

    @classmethod
    def from_json(cls, data: bytes) -> "Header":
        """Deserialize header from JSON bytes."""
        d = json.loads(data)
        return cls(
            version=d["v"],
            epoch=d["e"],
            msg_num=d["n"],
        )


@dataclass
class IdentityPublicKey:
    """A party's long-term hybrid verification key (Section 4)."""

    mldsa: bytes  # ML-DSA-65 public key (1952 bytes)
    ed25519: bytes  # Ed25519 public key (32 bytes)

    def to_bytes(self) -> bytes:
        """
        Return the encoding that is hashed into the handshake transcript:
        IK = MLDSA_pub || Ed25519_pub (Section 3.2).
        """
        return self.mldsa + self.ed25519

    @classmethod
    def from_bytes(cls, ik: bytes) -> "IdentityPublicKey":
        """Decode an identity public key from the encoding to_bytes returns."""
        if len(ik) != IDENTITY_PUBLIC_KEY_SIZE:
            raise ValueError("invalid identity public key length")
        # The Ed25519 key is the last 32 bytes
        return cls(mldsa=ik[:-32], ed25519=ik[-32:])


@dataclass
class IdentityPrivateKey:
    """A party's long-term hybrid signing key (Section 4)."""

    mldsa: bytes  # ML-DSA-65 private key
    ed25519: bytes  # Ed25519 private key (32-byte seed)


@dataclass
class KoCommitMessage:
    """Ko enhancement commit message (Section 7.1.2)."""
    
    commit_ct: bytes  # Encrypted SHA-256 commitment to local entropy


@dataclass
class KoRevealMessage:
    """Ko enhancement reveal message (Section 7.1.3)."""
    
    reveal_ct: bytes  # Encrypted local entropy value


@dataclass
class KoEnhancementState:
    """State for Ko enhancement protocol."""
    
    tk: bytes  # Temporary key for the commit/reveal messages we send
    peer_tk: bytes  # Temporary key for the commit/reveal messages we receive
    local_entropy: bytes  # Our local entropy
    local_commit: bytes  # Our commitment
    peer_commit: Optional[bytes] = None  # Peer's commitment (set after receiving)
    peer_entropy: Optional[bytes] = None  # Peer's entropy (set after reveal)
    
    def zero(self) -> None:
        """Securely clear all sensitive data."""
        # Note: Python doesn't guarantee memory clearing, but we overwrite anyway
        if self.tk:
            self.tk = bytes(len(self.tk))
        if self.peer_tk:
            self.peer_tk = bytes(len(self.peer_tk))
        if self.local_entropy:
            self.local_entropy = bytes(len(self.local_entropy))
        if self.local_commit:
            self.local_commit = bytes(len(self.local_commit))
        if self.peer_commit:
            self.peer_commit = bytes(len(self.peer_commit))
        if self.peer_entropy:
            self.peer_entropy = bytes(len(self.peer_entropy))

