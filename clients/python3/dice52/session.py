"""Session management for Dice52 protocol."""

import base64
import threading
from typing import Optional, Tuple

from kyber_py.kyber import Kyber768
from dilithium_py.dilithium import Dilithium3
from Crypto.Cipher import ChaCha20_Poly1305

from .types import (
    VERSION,
    DEFAULT_MAX_MESSAGES_PER_EPOCH,
    SIG_CONTEXT_RATCHET,
    ROLE_INITIATOR,
    ROLE_RESPONDER,
    ParanoidConfig,
    Message,
    Header,
    RatchetMessage,
    KoCommitMessage,
    KoRevealMessage,
    KoEnhancementState,
)
from .crypto import encrypt, decrypt, rand_bytes, zero_bytes
from .kdf import (
    ck_to_mk,
    init_chain_keys,
    ratchet_rk,
    derive_ko,
    derive_ko_commit_key,
    commit_entropy,
    verify_commit,
    derive_enhanced_ko,
    derive_hybrid_shared_secret,
    kem_context,
    derive_resumption_psk,
)
from .handshake import generate_kem_keypair, generate_x25519_keypair, x25519_shared_secret
from .error import (
    Dice52Error,
    EpochExhausted,
    EpochMismatch,
    ReplayDetected,
    InvalidRatchetSignature,
    KemError,
    KoEnhancementError,
    KoCommitMismatch,
    ConfigError,
)


def _ratchet_signed_data(session_id: int, epoch: int, kem_pub: bytes, ecdh_pub: bytes) -> bytes:
    """
    Build the data signed by a ratchet initiator (Section 12.2):
    "Dice52-PQ-Signature/ratchet" || SessionID || Epoch || KEMPub || ECDHPub
    """
    return SIG_CONTEXT_RATCHET + session_id.to_bytes(4, 'big') + epoch.to_bytes(8, 'big') + kem_pub + ecdh_pub


class Session:
    """Session state for a Dice52 PQ ratchet session."""
    
    def __init__(
        self,
        session_id: int,
        rk: bytes,
        ko: bytes,
        cks: bytes,
        ckr: bytes,
        kem_pub: bytes,
        kem_priv: bytes,
        id_pub: bytes,
        id_priv: bytes,
        peer_id: bytes,
        is_initiator: bool = True,
        ecdh_pub: Optional[bytes] = None,
        ecdh_priv: Optional[bytes] = None,
        peer_ecdh_pub: Optional[bytes] = None,
    ):
        """
        Create a new session with the given parameters.
        
        Args:
            session_id: Unique session identifier
            rk: Root key
            ko: Ordering key
            cks: Sending chain key
            ckr: Receiving chain key
            kem_pub: Our KEM public key
            kem_priv: Our KEM private key
            id_pub: Our identity public key
            id_priv: Our identity private key
            peer_id: Peer's identity public key
            is_initiator: Whether this session is the initiator
            ecdh_pub: Our X25519 public key (optional, auto-generated if not provided)
            ecdh_priv: Our X25519 private key (optional, auto-generated if not provided)
            peer_ecdh_pub: Peer's X25519 public key (optional, for hybrid ratchets)
        """
        self._lock = threading.Lock()
        
        self._rk = rk
        self._ko = ko
        self._cks = cks
        self._ckr = ckr
        
        self._ns: int = 0
        self._nr: int = 0
        self._epoch: int = 0
        
        self._kem_pub = kem_pub
        self._kem_priv = kem_priv
        
        # X25519 keys for hybrid KEM (Section 3.1)
        if ecdh_pub is not None and ecdh_priv is not None:
            self._ecdh_pub = ecdh_pub
            self._ecdh_priv = ecdh_priv
        else:
            self._ecdh_pub, self._ecdh_priv = generate_x25519_keypair()
        self._peer_ecdh_pub = peer_ecdh_pub
        
        self._id_pub = id_pub
        self._id_priv = id_priv
        self._peer_id = peer_id
        
        self._session_id = session_id
        
        self._ko_enhancement: Optional[KoEnhancementState] = None
        self._ko_enhanced: bool = False
        self._is_initiator = is_initiator
        
        self._paranoid_config = ParanoidConfig()
        self._last_ko_enhanced_epoch: int = 0
        self._pending_ko_reenhance: bool = False
    
    def set_paranoid_mode(self, config: ParanoidConfig) -> None:
        """Enable paranoid mode with the given configuration."""
        config.validate()
        with self._lock:
            self._paranoid_config = config
    
    def get_paranoid_config(self) -> ParanoidConfig:
        """Get the current paranoid mode configuration."""
        with self._lock:
            return self._paranoid_config
    
    def is_paranoid_mode(self) -> bool:
        """Check if paranoid mode is enabled."""
        with self._lock:
            return self._paranoid_config.enabled
    
    def needs_ko_reenhancement(self) -> bool:
        """Check if Ko re-enhancement is pending."""
        with self._lock:
            return self._pending_ko_reenhance
    
    def _get_max_messages_per_epoch(self) -> int:
        """Get the effective max messages per epoch."""
        if self._paranoid_config.enabled and self._paranoid_config.max_messages_per_epoch > 0:
            return self._paranoid_config.max_messages_per_epoch
        return DEFAULT_MAX_MESSAGES_PER_EPOCH
    
    def send(self, pt: bytes) -> Message:
        """
        Send encrypts and sends a message (Section 11).
        
        Args:
            pt: Plaintext to send
            
        Returns:
            Encrypted message
            
        Raises:
            EpochExhausted: If epoch message limit reached
        """
        with self._lock:
            # Section 14: Enforce epoch limit (configurable in paranoid mode)
            max_messages = self._get_max_messages_per_epoch()
            if self._ns >= max_messages:
                raise EpochExhausted("Epoch exhausted: rekey required")
            
            next_ck, mk = ck_to_mk(self._cks, self._ko, self._ns, 0)
            self._cks = next_ck
            
            # Section 11.1: AD must include version, epoch, message number, direction
            header = Header(
                version=VERSION,
                epoch=self._epoch,
                msg_num=self._ns,
                direction="send",
            )
            ad = header.to_json()
            
            ct = encrypt(mk, self._session_id, self._epoch, self._ns, ad, pt)
            # Note: Python doesn't guarantee secure zeroing, but clear anyway
            mk = bytes(len(mk))
            self._ns += 1
            
            return Message(
                header=base64.b64encode(ad).decode('ascii'),
                body=base64.b64encode(ct).decode('ascii'),
            )
    
    def receive(self, msg: Message) -> bytes:
        """
        Receive decrypts a received message (Section 12).
        
        Args:
            msg: Encrypted message to receive
            
        Returns:
            Decrypted plaintext
            
        Raises:
            EpochMismatch: If message epoch doesn't match session
            ReplayDetected: If message number is too low
        """
        with self._lock:
            ad = base64.b64decode(msg.header)
            header = Header.from_json(ad)
            
            # Section 16: Message numbers must be monotonically increasing
            if header.msg_num < self._nr:
                raise ReplayDetected("Message number too low")
            
            ct = base64.b64decode(msg.body)
            
            # Enforce epoch match on receive
            if header.epoch != self._epoch:
                raise EpochMismatch("Epoch mismatch")
            
            # Derive MK using message number from header (use dir=0 to match sender)
            next_ck, mk = ck_to_mk(self._ckr, self._ko, header.msg_num, 0)
            self._ckr = next_ck
            
            # Reconstruct AD with send direction for decryption (match sender's AD)
            recv_header = Header(
                version=header.version,
                epoch=header.epoch,
                msg_num=header.msg_num,
                direction="send",  # Match sender's AD
            )
            recv_ad = recv_header.to_json()
            
            pt = decrypt(mk, self._session_id, header.epoch, header.msg_num, recv_ad, ct)
            mk = bytes(len(mk))
            
            self._nr = header.msg_num + 1
            return pt
    
    def _apply_ratchet(self, ss: bytes, as_initiator: bool) -> None:
        """Internal ratchet application (Section 12.5)."""
        # The old Ko keys both derivations, so entropy that entered through Ko
        # (PSK, commit-reveal contributions) carries into the new RK and Ko.
        new_rk = ratchet_rk(self._rk, ss, self._ko)
        self._ko = derive_ko(new_rk, self._ko)
        self._rk = new_rk

        # Reinitialize chain keys
        cks, ckr = init_chain_keys(self._rk, self._ko)
        if as_initiator:
            # Ratchet initiator: CKs sends, CKr receives
            self._cks = cks
            self._ckr = ckr
        else:
            # Ratchet responder: swap keys (responder's send = initiator's receive)
            self._cks = ckr
            self._ckr = cks
        self._ns = 0
        self._nr = 0
        self._epoch += 1
        
        # Paranoid mode: Check if Ko re-enhancement is needed (Section 7.2)
        if self._paranoid_config.enabled and self._paranoid_config.ko_reenhance_interval > 0:
            epochs_since_last_enhance = self._epoch - self._last_ko_enhanced_epoch
            if epochs_since_last_enhance >= self._paranoid_config.ko_reenhance_interval:
                self._pending_ko_reenhance = True

    def _roles(self) -> Tuple[int, int]:
        """Return the role byte of this party and of its peer."""
        if self._is_initiator:
            return ROLE_INITIATOR, ROLE_RESPONDER
        return ROLE_RESPONDER, ROLE_INITIATOR

    def initiate_ratchet(self) -> RatchetMessage:
        """Initiate a hybrid PQ ratchet with Dilithium signature (Section 12.2)."""
        with self._lock:
            # Generate new Kyber key pair
            self._kem_pub, self._kem_priv = generate_kem_keypair()
            
            # Generate new X25519 key pair
            self._ecdh_pub, self._ecdh_priv = generate_x25519_keypair()
            
            # Sign both public keys, bound to this session and epoch so the
            # signed message cannot be replayed in another session or epoch
            to_sign = _ratchet_signed_data(self._session_id, self._epoch, self._kem_pub, self._ecdh_pub)

            signature = Dilithium3.sign(self._id_priv, to_sign)
            
            return RatchetMessage(
                pub_key=self._kem_pub,
                ecdh_pub=self._ecdh_pub,
                sig=signature,
                ct=None,
            )
    
    def respond_ratchet(self, msg: RatchetMessage) -> RatchetMessage:
        """Respond to initiator's hybrid ratchet message (Section 12.3)."""
        with self._lock:
            if msg.pub_key is None or msg.sig is None or msg.ecdh_pub is None:
                raise KemError("Missing public key, signature, or ECDH key in ratchet message")
            
            # Verify signature over SessionID || Epoch || KEMPub || ECDHPub
            to_verify = _ratchet_signed_data(self._session_id, self._epoch, msg.pub_key, msg.ecdh_pub)

            if not Dilithium3.verify(self._peer_id, to_verify, msg.sig):
                raise InvalidRatchetSignature("Ratchet signature verification failed")
            
            # Generate ephemeral X25519 key pair for response
            ecdh_pub, ecdh_priv = generate_x25519_keypair()
            
            # Kyber encapsulation
            ss_pq, ciphertext = Kyber768.encaps(msg.pub_key)
            
            # X25519 key agreement
            ss_ecdh = x25519_shared_secret(ecdh_priv, msg.ecdh_pub)
            
            # Derive hybrid shared secret, bound to the public values of the exchange
            ss_hybrid = derive_hybrid_shared_secret(
                ss_pq, ss_ecdh, kem_context(msg.pub_key, msg.ecdh_pub, ciphertext, ecdh_pub)
            )

            # Apply ratchet with hybrid shared secret (responder)
            self._apply_ratchet(ss_hybrid, as_initiator=False)
            
            return RatchetMessage(
                pub_key=None,
                ecdh_pub=ecdh_pub,
                sig=None,
                ct=ciphertext,
            )
    
    def finalize_ratchet(self, msg: RatchetMessage) -> None:
        """Finalize the hybrid ratchet on the initiator side (Section 12.4)."""
        with self._lock:
            if msg.ct is None or msg.ecdh_pub is None:
                raise KemError("Missing ciphertext or ECDH key in ratchet message")
            
            # Decapsulate Kyber ciphertext
            ss_pq = Kyber768.decaps(self._kem_priv, msg.ct)
            
            # X25519 key agreement with responder's ephemeral public key
            ss_ecdh = x25519_shared_secret(self._ecdh_priv, msg.ecdh_pub)
            
            # Derive hybrid shared secret, bound to the public values of the exchange
            ss_hybrid = derive_hybrid_shared_secret(
                ss_pq, ss_ecdh, kem_context(self._kem_pub, self._ecdh_pub, msg.ct, msg.ecdh_pub)
            )

            self._apply_ratchet(ss_hybrid, as_initiator=True)
    
    @property
    def epoch(self) -> int:
        """Get current epoch."""
        with self._lock:
            return self._epoch
    
    @property
    def session_id(self) -> int:
        """Get session ID."""
        return self._session_id
    
    def is_ko_enhanced(self) -> bool:
        """Check if Ko has been enhanced."""
        with self._lock:
            return self._ko_enhanced
    
    # =========================================================================
    # Ko Enhancement Protocol (Section 7.1)
    # =========================================================================
    
    def ko_start_enhancement(self) -> KoCommitMessage:
        """
        Start Ko enhancement: generate local entropy and create commit message.

        The temporary keys come from the session's own RK and Ko, so the
        handshake secret does not have to be kept after the initial keys
        are derived.

        Returns:
            Commit message to send to peer
        """
        with self._lock:
            if self._ko_enhanced:
                raise KoEnhancementError("Ko already enhanced")

            # A second start would encrypt a new commit under the same key and nonce
            if self._ko_enhancement is not None:
                raise KoEnhancementError("Ko enhancement already in progress")

            # Generate local entropy
            local_entropy = rand_bytes(32)

            # Derive one temporary key per direction
            local_role, peer_role = self._roles()
            tk = derive_ko_commit_key(self._rk, self._ko, local_role, self._epoch)
            peer_tk = derive_ko_commit_key(self._rk, self._ko, peer_role, self._epoch)

            # Create commitment
            local_commit = commit_entropy(self._session_id, local_role, self._epoch, local_entropy)

            # Encrypt commitment with our TK (nonce = 0 for commit)
            nonce = bytes(12)  # All zeros for commit
            cipher = ChaCha20_Poly1305.new(key=tk, nonce=nonce)
            cipher.update(b"ko-commit")
            commit_ct, tag = cipher.encrypt_and_digest(local_commit)
            commit_ct = commit_ct + tag

            # Store state
            self._ko_enhancement = KoEnhancementState(
                tk=tk,
                peer_tk=peer_tk,
                local_entropy=local_entropy,
                local_commit=local_commit,
            )
            
            return KoCommitMessage(commit_ct=commit_ct)
    
    def ko_process_commit(self, peer_commit_msg: KoCommitMessage) -> KoRevealMessage:
        """
        Process received commit and create reveal message.
        
        Args:
            peer_commit_msg: Commit message received from peer
            
        Returns:
            Reveal message to send to peer
        """
        with self._lock:
            if self._ko_enhancement is None:
                raise KoEnhancementError("Enhancement not started")
            
            state = self._ko_enhancement
            
            # Decrypt peer's commit with the peer's TK. A commit reflected back to
            # its sender fails here, because it was encrypted under our own TK.
            nonce = bytes(12)  # All zeros for commit
            ct = peer_commit_msg.commit_ct[:-16]
            tag = peer_commit_msg.commit_ct[-16:]
            cipher = ChaCha20_Poly1305.new(key=state.peer_tk, nonce=nonce)
            cipher.update(b"ko-commit")
            try:
                peer_commit = cipher.decrypt_and_verify(ct, tag)
            except ValueError as e:
                raise KoEnhancementError(f"Commit decryption failed: {e}")
            
            if len(peer_commit) != 32:
                raise KoEnhancementError("Invalid commit length")
            
            state.peer_commit = peer_commit
            
            # Create reveal (encrypt our entropy with our TK, nonce = 1)
            reveal_nonce = bytes(11) + bytes([1])
            cipher = ChaCha20_Poly1305.new(key=state.tk, nonce=reveal_nonce)
            cipher.update(b"ko-reveal")
            reveal_ct, tag = cipher.encrypt_and_digest(state.local_entropy)
            reveal_ct = reveal_ct + tag
            
            return KoRevealMessage(reveal_ct=reveal_ct)
    
    def ko_finalize(self, peer_reveal_msg: KoRevealMessage) -> None:
        """
        Finalize Ko enhancement with peer's reveal.
        
        Args:
            peer_reveal_msg: Reveal message received from peer
        """
        with self._lock:
            if self._ko_enhancement is None:
                raise KoEnhancementError("Enhancement not started")
            
            state = self._ko_enhancement
            
            if state.peer_commit is None:
                raise KoEnhancementError("Peer commit not received")
            
            # Decrypt peer's reveal with the peer's TK
            reveal_nonce = bytes(11) + bytes([1])
            ct = peer_reveal_msg.reveal_ct[:-16]
            tag = peer_reveal_msg.reveal_ct[-16:]
            cipher = ChaCha20_Poly1305.new(key=state.peer_tk, nonce=reveal_nonce)
            cipher.update(b"ko-reveal")
            try:
                peer_entropy = cipher.decrypt_and_verify(ct, tag)
            except ValueError as e:
                raise KoEnhancementError(f"Reveal decryption failed: {e}")
            
            if len(peer_entropy) != 32:
                raise KoEnhancementError("Invalid reveal length")
            
            # Verify commit against the peer's role
            _, peer_role = self._roles()
            if not verify_commit(self._session_id, peer_role, self._epoch, peer_entropy, state.peer_commit):
                raise KoCommitMismatch("Ko commit verification failed")
            
            # Determine initiator/responder entropy order
            if self._is_initiator:
                r_initiator = state.local_entropy
                r_responder = peer_entropy
            else:
                r_initiator = peer_entropy
                r_responder = state.local_entropy
            
            # Derive enhanced Ko
            self._ko = derive_enhanced_ko(self._ko, r_initiator, r_responder)
            
            # Clear sensitive state
            state.zero()
            self._ko_enhancement = None
            self._ko_enhanced = True
            
            # Track when Ko was last enhanced (for paranoid mode)
            self._last_ko_enhanced_epoch = self._epoch
            self._pending_ko_reenhance = False
    
    # =========================================================================
    # Paranoid Mode Ko Re-enhancement (Section 7.2)
    # =========================================================================
    
    def ko_start_reenhancement(self) -> KoCommitMessage:
        """
        Start Ko re-enhancement during paranoid mode.
        This should be called after a ratchet when needs_ko_reenhancement() returns true.
        """
        with self._lock:
            if not self._paranoid_config.enabled:
                raise KoEnhancementError("Paranoid mode not enabled")
            
            if not self._pending_ko_reenhance:
                raise KoEnhancementError("Ko re-enhancement not needed")
            
            # A second start would encrypt a new commit under the same key and nonce
            if self._ko_enhancement is not None:
                raise KoEnhancementError("Ko enhancement already in progress")

            # Generate local entropy
            local_entropy = rand_bytes(32)

            # Derive one temporary key per direction from the current RK and Ko,
            # which chain every earlier secret of the session
            local_role, peer_role = self._roles()
            tk = derive_ko_commit_key(self._rk, self._ko, local_role, self._epoch)
            peer_tk = derive_ko_commit_key(self._rk, self._ko, peer_role, self._epoch)

            # Create commitment
            local_commit = commit_entropy(self._session_id, local_role, self._epoch, local_entropy)

            # Encrypt commitment with our TK (nonce = 0 for commit)
            nonce = bytes(12)
            cipher = ChaCha20_Poly1305.new(key=tk, nonce=nonce)
            cipher.update(b"ko-reenhance-commit")
            commit_ct, tag = cipher.encrypt_and_digest(local_commit)
            commit_ct = commit_ct + tag

            # Store state
            self._ko_enhancement = KoEnhancementState(
                tk=tk,
                peer_tk=peer_tk,
                local_entropy=local_entropy,
                local_commit=local_commit,
            )
            
            return KoCommitMessage(commit_ct=commit_ct)
    
    def ko_process_reenhance_commit(self, peer_commit_msg: KoCommitMessage) -> KoRevealMessage:
        """Process received re-enhancement commit."""
        with self._lock:
            if self._ko_enhancement is None:
                raise KoEnhancementError("Re-enhancement not started")
            
            state = self._ko_enhancement
            
            # Decrypt peer's commit with the peer's TK
            nonce = bytes(12)
            ct = peer_commit_msg.commit_ct[:-16]
            tag = peer_commit_msg.commit_ct[-16:]
            cipher = ChaCha20_Poly1305.new(key=state.peer_tk, nonce=nonce)
            cipher.update(b"ko-reenhance-commit")
            try:
                peer_commit = cipher.decrypt_and_verify(ct, tag)
            except ValueError as e:
                raise KoEnhancementError(f"Commit decryption failed: {e}")
            
            if len(peer_commit) != 32:
                raise KoEnhancementError("Invalid commit length")
            
            state.peer_commit = peer_commit
            
            # Create reveal (encrypt our entropy with our TK, nonce = 1)
            reveal_nonce = bytes(11) + bytes([1])
            cipher = ChaCha20_Poly1305.new(key=state.tk, nonce=reveal_nonce)
            cipher.update(b"ko-reenhance-reveal")
            reveal_ct, tag = cipher.encrypt_and_digest(state.local_entropy)
            reveal_ct = reveal_ct + tag
            
            return KoRevealMessage(reveal_ct=reveal_ct)
    
    def ko_finalize_reenhancement(self, peer_reveal_msg: KoRevealMessage) -> None:
        """Finalize Ko re-enhancement."""
        with self._lock:
            if self._ko_enhancement is None:
                raise KoEnhancementError("Re-enhancement not started")
            
            state = self._ko_enhancement
            
            if state.peer_commit is None:
                raise KoEnhancementError("Peer commit not received")
            
            # Decrypt peer's reveal with the peer's TK
            reveal_nonce = bytes(11) + bytes([1])
            ct = peer_reveal_msg.reveal_ct[:-16]
            tag = peer_reveal_msg.reveal_ct[-16:]
            cipher = ChaCha20_Poly1305.new(key=state.peer_tk, nonce=reveal_nonce)
            cipher.update(b"ko-reenhance-reveal")
            try:
                peer_entropy = cipher.decrypt_and_verify(ct, tag)
            except ValueError as e:
                raise KoEnhancementError(f"Reveal decryption failed: {e}")
            
            if len(peer_entropy) != 32:
                raise KoEnhancementError("Invalid reveal length")
            
            # Verify commit against the peer's role
            _, peer_role = self._roles()
            if not verify_commit(self._session_id, peer_role, self._epoch, peer_entropy, state.peer_commit):
                raise KoCommitMismatch("Ko re-enhancement commit verification failed")
            
            # Determine initiator/responder entropy order
            if self._is_initiator:
                r_initiator = state.local_entropy
                r_responder = peer_entropy
            else:
                r_initiator = peer_entropy
                r_responder = state.local_entropy
            
            # Derive re-enhanced Ko
            self._ko = derive_enhanced_ko(self._ko, r_initiator, r_responder)
            
            # Clear state
            state.zero()
            self._ko_enhancement = None
            self._last_ko_enhanced_epoch = self._epoch
            self._pending_ko_reenhance = False

    # =========================================================================
    # Resumption PSK (Section 7.3)
    # =========================================================================

    def export_resumption_psk(self) -> bytes:
        """
        Export a secret for use as the PSK of a later session with the same peer.

        Both parties must call it at the same point of the session (same epoch,
        same Ko enhancement state) to obtain the same value.
        """
        with self._lock:
            return derive_resumption_psk(self._rk, self._ko)
