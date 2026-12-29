"""Session management for Dice52 protocol."""

import base64
import hmac
import threading
from typing import Optional, Tuple

from kyber_py.ml_kem import ML_KEM_768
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
    IdentityPublicKey,
    IdentityPrivateKey,
    KoCommitMessage,
    KoRevealMessage,
    KoEnhancementState,
)
from .crypto import encrypt, decrypt, rand_bytes, zero_bytes
from .kdf import (
    ck_to_mk,
    init_chain_keys,
    ratchet_rk,
    ratchet_confirm,
    associated_data,
    derive_ko,
    derive_ko_commit_key,
    commit_entropy,
    verify_commit,
    derive_enhanced_ko,
    derive_hybrid_shared_secret,
    kem_context,
    derive_resumption_psk,
)
from .handshake import (
    generate_kem_keypair,
    generate_x25519_keypair,
    x25519_shared_secret,
    sign,
    verify,
)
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
        id_pub: IdentityPublicKey,
        id_priv: IdentityPrivateKey,
        peer_id: IdentityPublicKey,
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

        # A ratchet message was sent and its response is awaited (Section 12.4)
        self._ratchet_pending: bool = False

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
            KoEnhancementError: If Ko enhancement has not completed
        """
        with self._lock:
            # Section 14: Enforce epoch limit (configurable in paranoid mode)
            max_messages = self._get_max_messages_per_epoch()
            if self._ns >= max_messages:
                raise EpochExhausted("Epoch exhausted: rekey required")

            # Section 7.1: no application message before the ordering key is
            # enhanced, or while a re-enhancement is due (Section 7.2.2). The
            # commit-reveal also confirms that the peer derived the same keys.
            if not self._ko_enhanced or self._pending_ko_reenhance:
                raise KoEnhancementError("Ko enhancement required before sending")

            # Section 9: the message key is bound to the sender's role
            dir_byte, _ = self._roles()
            next_ck, mk = ck_to_mk(self._cks, self._ko, self._ns, dir_byte)
            self._cks = next_ck

            # Section 10.1: AD covers version, epoch, message number and direction
            header = Header(
                version=VERSION,
                epoch=self._epoch,
                msg_num=self._ns,
            )
            ad = associated_data(self._epoch, self._ns, dir_byte)

            ct = encrypt(mk, self._session_id, self._epoch, self._ns, ad, pt)
            # Note: Python doesn't guarantee secure zeroing, but clear anyway
            mk = bytes(len(mk))
            self._ns += 1

            return Message(
                header=base64.b64encode(header.to_json()).decode('ascii'),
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
            header = Header.from_json(base64.b64decode(msg.header))

            if header.version != VERSION:
                raise Dice52Error("Unsupported protocol version")

            # Section 16: Message numbers must be monotonically increasing
            if header.msg_num < self._nr:
                raise ReplayDetected("Message number too low")
            
            ct = base64.b64decode(msg.body)
            
            # Enforce epoch match on receive
            if header.epoch != self._epoch:
                raise EpochMismatch("Epoch mismatch")
            
            # Section 13: no message number at or beyond the epoch limit. This also
            # bounds the work an unauthenticated header can cause below.
            if header.msg_num >= DEFAULT_MAX_MESSAGES_PER_EPOCH:
                raise EpochExhausted("Message number beyond the epoch limit")

            # Section 11: derive MK on a copy of the chain, stepping over the numbers
            # of lost messages. The direction is the peer's role, taken from the
            # session and not from the message. CKr and Nr are replaced only once
            # the AEAD has accepted the message.
            _, dir_byte = self._roles()
            ck = self._ckr
            for n in range(self._nr, header.msg_num):
                ck, _ = ck_to_mk(ck, self._ko, n, dir_byte)
            next_ck, mk = ck_to_mk(ck, self._ko, header.msg_num, dir_byte)

            ad = associated_data(header.epoch, header.msg_num, dir_byte)

            pt = decrypt(mk, self._session_id, header.epoch, header.msg_num, ad, ct)
            mk = bytes(len(mk))

            self._ckr = next_ck
            self._nr = header.msg_num + 1
            return pt

    def _ratchet_keys(self, ss: bytes) -> Tuple[bytes, bytes, bytes]:
        """
        Derive the keys a ratchet with shared secret ss leads to, and their
        confirmation tag, without changing the session (Section 12.5).
        """
        # The old Ko keys both derivations, so entropy that entered through Ko
        # (PSK, commit-reveal contributions) carries into the new RK and Ko.
        rk = ratchet_rk(self._rk, ss, self._ko)
        ko = derive_ko(rk, self._ko)
        return rk, ko, ratchet_confirm(rk, ko)

    def _apply_ratchet(self, rk: bytes, ko: bytes, as_initiator: bool) -> None:
        """Move the session to the keys of a PQ ratchet step (Section 12.5)."""
        self._rk = rk
        self._ko = ko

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
        self._ratchet_pending = False  # An offer made in the previous epoch is void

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
        """Initiate a hybrid PQ ratchet, signed with the identity key (Section 12.2)."""
        with self._lock:
            # Generate new ML-KEM key pair
            self._kem_pub, self._kem_priv = generate_kem_keypair()
            
            # Generate new X25519 key pair
            self._ecdh_pub, self._ecdh_priv = generate_x25519_keypair()
            
            # Sign both public keys, bound to this session and epoch so the
            # signed message cannot be replayed in another session or epoch
            to_sign = _ratchet_signed_data(self._session_id, self._epoch, self._kem_pub, self._ecdh_pub)

            signature = sign(self._id_priv, to_sign)
            self._ratchet_pending = True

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

            if not verify(self._peer_id, to_verify, msg.sig):
                raise InvalidRatchetSignature("Ratchet signature verification failed")
            
            # Generate ephemeral X25519 key pair for response
            ecdh_pub, ecdh_priv = generate_x25519_keypair()
            
            # ML-KEM encapsulation
            ss_pq, ciphertext = ML_KEM_768.encaps(msg.pub_key)
            
            # X25519 key agreement
            ss_ecdh = x25519_shared_secret(ecdh_priv, msg.ecdh_pub)
            
            # Derive hybrid shared secret, bound to the public values of the exchange
            ss_hybrid = derive_hybrid_shared_secret(
                ss_pq, ss_ecdh, kem_context(msg.pub_key, msg.ecdh_pub, ciphertext, ecdh_pub)
            )

            # The tag over the new keys lets the initiator tell this response from
            # a forged one before it replaces its own keys
            rk, ko, confirm = self._ratchet_keys(ss_hybrid)
            self._apply_ratchet(rk, ko, as_initiator=False)

            return RatchetMessage(
                pub_key=None,
                ecdh_pub=ecdh_pub,
                sig=None,
                ct=ciphertext,
                confirm=confirm,
            )

    def finalize_ratchet(self, msg: RatchetMessage) -> None:
        """Finalize the hybrid ratchet on the initiator side (Section 12.4)."""
        with self._lock:
            # Take a response only while our own ratchet message is unanswered, so
            # that an unsolicited or replayed one cannot move the session to new keys
            if not self._ratchet_pending:
                raise KemError("No ratchet in progress")

            if msg.ct is None or msg.ecdh_pub is None:
                raise KemError("Missing ciphertext or ECDH key in ratchet message")
            
            # Decapsulate ML-KEM ciphertext
            ss_pq = ML_KEM_768.decaps(self._kem_priv, msg.ct)
            
            # X25519 key agreement with responder's ephemeral public key
            ss_ecdh = x25519_shared_secret(self._ecdh_priv, msg.ecdh_pub)
            
            # Derive hybrid shared secret, bound to the public values of the exchange
            ss_hybrid = derive_hybrid_shared_secret(
                ss_pq, ss_ecdh, kem_context(self._kem_pub, self._ecdh_pub, msg.ct, msg.ecdh_pub)
            )

            # Decapsulation accepts any ciphertext, so the shared secret alone proves
            # nothing. Only the peer, who holds RK and Ko, can produce the tag over
            # the new keys: check it before anything changes, and leave the ratchet
            # pending on failure so the genuine response can still arrive.
            rk, ko, confirm = self._ratchet_keys(ss_hybrid)
            if msg.confirm is None or not hmac.compare_digest(confirm, msg.confirm):
                raise KemError("Ratchet confirmation invalid")

            self._apply_ratchet(rk, ko, as_initiator=True)
    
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
