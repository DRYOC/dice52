package dice52

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"golang.org/x/crypto/chacha20poly1305"
)

// SetParanoidMode enables paranoid mode with the given configuration
func (s *Session) SetParanoidMode(config ParanoidConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := config.Validate(); err != nil {
		return fmt.Errorf("invalid paranoid config: %w", err)
	}

	s.paranoidConfig = config
	return nil
}

// GetParanoidConfig returns the current paranoid mode configuration
func (s *Session) GetParanoidConfig() ParanoidConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.paranoidConfig
}

// IsParanoidMode returns whether paranoid mode is enabled
func (s *Session) IsParanoidMode() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.paranoidConfig.Enabled
}

// NeedsKoReenhancement returns true if Ko re-enhancement is pending
func (s *Session) NeedsKoReenhancement() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pendingKoReenhance
}

// getMaxMessagesPerEpoch returns the configured max messages per epoch
func (s *Session) getMaxMessagesPerEpoch() uint64 {
	if s.paranoidConfig.Enabled && s.paranoidConfig.MaxMessagesPerEpoch > 0 {
		return s.paranoidConfig.MaxMessagesPerEpoch
	}
	return DefaultMaxMessagesPerEpoch
}

// Send encrypts and sends a message (Section 11)
func (s *Session) Send(pt []byte) (*Message, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Section 14: Enforce epoch limit (configurable in paranoid mode)
	maxMessages := s.getMaxMessagesPerEpoch()
	if s.Ns >= maxMessages {
		return nil, errors.New("epoch exhausted: rekey required")
	}

	// Section 7.1: no application message before the ordering key is
	// enhanced, or while a re-enhancement is due (Section 7.2.2). The
	// commit-reveal also confirms that the peer derived the same keys.
	if !s.koEnhanced || s.pendingKoReenhance {
		return nil, errors.New("ko enhancement required before sending")
	}

	// Section 9: the message key is bound to the sender's role
	dir, _ := s.roles()
	nextCK, mk := CKtoMK(s.CKs, s.Ko, s.Ns, dir)
	s.CKs = nextCK

	// Section 10.1: AD covers version, epoch, message number and direction
	header, _ := json.Marshal(Header{Version: Version, Epoch: s.Epoch, MsgNum: s.Ns})
	ct := Encrypt(mk, s.SessionID, s.Epoch, s.Ns, AssociatedData(s.Epoch, s.Ns, dir), pt)
	ZeroBytes(mk) // Zero message key after use
	s.Ns++

	return &Message{
		Header: base64.StdEncoding.EncodeToString(header),
		Body:   base64.StdEncoding.EncodeToString(ct),
	}, nil
}

// Receive decrypts a received message (Section 12)
func (s *Session) Receive(m *Message) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	header, err := base64.StdEncoding.DecodeString(m.Header)
	if err != nil {
		return nil, fmt.Errorf("invalid header encoding: %w", err)
	}

	var h Header
	if err := json.Unmarshal(header, &h); err != nil {
		return nil, fmt.Errorf("invalid header format: %w", err)
	}

	if h.Version != Version {
		return nil, errors.New("unsupported protocol version")
	}

	// Section 16: Message numbers must be monotonically increasing
	if h.MsgNum < s.Nr {
		return nil, errors.New("replay detected: message number too low")
	}

	ct, err := base64.StdEncoding.DecodeString(m.Body)
	if err != nil {
		return nil, fmt.Errorf("invalid body encoding: %w", err)
	}

	// Enforce epoch match on receive:
	if h.Epoch != s.Epoch {
		return nil, errors.New("epoch mismatch")
	}

	// Section 13: no message number at or beyond the epoch limit. This also
	// bounds the work an unauthenticated header can cause below.
	if h.MsgNum >= DefaultMaxMessagesPerEpoch {
		return nil, errors.New("epoch exhausted: message number beyond the epoch limit")
	}

	// Section 11: derive MK on a copy of the chain, stepping over the numbers
	// of lost messages. The direction is the peer's role, taken from the
	// session and not from the message. CKr and Nr are replaced only once
	// the AEAD has accepted the message.
	_, dir := s.roles()
	ck := s.CKr
	for n := s.Nr; n < h.MsgNum; n++ {
		var skipped []byte
		ck, skipped = CKtoMK(ck, s.Ko, n, dir)
		ZeroBytes(skipped) // Key of a lost message, never used
	}
	nextCK, mk := CKtoMK(ck, s.Ko, h.MsgNum, dir)

	pt, err := Decrypt(mk, s.SessionID, h.Epoch, h.MsgNum, AssociatedData(h.Epoch, h.MsgNum, dir), ct)
	ZeroBytes(mk) // Zero message key after use
	if err != nil {
		return nil, fmt.Errorf("decryption failed: %w", err)
	}

	s.CKr = nextCK
	s.Nr = h.MsgNum + 1
	return pt, nil
}

// ratchetKeys derives the keys a ratchet with shared secret ss leads to, and
// their confirmation tag, without changing the session (Section 12.5)
func (s *Session) ratchetKeys(ss []byte) (rk, ko, confirm []byte) {
	// The old Ko keys both derivations, so entropy that entered through Ko
	// (PSK, commit-reveal contributions) carries into the new RK and Ko.
	rk = RatchetRK(s.RK, ss, s.Ko)
	ko = DeriveKo(rk, s.Ko)
	return rk, ko, RatchetConfirm(rk, ko)
}

// applyRatchet moves the session to the keys of a PQ ratchet step (Section 12.5)
func (s *Session) applyRatchet(rk, ko []byte, asInitiator bool) {
	s.RK, s.Ko = rk, ko

	cks, ckr := InitChainKeys(s.RK, s.Ko)
	if asInitiator {
		// Ratchet initiator: CKs sends, CKr receives
		s.CKs = cks
		s.CKr = ckr
	} else {
		// Ratchet responder: swap keys (responder's send = initiator's receive)
		s.CKs = ckr
		s.CKr = cks
	}
	s.Ns = 0
	s.Nr = 0
	s.Epoch++
	s.ratchetPending = false // An offer made in the previous epoch is void

	// Paranoid mode: Check if Ko re-enhancement is needed (Section 7.2)
	if s.paranoidConfig.Enabled && s.paranoidConfig.KoReenhanceInterval > 0 {
		epochsSinceLastEnhance := s.Epoch - s.lastKoEnhancedEpoch
		if epochsSinceLastEnhance >= s.paranoidConfig.KoReenhanceInterval {
			s.pendingKoReenhance = true
		}
	}
}

// roles returns the role byte of this party and of its peer
func (s *Session) roles() (local, peer byte) {
	if s.isInitiator {
		return RoleInitiator, RoleResponder
	}
	return RoleResponder, RoleInitiator
}

// ratchetSignedData builds the data signed by a ratchet initiator (Section 12.2):
// "Dice52-PQ-Signature/ratchet" || SessionID || Epoch || KEMPub || ECDHPub
func ratchetSignedData(sessionID uint32, epoch uint64, kemPub, ecdhPub []byte) []byte {
	return concat([]byte(SigContextRatchet), be32(sessionID), be64(epoch), kemPub, ecdhPub)
}

// InitiateRatchet starts a hybrid PQ ratchet with ML-DSA signature (Section 12.2)
func (s *Session) InitiateRatchet() (*RatchetMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Generate new ML-KEM key pair
	pub, priv, err := mlkem768.Scheme().GenerateKeyPair()
	if err != nil {
		return nil, err
	}

	s.KEMPriv = priv.(*mlkem768.PrivateKey)
	s.KEMPub = pub.(*mlkem768.PublicKey)

	// Generate new X25519 key pair
	ecdhPub, ecdhPriv, err := GenerateX25519Keypair()
	if err != nil {
		return nil, err
	}

	s.ECDHPriv = ecdhPriv
	s.ECDHPub = ecdhPub

	// Sign both public keys, bound to this session and epoch so the
	// signed message cannot be replayed in another session or epoch
	pubBytes, _ := s.KEMPub.MarshalBinary()
	sig := sign(s.IDPriv, ratchetSignedData(s.SessionID, s.Epoch, pubBytes, ecdhPub))
	s.ratchetPending = true

	return &RatchetMessage{
		PubKey:  pubBytes,
		ECDHPub: ecdhPub,
		Sig:     sig,
	}, nil
}

// RespondRatchet is used to respond to initiator's hybrid ratchet message (Section 12.3)
func (s *Session) RespondRatchet(msg *RatchetMessage) (*RatchetMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Verify signature over SessionID || Epoch || KEMPub || ECDHPub
	if !verify(s.PeerID, ratchetSignedData(s.SessionID, s.Epoch, msg.PubKey, msg.ECDHPub), msg.Sig) {
		return nil, errors.New("ratchet signature invalid")
	}

	// Unmarshal peer's ML-KEM public key
	peerPub, err := mlkem768.Scheme().UnmarshalBinaryPublicKey(msg.PubKey)
	if err != nil {
		return nil, err
	}

	// Store peer's X25519 public key
	s.PeerECDHPub = msg.ECDHPub

	// Generate ephemeral X25519 key pair for response
	ecdhPub, ecdhPriv, err := GenerateX25519Keypair()
	if err != nil {
		return nil, err
	}

	// ML-KEM encapsulation
	ct, ssPQ, err := mlkem768.Scheme().Encapsulate(peerPub)
	if err != nil {
		return nil, err
	}

	// X25519 key agreement
	ssECDH, err := X25519SharedSecret(ecdhPriv, msg.ECDHPub)
	if err != nil {
		return nil, err
	}

	// Derive hybrid shared secret, bound to the public values of the exchange
	ssHybrid := DeriveHybridSharedSecret(ssPQ, ssECDH, KEMContext(msg.PubKey, msg.ECDHPub, ct, ecdhPub))

	// The tag over the new keys lets the initiator tell this response from
	// a forged one before it replaces its own keys
	rk, ko, confirm := s.ratchetKeys(ssHybrid)
	s.applyRatchet(rk, ko, false) // Responder
	return &RatchetMessage{CT: ct, ECDHPub: ecdhPub, Confirm: confirm}, nil
}

// FinalizeRatchet completes the hybrid ratchet on the initiator side (Section 12.4)
func (s *Session) FinalizeRatchet(msg *RatchetMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Take a response only while our own ratchet message is unanswered, so
	// that an unsolicited or replayed one cannot move the session to new keys
	if !s.ratchetPending {
		return errors.New("no ratchet in progress")
	}

	// Decapsulate ML-KEM ciphertext
	ssPQ, err := mlkem768.Scheme().Decapsulate(s.KEMPriv, msg.CT)
	if err != nil {
		return err
	}

	// X25519 key agreement with responder's ephemeral public key
	ssECDH, err := X25519SharedSecret(s.ECDHPriv, msg.ECDHPub)
	if err != nil {
		return err
	}

	// Derive hybrid shared secret, bound to the public values of the exchange
	pubBytes, err := s.KEMPub.MarshalBinary()
	if err != nil {
		return err
	}
	ssHybrid := DeriveHybridSharedSecret(ssPQ, ssECDH, KEMContext(pubBytes, s.ECDHPub, msg.CT, msg.ECDHPub))

	// Decapsulation accepts any ciphertext, so the shared secret alone proves
	// nothing. Only the peer, who holds RK and Ko, can produce the tag over
	// the new keys: check it before anything changes, and leave the ratchet
	// pending on failure so the genuine response can still arrive.
	rk, ko, confirm := s.ratchetKeys(ssHybrid)
	if !constantTimeEqual(confirm, msg.Confirm) {
		return errors.New("ratchet confirmation invalid")
	}

	s.applyRatchet(rk, ko, true) // Initiator
	return nil
}

// ============================================================================
// Ko Enhancement Protocol (Section 7.1)
// ============================================================================

// IsKoEnhanced returns whether Ko has been enhanced
func (s *Session) IsKoEnhanced() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.koEnhanced
}

// SetInitiator sets whether this session is the initiator
func (s *Session) SetInitiator(isInitiator bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.isInitiator = isInitiator
}

// KoStartEnhancement starts Ko enhancement: generate local entropy and create commit message.
// The temporary keys come from the session's own RK and Ko, so the handshake
// secret does not have to be kept after the initial keys are derived.
func (s *Session) KoStartEnhancement() (*KoCommitMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.koEnhanced {
		return nil, errors.New("ko already enhanced")
	}

	// A second start would encrypt a new commit under the same key and nonce
	if s.koEnhancement != nil {
		return nil, errors.New("ko enhancement already in progress")
	}

	// Generate local entropy
	localEntropy := RandBytes(32)

	// Derive one temporary key per direction
	localRole, peerRole := s.roles()
	tk := DeriveKoCommitKey(s.RK, s.Ko, localRole, s.Epoch)
	peerTK := DeriveKoCommitKey(s.RK, s.Ko, peerRole, s.Epoch)

	// Create commitment
	localCommit := CommitEntropy(s.SessionID, localRole, s.Epoch, localEntropy)

	// Encrypt commitment with our TK (nonce = 0 for commit)
	aead, err := chacha20poly1305.New(tk)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	nonce := make([]byte, 12) // All zeros for commit
	commitCT := aead.Seal(nil, nonce, localCommit, []byte("ko-commit"))

	// Store state
	s.koEnhancement = &KoEnhancementState{
		TK:           tk,
		PeerTK:       peerTK,
		LocalEntropy: localEntropy,
		LocalCommit:  localCommit,
	}

	return &KoCommitMessage{CommitCT: commitCT}, nil
}

// KoProcessCommit processes received commit and creates reveal message
func (s *Session) KoProcessCommit(peerCommitMsg *KoCommitMessage) (*KoRevealMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.koEnhancement == nil {
		return nil, errors.New("enhancement not started")
	}

	// Decrypt peer's commit with the peer's TK. A commit reflected back to
	// its sender fails here, because it was encrypted under our own TK.
	peerAEAD, err := chacha20poly1305.New(s.koEnhancement.PeerTK)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	nonce := make([]byte, 12) // All zeros for commit
	peerCommit, err := peerAEAD.Open(nil, nonce, peerCommitMsg.CommitCT, []byte("ko-commit"))
	if err != nil {
		return nil, fmt.Errorf("commit decryption failed: %w", err)
	}

	if len(peerCommit) != 32 {
		return nil, errors.New("invalid commit length")
	}

	s.koEnhancement.PeerCommit = peerCommit

	// Create reveal (encrypt our entropy with our TK, nonce = 1)
	aead, err := chacha20poly1305.New(s.koEnhancement.TK)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	revealNonce := make([]byte, 12)
	revealNonce[11] = 1
	revealCT := aead.Seal(nil, revealNonce, s.koEnhancement.LocalEntropy, []byte("ko-reveal"))

	return &KoRevealMessage{RevealCT: revealCT}, nil
}

// KoFinalize finalizes Ko enhancement with peer's reveal
func (s *Session) KoFinalize(peerRevealMsg *KoRevealMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.koEnhancement == nil {
		return errors.New("enhancement not started")
	}

	if s.koEnhancement.PeerCommit == nil {
		return errors.New("peer commit not received")
	}

	// Decrypt peer's reveal with the peer's TK
	aead, err := chacha20poly1305.New(s.koEnhancement.PeerTK)
	if err != nil {
		return fmt.Errorf("failed to create cipher: %w", err)
	}

	revealNonce := make([]byte, 12)
	revealNonce[11] = 1
	peerEntropy, err := aead.Open(nil, revealNonce, peerRevealMsg.RevealCT, []byte("ko-reveal"))
	if err != nil {
		return fmt.Errorf("reveal decryption failed: %w", err)
	}

	if len(peerEntropy) != 32 {
		return errors.New("invalid reveal length")
	}

	// Verify commit against the peer's role
	_, peerRole := s.roles()
	if !VerifyCommit(s.SessionID, peerRole, s.Epoch, peerEntropy, s.koEnhancement.PeerCommit) {
		return errors.New("ko commit verification failed: reveal does not match commitment")
	}

	// Determine initiator/responder entropy order
	var rInitiator, rResponder []byte
	if s.isInitiator {
		rInitiator = s.koEnhancement.LocalEntropy
		rResponder = peerEntropy
	} else {
		rInitiator = peerEntropy
		rResponder = s.koEnhancement.LocalEntropy
	}

	// Derive enhanced Ko
	s.Ko = DeriveEnhancedKo(s.Ko, rInitiator, rResponder)

	// Note: We do NOT reinitialize chain keys here.
	// Ko is used in message key derivation (CKtoMK), so updating Ko
	// is sufficient. Chain keys will continue to evolve naturally.

	// Zero and clear enhancement state
	s.koEnhancement.Zero()
	s.koEnhancement = nil
	s.koEnhanced = true

	// Track when Ko was last enhanced (for paranoid mode)
	s.lastKoEnhancedEpoch = s.Epoch
	s.pendingKoReenhance = false

	return nil
}

// ============================================================================
// Paranoid Mode Ko Re-enhancement (Section 7.2)
// ============================================================================

// KoStartReenhancement starts Ko re-enhancement during paranoid mode
// This should be called after a ratchet when NeedsKoReenhancement() returns true
func (s *Session) KoStartReenhancement() (*KoCommitMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.paranoidConfig.Enabled {
		return nil, errors.New("paranoid mode not enabled")
	}

	if !s.pendingKoReenhance {
		return nil, errors.New("ko re-enhancement not needed")
	}

	// A second start would encrypt a new commit under the same key and nonce
	if s.koEnhancement != nil {
		return nil, errors.New("ko enhancement already in progress")
	}

	// Generate local entropy
	localEntropy := RandBytes(32)

	// Derive one temporary key per direction from the current RK and Ko,
	// which chain every earlier secret of the session
	localRole, peerRole := s.roles()
	tk := DeriveKoCommitKey(s.RK, s.Ko, localRole, s.Epoch)
	peerTK := DeriveKoCommitKey(s.RK, s.Ko, peerRole, s.Epoch)

	// Create commitment
	localCommit := CommitEntropy(s.SessionID, localRole, s.Epoch, localEntropy)

	// Encrypt commitment with our TK (nonce = 0 for commit)
	aead, err := chacha20poly1305.New(tk)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	nonce := make([]byte, 12) // All zeros for commit
	commitCT := aead.Seal(nil, nonce, localCommit, []byte("ko-reenhance-commit"))

	// Store state
	s.koEnhancement = &KoEnhancementState{
		TK:           tk,
		PeerTK:       peerTK,
		LocalEntropy: localEntropy,
		LocalCommit:  localCommit,
	}

	return &KoCommitMessage{CommitCT: commitCT}, nil
}

// KoProcessReenhanceCommit processes received re-enhancement commit
func (s *Session) KoProcessReenhanceCommit(peerCommitMsg *KoCommitMessage) (*KoRevealMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.koEnhancement == nil {
		return nil, errors.New("re-enhancement not started")
	}

	// Decrypt peer's commit with the peer's TK
	peerAEAD, err := chacha20poly1305.New(s.koEnhancement.PeerTK)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	nonce := make([]byte, 12) // All zeros for commit
	peerCommit, err := peerAEAD.Open(nil, nonce, peerCommitMsg.CommitCT, []byte("ko-reenhance-commit"))
	if err != nil {
		return nil, fmt.Errorf("commit decryption failed: %w", err)
	}

	if len(peerCommit) != 32 {
		return nil, errors.New("invalid commit length")
	}

	s.koEnhancement.PeerCommit = peerCommit

	// Create reveal (encrypt our entropy with our TK, nonce = 1)
	aead, err := chacha20poly1305.New(s.koEnhancement.TK)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	revealNonce := make([]byte, 12)
	revealNonce[11] = 1
	revealCT := aead.Seal(nil, revealNonce, s.koEnhancement.LocalEntropy, []byte("ko-reenhance-reveal"))

	return &KoRevealMessage{RevealCT: revealCT}, nil
}

// KoFinalizeReenhancement finalizes Ko re-enhancement
func (s *Session) KoFinalizeReenhancement(peerRevealMsg *KoRevealMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.koEnhancement == nil {
		return errors.New("re-enhancement not started")
	}

	if s.koEnhancement.PeerCommit == nil {
		return errors.New("peer commit not received")
	}

	// Decrypt peer's reveal with the peer's TK
	aead, err := chacha20poly1305.New(s.koEnhancement.PeerTK)
	if err != nil {
		return fmt.Errorf("failed to create cipher: %w", err)
	}

	revealNonce := make([]byte, 12)
	revealNonce[11] = 1
	peerEntropy, err := aead.Open(nil, revealNonce, peerRevealMsg.RevealCT, []byte("ko-reenhance-reveal"))
	if err != nil {
		return fmt.Errorf("reveal decryption failed: %w", err)
	}

	if len(peerEntropy) != 32 {
		return errors.New("invalid reveal length")
	}

	// Verify commit against the peer's role
	_, peerRole := s.roles()
	if !VerifyCommit(s.SessionID, peerRole, s.Epoch, peerEntropy, s.koEnhancement.PeerCommit) {
		return errors.New("ko re-enhancement commit verification failed")
	}

	// Determine initiator/responder entropy order
	var rInitiator, rResponder []byte
	if s.isInitiator {
		rInitiator = s.koEnhancement.LocalEntropy
		rResponder = peerEntropy
	} else {
		rInitiator = peerEntropy
		rResponder = s.koEnhancement.LocalEntropy
	}

	// Derive re-enhanced Ko
	s.Ko = DeriveEnhancedKo(s.Ko, rInitiator, rResponder)

	// Zero and clear state
	s.koEnhancement.Zero()
	s.koEnhancement = nil
	s.lastKoEnhancedEpoch = s.Epoch
	s.pendingKoReenhance = false

	return nil
}

// ============================================================================
// Resumption PSK (Section 7.3)
// ============================================================================

// ExportResumptionPSK returns a secret for use as the PSK of a later session
// with the same peer. Both parties must call it at the same point of the
// session (same epoch, same Ko enhancement state) to obtain the same value.
func (s *Session) ExportResumptionPSK() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return DeriveResumptionPSK(s.RK, s.Ko)
}
