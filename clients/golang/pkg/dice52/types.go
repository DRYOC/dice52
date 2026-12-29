package dice52

import (
	"crypto/ed25519"
	"errors"
	"sync"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	Version = 3

	// Protocol-specified info strings (Section 7, 8, 9)
	RKInfo  = "Dice52-RK"
	KoInfo  = "Dice52-Ko"
	CKsInfo = "Dice52-CKs"
	CKrInfo = "Dice52-CKr"
	MKInfo  = "Dice52-MK"

	// Ratchet info (Section 12)
	RKRatchetInfo      = "Dice52-RK-Ratchet"
	RatchetConfirmInfo = "Dice52-Ratchet-Confirm"

	// Hybrid KEM info strings (Section 3.1, 3.4)
	HybridSSInfo   = "Dice52-Hybrid-SS"
	KEMContextInfo = "Dice52-KEM-Context"

	// Handshake transcript binding (Section 6.4)
	TranscriptInfo  = "Dice52-Transcript"
	HandshakeSSInfo = "Dice52-Handshake-SS"

	// Ko enhancement info strings (Section 7.1)
	KoCommitPrefix  = "Dice52-Ko-Commit"
	KoCommitKeyInfo = "Dice52-Ko-CommitKey"
	KoEnhancedInfo  = "Dice52-Ko-Enhanced"

	// Resumption PSK export (Section 7.3)
	ResumptionPSKInfo = "Dice52-Resumption-PSK"

	// Signature context (Section 4). Every signature uses the context
	// followed by a purpose label, so a signature made for one purpose
	// is never valid for another.
	SigContext          = "Dice52-PQ-Signature"
	SigContextPrekey    = SigContext + "/prekey"
	SigContextHandshake = SigContext + "/handshake"
	SigContextRatchet   = SigContext + "/ratchet"

	// Role bytes: who a party was in the handshake. They separate the two
	// directions of the Ko commit-reveal exchange (Section 7.1) and of the
	// application messages (Section 9).
	RoleInitiator byte = 0x01
	RoleResponder byte = 0x02

	// Sizes of the hybrid identity key and signature (Section 3.2)
	IdentityPublicKeySize = mldsa65.PublicKeySize + ed25519.PublicKeySize
	SignatureSize         = mldsa65.SignatureSize + ed25519.SignatureSize

	KeyLen = 32

	// PSKLen is the required length of a pre-shared key (Section 7)
	PSKLen = 32

	// X25519 key sizes
	X25519PublicKeySize  = 32
	X25519PrivateKeySize = 32

	// Section 14: Default maximum messages per epoch
	DefaultMaxMessagesPerEpoch = 33
)

// ParanoidConfig configures paranoid mode settings (Section 7.2)
type ParanoidConfig struct {
	// Enabled activates paranoid mode
	Enabled bool
	// KoReenhanceInterval specifies how often to re-run Ko commit-reveal (in epochs)
	// Value of 0 means never re-enhance after initial enhancement
	KoReenhanceInterval uint64
	// MaxMessagesPerEpoch overrides the default 33 messages per epoch
	// Must be >= 1 and <= 33
	MaxMessagesPerEpoch uint64
}

// DefaultParanoidConfig returns a sensible default paranoid configuration
func DefaultParanoidConfig() ParanoidConfig {
	return ParanoidConfig{
		Enabled:             true,
		KoReenhanceInterval: 10, // Re-enhance Ko every 10 epochs
		MaxMessagesPerEpoch: 16, // Reduced from 33 to 16
	}
}

// Validate checks if the paranoid config is valid
func (c ParanoidConfig) Validate() error {
	if c.MaxMessagesPerEpoch < 1 {
		return errors.New("MaxMessagesPerEpoch must be >= 1")
	}
	if c.MaxMessagesPerEpoch > 33 {
		return errors.New("MaxMessagesPerEpoch must be <= 33")
	}
	return nil
}

// Session holds the state for a Dice52 PQ ratchet session
type Session struct {
	mu sync.Mutex

	// Root & chains
	RK  []byte
	CKs []byte
	CKr []byte
	Ko  []byte

	Ns    uint64
	Nr    uint64
	Epoch uint64 // Section 5: Rekey epoch counter

	// PQ ratchet keys (ML-KEM)
	KEMPriv *mlkem768.PrivateKey
	KEMPub  *mlkem768.PublicKey

	// X25519 keys for hybrid KEM (Section 3.1)
	ECDHPriv []byte // X25519 private key (32 bytes)
	ECDHPub  []byte // X25519 public key (32 bytes)

	// Peer's X25519 public key
	PeerECDHPub []byte

	// 🔐 Identity keys (hybrid: ML-DSA + Ed25519)
	IDPriv *IdentityPrivateKey
	IDPub  *IdentityPublicKey
	PeerID *IdentityPublicKey

	SessionID uint32

	// Ko enhancement state (Section 7.1)
	koEnhancement *KoEnhancementState
	koEnhanced    bool
	isInitiator   bool

	// A ratchet message was sent and its response is awaited (Section 12.4)
	ratchetPending bool

	// Paranoid mode (Section 7.2)
	paranoidConfig      ParanoidConfig
	lastKoEnhancedEpoch uint64 // Epoch when Ko was last enhanced
	pendingKoReenhance  bool   // Flag indicating Ko re-enhancement is needed
}

// KoEnhancementState holds state during Ko enhancement protocol
type KoEnhancementState struct {
	TK           []byte // Temporary key for the commit/reveal messages we send
	PeerTK       []byte // Temporary key for the commit/reveal messages we receive
	LocalEntropy []byte // Our local entropy
	LocalCommit  []byte // Our commitment
	PeerCommit   []byte // Peer's commitment (set after receiving)
	PeerEntropy  []byte // Peer's entropy (set after reveal)
}

// Zero securely clears all sensitive data in the Ko enhancement state
func (s *KoEnhancementState) Zero() {
	if s == nil {
		return
	}
	for i := range s.TK {
		s.TK[i] = 0
	}
	for i := range s.PeerTK {
		s.PeerTK[i] = 0
	}
	for i := range s.LocalEntropy {
		s.LocalEntropy[i] = 0
	}
	for i := range s.LocalCommit {
		s.LocalCommit[i] = 0
	}
	for i := range s.PeerCommit {
		s.PeerCommit[i] = 0
	}
	for i := range s.PeerEntropy {
		s.PeerEntropy[i] = 0
	}
}

// KoCommitMessage is used for Ko enhancement commit phase (Section 7.1.2)
type KoCommitMessage struct {
	CommitCT []byte // Encrypted SHA-256 commitment
}

// KoRevealMessage is used for Ko enhancement reveal phase (Section 7.1.3)
type KoRevealMessage struct {
	RevealCT []byte // Encrypted local entropy
}

// HandshakeMessage is used to send and receive the handshake messages (Section 6.2)
// Now includes X25519 public key for hybrid KEM
type HandshakeMessage struct {
	KyberCT []byte // Post-quantum ciphertext
	ECDHPub []byte // X25519 ephemeral public key (32 bytes)
	Sig     []byte // Signature over the handshake transcript hash (Section 6.4)
}

// Message represents an encrypted message with header and body
type Message struct {
	Header string
	Body   string
}

// RatchetMessage is used for hybrid PQ ratchet key exchange (Section 12)
type RatchetMessage struct {
	PubKey  []byte // ML-KEM public key (for initiator)
	ECDHPub []byte // X25519 public key (32 bytes)
	Sig     []byte // Signature over SessionID || Epoch || PubKey || ECDHPub
	CT      []byte // ML-KEM ciphertext (for responder)
	Confirm []byte // Key confirmation tag over the new keys (for responder)
}

// Header carries the public fields of a message. The associated data is
// built from them and from the sender's role (Section 10.1).
type Header struct {
	Version uint8  `json:"v"`
	Epoch   uint64 `json:"e"`
	MsgNum  uint64 `json:"n"`
}

// IdentityPublicKey is a party's long-term hybrid verification key (Section 4)
type IdentityPublicKey struct {
	MLDSA   *mldsa65.PublicKey
	Ed25519 ed25519.PublicKey
}

// IdentityPrivateKey is a party's long-term hybrid signing key (Section 4)
type IdentityPrivateKey struct {
	MLDSA   *mldsa65.PrivateKey
	Ed25519 ed25519.PrivateKey
}

// Bytes returns the encoding that is hashed into the handshake transcript:
// IK = MLDSA_pub || Ed25519_pub (Section 3.2)
func (k *IdentityPublicKey) Bytes() []byte {
	return concat(k.MLDSA.Bytes(), k.Ed25519)
}

// ParseIdentityPublicKey decodes an identity public key from the encoding
// Bytes returns
func ParseIdentityPublicKey(ik []byte) (*IdentityPublicKey, error) {
	if len(ik) != IdentityPublicKeySize {
		return nil, errors.New("invalid identity public key length")
	}
	var mldsa mldsa65.PublicKey
	if err := mldsa.UnmarshalBinary(ik[:mldsa65.PublicKeySize]); err != nil {
		return nil, err
	}
	return &IdentityPublicKey{MLDSA: &mldsa, Ed25519: concat(ik[mldsa65.PublicKeySize:])}, nil
}
