package dice52

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/hkdf"
)

// Key schedule rule (Section 7): the ordering key Ko is the HKDF salt of
// every derivation that follows the handshake. Secrets being ratcheted are
// the input keying material, and the info string carries public context only.

// hkdfExpand derives a key using HKDF-SHA256 with no salt (Section 3.3)
func hkdfExpand(secret, info []byte) []byte {
	return hkdfExpandWithSalt(secret, nil, info)
}

// hkdfExpandWithSalt derives a key using HKDF-SHA256 with the given salt.
// A nil salt is equivalent to a salt of 32 zero bytes (RFC 5869).
func hkdfExpandWithSalt(secret, salt, info []byte) []byte {
	h := hkdf.New(sha256.New, secret, salt, info)
	out := make([]byte, KeyLen)
	io.ReadFull(h, out)
	return out
}

// concat joins byte slices into a newly allocated slice, so that no input
// slice is ever extended in place.
func concat(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// be64 encodes a uint64 as 8 big-endian bytes
func be64(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}

// be32 encodes a uint32 as 4 big-endian bytes
func be32(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

// KEMContext hashes the public values of one hybrid encapsulation (Section 3.1):
// the recipient's ML-KEM and X25519 public keys, the ML-KEM ciphertext and the
// sender's ephemeral X25519 public key.
// KC = SHA-256("Dice52-KEM-Context" || KEMPub_r || ECDHPub_r || CT_pq || ECDHPub_e)
func KEMContext(kemPubRecipient, ecdhPubRecipient, kyberCT, ecdhPubSender []byte) []byte {
	h := sha256.New()
	h.Write([]byte(KEMContextInfo))
	h.Write(kemPubRecipient)
	h.Write(ecdhPubRecipient)
	h.Write(kyberCT)
	h.Write(ecdhPubSender)
	return h.Sum(nil)
}

// DeriveHybridSharedSecret combines ML-KEM and X25519 shared secrets and binds
// them to the public values of the exchange (Section 3.1)
// SS_hybrid = HKDF(SS_pq || SS_ecdh, "Dice52-Hybrid-SS" || KC)
func DeriveHybridSharedSecret(ssPQ, ssECDH, kemContext []byte) []byte {
	return hkdfExpand(concat(ssPQ, ssECDH), concat([]byte(HybridSSInfo), kemContext))
}

// TranscriptHash hashes both identities and every handshake value (Section 6.4)
// TH = SHA-256("Dice52-Transcript" || IK_i || IK_r || KEMPub_r || ECDHPub_r || CT_pq || ECDHPub_i)
func TranscriptHash(idPubInitiator, idPubResponder, kemPubResponder, ecdhPubResponder, kyberCT, ecdhPubInitiator []byte) []byte {
	h := sha256.New()
	h.Write([]byte(TranscriptInfo))
	h.Write(idPubInitiator)
	h.Write(idPubResponder)
	h.Write(kemPubResponder)
	h.Write(ecdhPubResponder)
	h.Write(kyberCT)
	h.Write(ecdhPubInitiator)
	return h.Sum(nil)
}

// DeriveHandshakeSecret binds the hybrid shared secret to the handshake
// transcript, and so to both identities (Section 6.4)
// SS₀ = HKDF(SS_hybrid, "Dice52-Handshake-SS" || TH)
func DeriveHandshakeSecret(ssHybrid, transcriptHash []byte) []byte {
	return hkdfExpand(ssHybrid, concat([]byte(HandshakeSSInfo), transcriptHash))
}

// DeriveKo derives the ordering key for a new root key (Section 7, 12.5)
// Ko = HKDF(IKM = RK, salt = Ko_prev, "Dice52-Ko")
// At the handshake Ko_prev is the pre-shared key, or absent.
func DeriveKo(rk, prevKo []byte) []byte {
	return hkdfExpandWithSalt(rk, prevKo, []byte(KoInfo))
}

// DeriveInitialKeys derives RK and Ko from the handshake secret (Section 7).
// psk is an optional 32-byte pre-shared key that seeds Ko; pass nil for none.
// With a PSK, Ko and every key derived under it stay secret even if the
// hybrid KEM is broken.
func DeriveInitialKeys(ss, psk []byte) (rk, ko []byte, err error) {
	if len(psk) != 0 && len(psk) != PSKLen {
		return nil, nil, errors.New("psk must be exactly 32 bytes")
	}
	rk = hkdfExpand(ss, []byte(RKInfo))
	ko = DeriveKo(rk, psk)
	return rk, ko, nil
}

// InitChainKeys initializes CKs and CKr from RK and Ko (Section 8)
func InitChainKeys(rk, ko []byte) (cks, ckr []byte) {
	// CKs = HKDF(IKM = RK, salt = Ko, "Dice52-CKs")
	cks = hkdfExpandWithSalt(rk, ko, []byte(CKsInfo))
	// CKr = HKDF(IKM = RK, salt = Ko, "Dice52-CKr")
	ckr = hkdfExpandWithSalt(rk, ko, []byte(CKrInfo))
	return
}

// RatchetRK performs the root key step of a PQ ratchet (Section 12.5)
// RK = HKDF(IKM = RK || SSᵣ, salt = Ko, "Dice52-RK-Ratchet")
func RatchetRK(oldRK, ss, ko []byte) (newRK []byte) {
	return hkdfExpandWithSalt(concat(oldRK, ss), ko, []byte(RKRatchetInfo))
}

// RatchetConfirm derives the tag that proves the responder of a ratchet holds
// the new keys (Section 12.5). The initiator checks it before it replaces its
// own keys, so a response from anyone else changes nothing.
// Confirm = HKDF(IKM = RK', salt = Ko', "Dice52-Ratchet-Confirm")
func RatchetConfirm(newRK, newKo []byte) []byte {
	return hkdfExpandWithSalt(newRK, newKo, []byte(RatchetConfirmInfo))
}

// AssociatedData encodes the AEAD associated data of a message (Section 10.1):
// Version || Epoch || MessageNumber || dir
// dir is the role byte of the sender. A receiver passes its peer's role and
// never takes it from the message.
func AssociatedData(epoch, n uint64, dir byte) []byte {
	return concat([]byte{Version}, be64(epoch), be64(n), []byte{dir})
}

// CKtoMK derives the next chain key and a direction-bound message key (Section 9).
// dir is the role byte of the sender.
// CK_next || MK = HKDF(IKM = CK, salt = Ko, "Dice52-MK" || dir || n)
func CKtoMK(ck, ko []byte, n uint64, dir byte) (nextCK, mk []byte) {
	info := concat([]byte(MKInfo), []byte{dir}, be64(n))

	h := hkdf.New(sha256.New, ck, ko, info)
	out := make([]byte, 64)
	io.ReadFull(h, out)

	return out[:32], out[32:]
}

// ============================================================================
// Ko Enhancement Functions (Section 7.1)
// ============================================================================

// DeriveKoCommitKey derives the temporary key one role uses to encrypt its
// commit and reveal messages (Section 7.1.2). Each role has its own key, so
// the two parties never encrypt under the same key and nonce.
// TK_role = HKDF(IKM = RK, salt = Ko, "Dice52-Ko-CommitKey" || role || epoch)
func DeriveKoCommitKey(rk, ko []byte, role byte, epoch uint64) []byte {
	info := concat([]byte(KoCommitKeyInfo), []byte{role}, be64(epoch))
	return hkdfExpandWithSalt(rk, ko, info)
}

// CommitEntropy creates a commitment to entropy, bound to the sender's role,
// the session and the epoch (Section 7.1.2)
// Commit = SHA-256("Dice52-Ko-Commit" || role || SessionID || epoch || R)
func CommitEntropy(sessionID uint32, role byte, epoch uint64, entropy []byte) []byte {
	h := sha256.New()
	h.Write([]byte(KoCommitPrefix))
	h.Write([]byte{role})
	h.Write(be32(sessionID))
	h.Write(be64(epoch))
	h.Write(entropy)
	return h.Sum(nil)
}

// VerifyCommit verifies an entropy commitment (Section 7.1.3)
func VerifyCommit(sessionID uint32, role byte, epoch uint64, entropy, commit []byte) bool {
	expected := CommitEntropy(sessionID, role, epoch, entropy)
	return constantTimeEqual(expected, commit)
}

// constantTimeEqual performs constant-time comparison
func constantTimeEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var result byte
	for i := range a {
		result |= a[i] ^ b[i]
	}
	return result == 0
}

// DeriveEnhancedKo mixes the entropy contributed by both parties into Ko (Section 7.1.4)
// Ko = HKDF(IKM = R_initiator || R_responder, salt = Ko, "Dice52-Ko-Enhanced")
func DeriveEnhancedKo(ko, rInitiator, rResponder []byte) []byte {
	return hkdfExpandWithSalt(concat(rInitiator, rResponder), ko, []byte(KoEnhancedInfo))
}

// DeriveResumptionPSK exports a secret for use as the PSK of a later session
// between the same two parties (Section 7.3)
// PSK_next = HKDF(IKM = RK, salt = Ko, "Dice52-Resumption-PSK")
func DeriveResumptionPSK(rk, ko []byte) []byte {
	return hkdfExpandWithSalt(rk, ko, []byte(ResumptionPSKInfo))
}
