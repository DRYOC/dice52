package dice52

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"

	"github.com/cloudflare/circl/dh/x25519"
	"github.com/cloudflare/circl/kem/kyber/kyber768"
	"github.com/cloudflare/circl/sign/dilithium/mode3"
)

// GenerateX25519Keypair generates a new X25519 key pair
func GenerateX25519Keypair() (pub, priv []byte, err error) {
	var privKey x25519.Key
	var pubKey x25519.Key

	if _, err := rand.Read(privKey[:]); err != nil {
		return nil, nil, err
	}

	x25519.KeyGen(&pubKey, &privKey)

	return pubKey[:], privKey[:], nil
}

// X25519SharedSecret computes the X25519 shared secret
func X25519SharedSecret(ourPriv, peerPub []byte) ([]byte, error) {
	if len(ourPriv) != 32 || len(peerPub) != 32 {
		return nil, errors.New("invalid X25519 key length")
	}

	var priv, pub, ss x25519.Key
	copy(priv[:], ourPriv)
	copy(pub[:], peerPub)

	if !x25519.Shared(&ss, &priv, &pub) {
		return nil, errors.New("X25519 shared secret computation failed")
	}

	return ss[:], nil
}

// GenerateIdentity generates a hybrid identity key pair: one Dilithium key
// and one Ed25519 key (Section 4)
func GenerateIdentity() (*IdentityPublicKey, *IdentityPrivateKey, error) {
	mldsaPub, mldsaPriv, err := mode3.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return &IdentityPublicKey{MLDSA: mldsaPub, Ed25519: edPub},
		&IdentityPrivateKey{MLDSA: mldsaPriv, Ed25519: edPriv}, nil
}

// sign signs data with both keys of a hybrid identity (Section 3.2):
// Sig = Sig_mldsa || Sig_ed25519
func sign(idPriv *IdentityPrivateKey, data []byte) []byte {
	sig := make([]byte, mode3.SignatureSize, SignatureSize)
	mode3.SignTo(idPriv.MLDSA, data, sig)
	return append(sig, ed25519.Sign(idPriv.Ed25519, data)...)
}

// verify accepts a hybrid signature only if both of its halves verify, so a
// forger has to break Dilithium and Ed25519 (Section 3.2)
func verify(idPub *IdentityPublicKey, data, sig []byte) bool {
	if len(sig) != SignatureSize || len(idPub.Ed25519) != ed25519.PublicKeySize {
		return false
	}
	return mode3.Verify(idPub.MLDSA, data, sig[:mode3.SignatureSize]) &&
		ed25519.Verify(idPub.Ed25519, data, sig[mode3.SignatureSize:])
}

// SignPrekeys signs the responder's Kyber and X25519 public keys with its
// identity key (Section 4.1). The initiator verifies this signature before it
// encapsulates, so it never sends a secret to keys the responder does not own.
// Signed data: "Dice52-PQ-Signature/prekey" || KEMPub || ECDHPub
func SignPrekeys(idPriv *IdentityPrivateKey, kemPub *kyber768.PublicKey, ecdhPub []byte) ([]byte, error) {
	kemPubBytes, err := kemPub.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return sign(idPriv, concat([]byte(SigContextPrekey), kemPubBytes, ecdhPub)), nil
}

// VerifyPrekeys verifies the responder's signature over its prekeys (Section 4.1)
func VerifyPrekeys(idPub *IdentityPublicKey, kemPub *kyber768.PublicKey, ecdhPub, sig []byte) bool {
	kemPubBytes, err := kemPub.MarshalBinary()
	if err != nil {
		return false
	}
	return verify(idPub, concat([]byte(SigContextPrekey), kemPubBytes, ecdhPub), sig)
}

// InitiatorHandshake is used to send the handshake message to the peer using hybrid KEM (Section 6.2).
// prekeySig is the responder's signature over peerKEM and peerECDH, and peerID is
// the responder's identity key. idPriv and idPub are the initiator's identity key pair.
// Returns the handshake message, the handshake secret SS₀, and our X25519 private key for session storage
func InitiatorHandshake(peerKEM *kyber768.PublicKey, peerECDH, prekeySig []byte, peerID *IdentityPublicKey, idPriv *IdentityPrivateKey, idPub *IdentityPublicKey) (*HandshakeMessage, []byte, []byte, error) {
	// Step 1: Verify the responder's prekey signature
	if !VerifyPrekeys(peerID, peerKEM, peerECDH, prekeySig) {
		return nil, nil, nil, errors.New("prekey signature invalid")
	}

	peerKEMBytes, err := peerKEM.MarshalBinary()
	if err != nil {
		return nil, nil, nil, err
	}

	// Step 2: Generate ephemeral X25519 key pair
	ecdhPub, ecdhPriv, err := GenerateX25519Keypair()
	if err != nil {
		return nil, nil, nil, err
	}

	// Step 3: Kyber encapsulation
	ct, ssPQ, err := kyber768.Scheme().Encapsulate(peerKEM)
	if err != nil {
		return nil, nil, nil, err
	}

	// Step 4: X25519 key agreement
	ssECDH, err := X25519SharedSecret(ecdhPriv, peerECDH)
	if err != nil {
		return nil, nil, nil, err
	}

	// Step 5: Derive hybrid shared secret, bound to the public values of the exchange
	ssHybrid := DeriveHybridSharedSecret(ssPQ, ssECDH, KEMContext(peerKEMBytes, peerECDH, ct, ecdhPub))

	// Step 6: Sign the transcript hash, which covers both identities,
	// the responder's prekeys and both handshake values
	th := TranscriptHash(idPub.Bytes(), peerID.Bytes(), peerKEMBytes, peerECDH, ct, ecdhPub)
	sig := sign(idPriv, concat([]byte(SigContextHandshake), th))

	// Step 7: Bind the shared secret to the transcript
	ss := DeriveHandshakeSecret(ssHybrid, th)

	return &HandshakeMessage{KyberCT: ct, ECDHPub: ecdhPub, Sig: sig}, ss, ecdhPriv, nil
}

// ResponderHandshake is used to receive the handshake message from the peer using hybrid KEM (Section 6.3).
// kemPub and ecdhPub are the responder's own prekeys, peerID is the initiator's
// identity key and idPub is the responder's own identity key.
// Returns the handshake secret SS₀
func ResponderHandshake(msg *HandshakeMessage, kemPriv *kyber768.PrivateKey, kemPub *kyber768.PublicKey, ecdhPriv, ecdhPub []byte, peerID *IdentityPublicKey, idPub *IdentityPublicKey) ([]byte, error) {
	kemPubBytes, err := kemPub.MarshalBinary()
	if err != nil {
		return nil, err
	}

	// Step 1: Verify signature over the transcript hash
	th := TranscriptHash(peerID.Bytes(), idPub.Bytes(), kemPubBytes, ecdhPub, msg.KyberCT, msg.ECDHPub)
	if !verify(peerID, concat([]byte(SigContextHandshake), th), msg.Sig) {
		return nil, errors.New("handshake signature invalid")
	}

	// Step 2: Decapsulate Kyber ciphertext
	ssPQ, err := kyber768.Scheme().Decapsulate(kemPriv, msg.KyberCT)
	if err != nil {
		return nil, err
	}

	// Step 3: X25519 key agreement
	ssECDH, err := X25519SharedSecret(ecdhPriv, msg.ECDHPub)
	if err != nil {
		return nil, err
	}

	// Step 4: Derive hybrid shared secret, then bind it to the transcript
	ssHybrid := DeriveHybridSharedSecret(ssPQ, ssECDH, KEMContext(kemPubBytes, ecdhPub, msg.KyberCT, msg.ECDHPub))

	return DeriveHandshakeSecret(ssHybrid, th), nil
}

// HybridEncapsulateResult holds the result of hybrid encapsulation
type HybridEncapsulateResult struct {
	SSHybrid []byte // Combined hybrid shared secret
	KyberCT  []byte // Kyber ciphertext
	ECDHPub  []byte // Our X25519 public key
	ECDHPriv []byte // Our X25519 private key (for session storage)
}

// InitiatorHybridEncapsulate: Alice encapsulates to Bob's public keys using hybrid KEM.
// This is the unauthenticated hybrid KEM on its own: it binds neither identity.
// Use InitiatorHandshake to establish a session.
// Returns the hybrid shared secret, Kyber CT, and X25519 public key
func InitiatorHybridEncapsulate(peerKEM *kyber768.PublicKey, peerECDH []byte) (*HybridEncapsulateResult, error) {
	peerKEMBytes, err := peerKEM.MarshalBinary()
	if err != nil {
		return nil, err
	}

	// Generate ephemeral X25519 key pair
	ecdhPub, ecdhPriv, err := GenerateX25519Keypair()
	if err != nil {
		return nil, err
	}

	// Kyber encapsulation
	ct, ssPQ, err := kyber768.Scheme().Encapsulate(peerKEM)
	if err != nil {
		return nil, err
	}

	// X25519 key agreement
	ssECDH, err := X25519SharedSecret(ecdhPriv, peerECDH)
	if err != nil {
		return nil, err
	}

	// Derive hybrid shared secret
	ssHybrid := DeriveHybridSharedSecret(ssPQ, ssECDH, KEMContext(peerKEMBytes, peerECDH, ct, ecdhPub))

	return &HybridEncapsulateResult{
		SSHybrid: ssHybrid,
		KyberCT:  ct,
		ECDHPub:  ecdhPub,
		ECDHPriv: ecdhPriv,
	}, nil
}

// ResponderHybridDecapsulate: Bob decapsulates using his private keys (hybrid KEM).
// kemPub and ecdhPub are Bob's own public keys, which the shared secret is bound to.
// Returns the hybrid shared secret
func ResponderHybridDecapsulate(kemPriv *kyber768.PrivateKey, kemPub *kyber768.PublicKey, ecdhPriv, ecdhPub []byte, kyberCT, peerECDHPub []byte) ([]byte, error) {
	kemPubBytes, err := kemPub.MarshalBinary()
	if err != nil {
		return nil, err
	}

	// Decapsulate Kyber ciphertext
	ssPQ, err := kyber768.Scheme().Decapsulate(kemPriv, kyberCT)
	if err != nil {
		return nil, err
	}

	// X25519 key agreement
	ssECDH, err := X25519SharedSecret(ecdhPriv, peerECDHPub)
	if err != nil {
		return nil, err
	}

	// Derive hybrid shared secret
	ssHybrid := DeriveHybridSharedSecret(ssPQ, ssECDH, KEMContext(kemPubBytes, ecdhPub, kyberCT, peerECDHPub))

	return ssHybrid, nil
}

// Legacy functions for backwards compatibility (Kyber-only)

// InitiatorEncapsulate: Alice encapsulates to Bob's public key (Kyber-only, legacy)
// Returns the shared secret and ciphertext to send to Bob
func InitiatorEncapsulate(peerPub *kyber768.PublicKey) (ss, ct []byte, err error) {
	ct, ss, err = kyber768.Scheme().Encapsulate(peerPub)
	return ss, ct, err
}

// ResponderDecapsulate: Bob decapsulates using his private key (Kyber-only, legacy)
func ResponderDecapsulate(ourPriv *kyber768.PrivateKey, ct []byte) ([]byte, error) {
	return kyber768.Scheme().Decapsulate(ourPriv, ct)
}
