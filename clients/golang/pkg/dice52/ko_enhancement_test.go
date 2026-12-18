package dice52

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/cloudflare/circl/kem/kyber/kyber768"
	"github.com/cloudflare/circl/sign/dilithium/mode3"
)

// testParty holds one party's long-term identity key and prekeys
type testParty struct {
	kemPub   *kyber768.PublicKey
	kemPriv  *kyber768.PrivateKey
	ecdhPub  []byte
	ecdhPriv []byte
	idPub    *mode3.PublicKey
	idPriv   *mode3.PrivateKey
}

func newTestParty(t *testing.T) *testParty {
	t.Helper()

	kemPub, kemPriv, err := kyber768.Scheme().GenerateKeyPair()
	if err != nil {
		t.Fatalf("failed to generate KEM keypair: %v", err)
	}
	ecdhPub, ecdhPriv, err := GenerateX25519Keypair()
	if err != nil {
		t.Fatalf("failed to generate X25519 keypair: %v", err)
	}
	idPub, idPriv, err := mode3.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate identity keypair: %v", err)
	}

	return &testParty{
		kemPub:   kemPub.(*kyber768.PublicKey),
		kemPriv:  kemPriv.(*kyber768.PrivateKey),
		ecdhPub:  ecdhPub,
		ecdhPriv: ecdhPriv,
		idPub:    idPub,
		idPriv:   idPriv,
	}
}

// testHandshake runs the authenticated handshake from alice to bob and
// returns the handshake secret each side derived
func testHandshake(t *testing.T, alice, bob *testParty) (ssAlice, ssBob []byte) {
	t.Helper()

	prekeySig, err := SignPrekeys(bob.idPriv, bob.kemPub, bob.ecdhPub)
	if err != nil {
		t.Fatalf("prekey signing failed: %v", err)
	}
	msg, ssAlice, _, err := InitiatorHandshake(bob.kemPub, bob.ecdhPub, prekeySig, bob.idPub, alice.idPriv, alice.idPub)
	if err != nil {
		t.Fatalf("initiator handshake failed: %v", err)
	}
	ssBob, err = ResponderHandshake(msg, bob.kemPriv, bob.kemPub, bob.ecdhPriv, bob.ecdhPub, alice.idPub, bob.idPub)
	if err != nil {
		t.Fatalf("responder handshake failed: %v", err)
	}
	return ssAlice, ssBob
}

func newTestSession(t *testing.T, self, peer *testParty, ss, psk []byte, initiator bool) *Session {
	t.Helper()

	rk, ko, err := DeriveInitialKeys(ss, psk)
	if err != nil {
		t.Fatalf("DeriveInitialKeys failed: %v", err)
	}
	cks, ckr := InitChainKeys(rk, ko)
	if !initiator {
		// Responder's send = initiator's receive
		cks, ckr = ckr, cks
	}

	return &Session{
		RK:          rk,
		Ko:          ko,
		CKs:         cks,
		CKr:         ckr,
		KEMPub:      self.kemPub,
		KEMPriv:     self.kemPriv,
		ECDHPub:     self.ecdhPub,
		ECDHPriv:    self.ecdhPriv,
		PeerECDHPub: peer.ecdhPub,
		IDPub:       self.idPub,
		IDPriv:      self.idPriv,
		PeerID:      peer.idPub,
		SessionID:   1,
		isInitiator: initiator,
	}
}

// createTestSessionsWithPSK runs the authenticated handshake and builds both
// sessions. Each side gets its own PSK so tests can make them disagree.
func createTestSessionsWithPSK(t *testing.T, pskAlice, pskBob []byte) (*Session, *Session) {
	t.Helper()

	a := newTestParty(t)
	b := newTestParty(t)
	ssAlice, ssBob := testHandshake(t, a, b)

	return newTestSession(t, a, b, ssAlice, pskAlice, true), newTestSession(t, b, a, ssBob, pskBob, false)
}

func createTestSessions(t *testing.T) (*Session, *Session) {
	return createTestSessionsWithPSK(t, nil, nil)
}

// runKoEnhancement runs the full commit-reveal exchange between two sessions
func runKoEnhancement(t *testing.T, alice, bob *Session) {
	t.Helper()

	aliceCommit, err := alice.KoStartEnhancement()
	if err != nil {
		t.Fatalf("alice KoStartEnhancement failed: %v", err)
	}
	bobCommit, err := bob.KoStartEnhancement()
	if err != nil {
		t.Fatalf("bob KoStartEnhancement failed: %v", err)
	}
	aliceReveal, err := alice.KoProcessCommit(bobCommit)
	if err != nil {
		t.Fatalf("alice KoProcessCommit failed: %v", err)
	}
	bobReveal, err := bob.KoProcessCommit(aliceCommit)
	if err != nil {
		t.Fatalf("bob KoProcessCommit failed: %v", err)
	}
	if err := alice.KoFinalize(bobReveal); err != nil {
		t.Fatalf("alice KoFinalize failed: %v", err)
	}
	if err := bob.KoFinalize(aliceReveal); err != nil {
		t.Fatalf("bob KoFinalize failed: %v", err)
	}
}

// exchange sends one message from sender to receiver and checks it round-trips
func exchange(t *testing.T, sender, receiver *Session, plaintext string) {
	t.Helper()

	msg, err := sender.Send([]byte(plaintext))
	if err != nil {
		t.Fatalf("send failed: %v", err)
	}
	decrypted, err := receiver.Receive(msg)
	if err != nil {
		t.Fatalf("receive failed: %v", err)
	}
	if string(decrypted) != plaintext {
		t.Errorf("decrypted message mismatch: got %q, want %q", decrypted, plaintext)
	}
}

func TestKoEnhancement(t *testing.T) {
	alice, bob := createTestSessions(t)

	// Both sessions should start without Ko enhancement
	if alice.IsKoEnhanced() {
		t.Error("alice should not start with Ko enhanced")
	}
	if bob.IsKoEnhanced() {
		t.Error("bob should not start with Ko enhanced")
	}

	koBefore := append([]byte(nil), alice.Ko...)
	runKoEnhancement(t, alice, bob)

	// Both sessions should now have enhanced Ko
	if !alice.IsKoEnhanced() {
		t.Error("alice should have Ko enhanced")
	}
	if !bob.IsKoEnhanced() {
		t.Error("bob should have Ko enhanced")
	}
	if !bytes.Equal(alice.Ko, bob.Ko) {
		t.Error("both parties should derive the same enhanced Ko")
	}
	if bytes.Equal(alice.Ko, koBefore) {
		t.Error("enhancement should change Ko")
	}

	// Verify they can still communicate
	exchange(t, alice, bob, "Post-enhancement message!")
}

func TestKoEnhancementPreventsDoubleEnhancement(t *testing.T) {
	alice, bob := createTestSessions(t)

	runKoEnhancement(t, alice, bob)

	// Starting again should fail (already enhanced)
	if _, err := alice.KoStartEnhancement(); err == nil {
		t.Error("expected error when starting enhancement after already enhanced")
	}
}

func TestKoEnhancementRejectsRestart(t *testing.T) {
	alice, _ := createTestSessions(t)

	if _, err := alice.KoStartEnhancement(); err != nil {
		t.Fatalf("KoStartEnhancement failed: %v", err)
	}

	// A second start would encrypt a second commit under the same key and nonce
	if _, err := alice.KoStartEnhancement(); err == nil {
		t.Error("expected error when starting enhancement twice")
	}
}

func TestKoEnhancementCommitMismatch(t *testing.T) {
	alice, bob := createTestSessions(t)

	// Start enhancement
	_, _ = alice.KoStartEnhancement()
	bobCommit, _ := bob.KoStartEnhancement()

	// Alice processes Bob's commit
	_, _ = alice.KoProcessCommit(bobCommit)

	// Create a fake reveal with wrong ciphertext
	fakeReveal := &KoRevealMessage{
		RevealCT: make([]byte, 48),
	}

	// Finalization should fail
	err := alice.KoFinalize(fakeReveal)
	if err == nil {
		t.Error("expected error with fake reveal")
	}
}

func TestKoEnhancementRejectsReflection(t *testing.T) {
	alice, _ := createTestSessions(t)

	aliceCommit, err := alice.KoStartEnhancement()
	if err != nil {
		t.Fatalf("KoStartEnhancement failed: %v", err)
	}

	// An attacker returns Alice's own commit to her as if it were Bob's.
	// It was encrypted under Alice's key, so it must not open under Bob's.
	if _, err := alice.KoProcessCommit(aliceCommit); err == nil {
		t.Error("expected error when a party's own commit is reflected back")
	}
}

func TestKoEnhancementDirectionsUseDifferentKeys(t *testing.T) {
	alice, bob := createTestSessions(t)

	aliceCommit, _ := alice.KoStartEnhancement()
	bobCommit, _ := bob.KoStartEnhancement()

	if bytes.Equal(alice.koEnhancement.TK, bob.koEnhancement.TK) {
		t.Error("the two parties must not encrypt under the same temporary key")
	}
	if !bytes.Equal(alice.koEnhancement.TK, bob.koEnhancement.PeerTK) {
		t.Error("alice's sending key should be bob's receiving key")
	}
	if !bytes.Equal(bob.koEnhancement.TK, alice.koEnhancement.PeerTK) {
		t.Error("bob's sending key should be alice's receiving key")
	}
	if len(aliceCommit.CommitCT) != len(bobCommit.CommitCT) {
		t.Error("commit messages should have the same length")
	}
}

func TestKdfKoEnhancementFunctions(t *testing.T) {
	t.Run("CommitVerify", func(t *testing.T) {
		sessionID := uint32(12345)
		epoch := uint64(3)
		entropy := bytes.Repeat([]byte{42}, 32)
		commit := CommitEntropy(sessionID, RoleInitiator, epoch, entropy)

		// Verification should succeed with correct entropy
		if !VerifyCommit(sessionID, RoleInitiator, epoch, entropy, commit) {
			t.Error("verification should succeed with correct entropy")
		}

		// Verification should fail with wrong entropy
		if VerifyCommit(sessionID, RoleInitiator, epoch, bytes.Repeat([]byte{99}, 32), commit) {
			t.Error("verification should fail with wrong entropy")
		}

		// Verification should fail with wrong session_id
		if VerifyCommit(99999, RoleInitiator, epoch, entropy, commit) {
			t.Error("verification should fail with wrong session_id")
		}

		// Verification should fail with the other role
		if VerifyCommit(sessionID, RoleResponder, epoch, entropy, commit) {
			t.Error("verification should fail with wrong role")
		}

		// Verification should fail with another epoch
		if VerifyCommit(sessionID, RoleInitiator, epoch+1, entropy, commit) {
			t.Error("verification should fail with wrong epoch")
		}
	})

	t.Run("DeriveEnhancedKo", func(t *testing.T) {
		koBase := bytes.Repeat([]byte{1}, 32)
		rInit := bytes.Repeat([]byte{2}, 32)
		rResp := bytes.Repeat([]byte{3}, 32)

		enhanced := DeriveEnhancedKo(koBase, rInit, rResp)
		if len(enhanced) != KeyLen {
			t.Errorf("enhanced Ko length = %d, want %d", len(enhanced), KeyLen)
		}

		// Should be deterministic
		if !bytes.Equal(enhanced, DeriveEnhancedKo(koBase, rInit, rResp)) {
			t.Error("enhanced Ko should be deterministic")
		}

		// Different inputs should produce different outputs
		if bytes.Equal(enhanced, DeriveEnhancedKo(koBase, rResp, rInit)) {
			t.Error("different entropy order should produce different Ko")
		}
		if bytes.Equal(enhanced, DeriveEnhancedKo(bytes.Repeat([]byte{4}, 32), rInit, rResp)) {
			t.Error("different previous Ko should produce different Ko")
		}
	})

	t.Run("DeriveKoCommitKey", func(t *testing.T) {
		rk := bytes.Repeat([]byte{5}, 32)
		ko := bytes.Repeat([]byte{6}, 32)
		tk := DeriveKoCommitKey(rk, ko, RoleInitiator, 0)
		if len(tk) != KeyLen {
			t.Errorf("TK length = %d, want %d", len(tk), KeyLen)
		}

		// Should be deterministic
		if !bytes.Equal(tk, DeriveKoCommitKey(rk, ko, RoleInitiator, 0)) {
			t.Error("TK should be deterministic")
		}

		// Each role, epoch and Ko gets its own key
		if bytes.Equal(tk, DeriveKoCommitKey(rk, ko, RoleResponder, 0)) {
			t.Error("TK should differ per role")
		}
		if bytes.Equal(tk, DeriveKoCommitKey(rk, ko, RoleInitiator, 1)) {
			t.Error("TK should differ per epoch")
		}
		if bytes.Equal(tk, DeriveKoCommitKey(rk, bytes.Repeat([]byte{7}, 32), RoleInitiator, 0)) {
			t.Error("TK should depend on Ko")
		}
	})
}
