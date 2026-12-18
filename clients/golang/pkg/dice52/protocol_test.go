package dice52

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// runRatchet runs a full ratchet initiated by a
func runRatchet(t *testing.T, a, b *Session) {
	t.Helper()

	init, err := a.InitiateRatchet()
	if err != nil {
		t.Fatalf("InitiateRatchet failed: %v", err)
	}
	resp, err := b.RespondRatchet(init)
	if err != nil {
		t.Fatalf("RespondRatchet failed: %v", err)
	}
	if err := a.FinalizeRatchet(resp); err != nil {
		t.Fatalf("FinalizeRatchet failed: %v", err)
	}
}

func TestHandshakeAgreement(t *testing.T) {
	alice := newTestParty(t)
	bob := newTestParty(t)

	ssAlice, ssBob := testHandshake(t, alice, bob)
	if !bytes.Equal(ssAlice, ssBob) {
		t.Error("both parties should derive the same handshake secret")
	}
}

func TestHandshakeRejectsBadPrekeySignature(t *testing.T) {
	alice := newTestParty(t)
	bob := newTestParty(t)
	eve := newTestParty(t)

	// Prekeys signed by someone other than the claimed responder
	eveSig, _ := SignPrekeys(eve.idPriv, bob.kemPub, bob.ecdhPub)
	if _, _, _, err := InitiatorHandshake(bob.kemPub, bob.ecdhPub, eveSig, bob.idPub, alice.idPriv, alice.idPub); err == nil {
		t.Error("expected error for prekeys not signed by the responder's identity key")
	}

	// A valid signature must not cover substituted prekeys
	bobSig, _ := SignPrekeys(bob.idPriv, bob.kemPub, bob.ecdhPub)
	if _, _, _, err := InitiatorHandshake(bob.kemPub, eve.ecdhPub, bobSig, bob.idPub, alice.idPriv, alice.idPub); err == nil {
		t.Error("expected error for a substituted X25519 prekey")
	}
	if _, _, _, err := InitiatorHandshake(eve.kemPub, bob.ecdhPub, bobSig, bob.idPub, alice.idPriv, alice.idPub); err == nil {
		t.Error("expected error for a substituted Kyber prekey")
	}
}

func TestHandshakeRejectsTamperedMessage(t *testing.T) {
	alice := newTestParty(t)
	bob := newTestParty(t)

	prekeySig, _ := SignPrekeys(bob.idPriv, bob.kemPub, bob.ecdhPub)
	msg, _, _, err := InitiatorHandshake(bob.kemPub, bob.ecdhPub, prekeySig, bob.idPub, alice.idPriv, alice.idPub)
	if err != nil {
		t.Fatalf("initiator handshake failed: %v", err)
	}

	msg.ECDHPub[0] ^= 0x01
	if _, err := ResponderHandshake(msg, bob.kemPriv, bob.kemPub, bob.ecdhPriv, bob.ecdhPub, alice.idPub, bob.idPub); err == nil {
		t.Error("expected error for a tampered handshake message")
	}
}

// An attacker who replaces Alice's signature with their own must not end up
// with Bob holding Alice's key under the attacker's name (unknown key-share).
func TestHandshakeBindsIdentities(t *testing.T) {
	alice := newTestParty(t)
	bob := newTestParty(t)
	eve := newTestParty(t)

	prekeySig, _ := SignPrekeys(bob.idPriv, bob.kemPub, bob.ecdhPub)
	msg, ssAlice, _, err := InitiatorHandshake(bob.kemPub, bob.ecdhPub, prekeySig, bob.idPub, alice.idPriv, alice.idPub)
	if err != nil {
		t.Fatalf("initiator handshake failed: %v", err)
	}

	// Eve signs the same handshake values as herself
	eveID, _ := eve.idPub.MarshalBinary()
	bobID, _ := bob.idPub.MarshalBinary()
	bobKEM, _ := bob.kemPub.MarshalBinary()
	th := TranscriptHash(eveID, bobID, bobKEM, bob.ecdhPub, msg.KyberCT, msg.ECDHPub)
	forged := &HandshakeMessage{
		KyberCT: msg.KyberCT,
		ECDHPub: msg.ECDHPub,
		Sig:     sign(eve.idPriv, concat([]byte(SigContextHandshake), th)),
	}

	// Bob accepts it as a handshake from Eve, but derives a different secret
	ssBob, err := ResponderHandshake(forged, bob.kemPriv, bob.kemPub, bob.ecdhPriv, bob.ecdhPub, eve.idPub, bob.idPub)
	if err != nil {
		t.Fatalf("responder handshake failed: %v", err)
	}
	if bytes.Equal(ssAlice, ssBob) {
		t.Error("handshake secret must differ when the peer identity differs")
	}
}

func TestHybridKEMBindsPublicValues(t *testing.T) {
	bob := newTestParty(t)
	other := newTestParty(t)

	result, err := InitiatorHybridEncapsulate(bob.kemPub, bob.ecdhPub)
	if err != nil {
		t.Fatalf("encapsulation failed: %v", err)
	}
	ssBob, err := ResponderHybridDecapsulate(bob.kemPriv, bob.kemPub, bob.ecdhPriv, bob.ecdhPub, result.KyberCT, result.ECDHPub)
	if err != nil {
		t.Fatalf("decapsulation failed: %v", err)
	}
	if !bytes.Equal(result.SSHybrid, ssBob) {
		t.Error("hybrid shared secrets should match")
	}

	// The same component secrets under a different KEM context give a different key
	a := DeriveHybridSharedSecret(ssBob, ssBob, KEMContext([]byte("pk"), bob.ecdhPub, result.KyberCT, result.ECDHPub))
	b := DeriveHybridSharedSecret(ssBob, ssBob, KEMContext([]byte("pk"), other.ecdhPub, result.KyberCT, result.ECDHPub))
	if bytes.Equal(a, b) {
		t.Error("hybrid shared secret should depend on the recipient's X25519 public key")
	}
}

func TestPSKSeedsKo(t *testing.T) {
	ss := bytes.Repeat([]byte{1}, 32)
	psk := bytes.Repeat([]byte{2}, 32)

	rk1, ko1, err := DeriveInitialKeys(ss, nil)
	if err != nil {
		t.Fatalf("DeriveInitialKeys failed: %v", err)
	}
	rk2, ko2, err := DeriveInitialKeys(ss, psk)
	if err != nil {
		t.Fatalf("DeriveInitialKeys failed: %v", err)
	}
	if !bytes.Equal(rk1, rk2) {
		t.Error("RK should not depend on the PSK")
	}
	if bytes.Equal(ko1, ko2) {
		t.Error("Ko should depend on the PSK")
	}

	// No PSK is the all-zero PSK
	_, ko3, _ := DeriveInitialKeys(ss, make([]byte, PSKLen))
	if !bytes.Equal(ko1, ko3) {
		t.Error("an all-zero PSK should equal no PSK")
	}

	// A PSK of the wrong length is an error, not a silent downgrade
	if _, _, err := DeriveInitialKeys(ss, []byte("too short")); err == nil {
		t.Error("expected error for a PSK that is not 32 bytes")
	}
}

func TestSessionWithPSK(t *testing.T) {
	psk := RandBytes(PSKLen)

	alice, bob := createTestSessionsWithPSK(t, psk, psk)
	runKoEnhancement(t, alice, bob)
	exchange(t, alice, bob, "protected by the PSK")
	runRatchet(t, alice, bob)
	exchange(t, alice, bob, "still protected after a ratchet")
}

func TestSessionWithMismatchedPSK(t *testing.T) {
	alice, bob := createTestSessionsWithPSK(t, RandBytes(PSKLen), RandBytes(PSKLen))

	msg, err := alice.Send([]byte("hello"))
	if err != nil {
		t.Fatalf("send failed: %v", err)
	}
	if _, err := bob.Receive(msg); err == nil {
		t.Error("expected decryption failure when the two sides hold different PSKs")
	}
}

// With a PSK, knowing the handshake secret is not enough to derive the keys:
// an attacker who recovers SS₀ and holds no PSK computes a different Ko.
func TestPSKSurvivesHandshakeSecretCompromise(t *testing.T) {
	psk := RandBytes(PSKLen)
	a := newTestParty(t)
	b := newTestParty(t)
	ssAlice, ssBob := testHandshake(t, a, b)

	alice := newTestSession(t, a, b, ssAlice, psk, true)
	bob := newTestSession(t, b, a, ssBob, psk, false)
	attacker := newTestSession(t, b, a, ssBob, nil, false)

	msg, err := alice.Send([]byte("secret"))
	if err != nil {
		t.Fatalf("send failed: %v", err)
	}
	if _, err := attacker.Receive(msg); err == nil {
		t.Error("an attacker with SS₀ but no PSK must not decrypt")
	}
	if _, err := bob.Receive(msg); err != nil {
		t.Errorf("bob should decrypt: %v", err)
	}
}

func TestRatchet(t *testing.T) {
	alice, bob := createTestSessions(t)
	runKoEnhancement(t, alice, bob)
	exchange(t, alice, bob, "before ratchet")

	rkBefore := append([]byte(nil), alice.RK...)
	koBefore := append([]byte(nil), alice.Ko...)
	runRatchet(t, alice, bob)

	if alice.Epoch != 1 || bob.Epoch != 1 {
		t.Errorf("epochs = %d, %d, want 1, 1", alice.Epoch, bob.Epoch)
	}
	if !bytes.Equal(alice.RK, bob.RK) || !bytes.Equal(alice.Ko, bob.Ko) {
		t.Error("both parties should derive the same RK and Ko")
	}
	if bytes.Equal(alice.RK, rkBefore) || bytes.Equal(alice.Ko, koBefore) {
		t.Error("ratchet should change RK and Ko")
	}

	exchange(t, alice, bob, "after ratchet")
	exchange(t, bob, alice, "and back")
}

func TestRatchetSignatureBoundToEpoch(t *testing.T) {
	alice, bob := createTestSessions(t)

	init, err := alice.InitiateRatchet()
	if err != nil {
		t.Fatalf("InitiateRatchet failed: %v", err)
	}
	resp, err := bob.RespondRatchet(init)
	if err != nil {
		t.Fatalf("RespondRatchet failed: %v", err)
	}
	if err := alice.FinalizeRatchet(resp); err != nil {
		t.Fatalf("FinalizeRatchet failed: %v", err)
	}

	// The same signed message replayed in the next epoch must be rejected
	if _, err := bob.RespondRatchet(init); err == nil {
		t.Error("expected error for a ratchet message replayed in a later epoch")
	}
}

func TestParanoidReenhancement(t *testing.T) {
	alice, bob := createTestSessions(t)
	config := ParanoidConfig{Enabled: true, KoReenhanceInterval: 1, MaxMessagesPerEpoch: 16}
	if err := alice.SetParanoidMode(config); err != nil {
		t.Fatalf("SetParanoidMode failed: %v", err)
	}
	if err := bob.SetParanoidMode(config); err != nil {
		t.Fatalf("SetParanoidMode failed: %v", err)
	}

	runKoEnhancement(t, alice, bob)
	runRatchet(t, alice, bob)

	if !alice.NeedsKoReenhancement() || !bob.NeedsKoReenhancement() {
		t.Fatal("both sessions should need Ko re-enhancement after the ratchet")
	}

	aliceCommit, err := alice.KoStartReenhancement()
	if err != nil {
		t.Fatalf("alice KoStartReenhancement failed: %v", err)
	}
	bobCommit, err := bob.KoStartReenhancement()
	if err != nil {
		t.Fatalf("bob KoStartReenhancement failed: %v", err)
	}

	// Reflection must fail here too
	if _, err := alice.KoProcessReenhanceCommit(aliceCommit); err == nil {
		t.Error("expected error when a party's own re-enhancement commit is reflected back")
	}

	aliceReveal, err := alice.KoProcessReenhanceCommit(bobCommit)
	if err != nil {
		t.Fatalf("alice KoProcessReenhanceCommit failed: %v", err)
	}
	bobReveal, err := bob.KoProcessReenhanceCommit(aliceCommit)
	if err != nil {
		t.Fatalf("bob KoProcessReenhanceCommit failed: %v", err)
	}
	if err := alice.KoFinalizeReenhancement(bobReveal); err != nil {
		t.Fatalf("alice KoFinalizeReenhancement failed: %v", err)
	}
	if err := bob.KoFinalizeReenhancement(aliceReveal); err != nil {
		t.Fatalf("bob KoFinalizeReenhancement failed: %v", err)
	}

	if alice.NeedsKoReenhancement() || bob.NeedsKoReenhancement() {
		t.Error("re-enhancement should clear the pending flag")
	}
	if !bytes.Equal(alice.Ko, bob.Ko) {
		t.Error("both parties should derive the same re-enhanced Ko")
	}
	exchange(t, alice, bob, "after re-enhancement")
}

func TestResumptionPSK(t *testing.T) {
	alice, bob := createTestSessions(t)
	runKoEnhancement(t, alice, bob)

	pskAlice := alice.ExportResumptionPSK()
	pskBob := bob.ExportResumptionPSK()
	if len(pskAlice) != PSKLen {
		t.Errorf("resumption PSK length = %d, want %d", len(pskAlice), PSKLen)
	}
	if !bytes.Equal(pskAlice, pskBob) {
		t.Error("both parties should export the same resumption PSK")
	}
	if bytes.Equal(pskAlice, alice.RK) || bytes.Equal(pskAlice, alice.Ko) {
		t.Error("resumption PSK must not equal a session key")
	}

	runRatchet(t, alice, bob)
	if bytes.Equal(pskAlice, alice.ExportResumptionPSK()) {
		t.Error("resumption PSK should change after a ratchet")
	}

	// The exported value seeds Ko of the next session
	next1, next2 := createTestSessionsWithPSK(t, pskAlice, pskBob)
	exchange(t, next1, next2, "resumed")
}

// Known-answer vectors for the key schedule (RFC Appendix A). Every client
// implementation checks the same values.
func TestKnownAnswerVectors(t *testing.T) {
	fill := func(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }
	check := func(name string, got []byte, want string) {
		t.Helper()
		if hex.EncodeToString(got) != want {
			t.Errorf("%s = %x, want %s", name, got, want)
		}
	}

	ssPQ, ssECDH := fill(0x01, 32), fill(0x02, 32)
	kemPub, ecdhPubR := fill(0x03, 1184), fill(0x04, 32)
	kyberCT, ecdhPubI := fill(0x05, 1088), fill(0x06, 32)
	idI, idR := fill(0x07, 1952), fill(0x08, 1952)
	psk, rI, rR, ssRatchet := fill(0x09, 32), fill(0x0a, 32), fill(0x0b, 32), fill(0x0c, 32)
	const sessionID, epoch, n, dir = uint32(0x01020304), uint64(0), uint64(5), byte(0)

	kc := KEMContext(kemPub, ecdhPubR, kyberCT, ecdhPubI)
	check("kem_context", kc, "ebf6908a757a552d616be2e7a33dd685e37d347bc733b73c45c3b893943a854e")

	ssHybrid := DeriveHybridSharedSecret(ssPQ, ssECDH, kc)
	check("ss_hybrid", ssHybrid, "2f91202633235a49ca23eb2573ddd53daaf53cab6e619d5a7696841a2466d5ad")

	th := TranscriptHash(idI, idR, kemPub, ecdhPubR, kyberCT, ecdhPubI)
	check("transcript_hash", th, "7d2375c84fe7e2dc16e72cc3bd2e8700ea54068fad44f93644c0cfecd6cb5a62")

	ss0 := DeriveHandshakeSecret(ssHybrid, th)
	check("ss0", ss0, "8637c9c8e62e38ae3a5921ed7531c0d6d636dd3adb34ee6e3185874f2dd595e5")

	rk, koNoPSK, _ := DeriveInitialKeys(ss0, nil)
	check("rk", rk, "9d9ba28038cf316f43d98b1e1ca2efb2deb92f154dd6fc96b5470a7155070280")
	check("ko_no_psk", koNoPSK, "33b2a45433f617f8d5756bef80236d75093e00ec5c9dd944b3d94e1ef197595f")

	_, ko, _ := DeriveInitialKeys(ss0, psk)
	check("ko", ko, "c97ef8b6197ef667e239417b0591f60f2629d866ef361d5d65a0c5fc7121a5ca")

	cks, ckr := InitChainKeys(rk, ko)
	check("cks", cks, "3661a6af9baac21464ce846fb4fedd5e4fe04418abd7c06fbafa1eab00793463")
	check("ckr", ckr, "ce07c169720a0c584383b734aaadb85822a11ed0dcf8b6d85c0227c5a16d0207")

	ckNext, mk := CKtoMK(cks, ko, n, dir)
	check("ck_next", ckNext, "a26e208c3ac69bcfa62e610e7e3a9756e2b0a2b6490106cdb4a1d9e603097db9")
	check("mk", mk, "7aac00baba8867704cd1194c941b55d98541d0ff824a73b7c2c100b82e242ff0")

	check("tk_initiator", DeriveKoCommitKey(rk, ko, RoleInitiator, epoch), "986117955a708048077101dfe7cc9b6707c532cdea7b287315455ac13b29eaad")
	check("tk_responder", DeriveKoCommitKey(rk, ko, RoleResponder, epoch), "5b81cd6939f44d6a578287b513cc238985bd7211e10a28b92eb11bc963ff5c13")
	check("commit_initiator", CommitEntropy(sessionID, RoleInitiator, epoch, rI), "d36f44eb6cf083f091f53c55cf46cb810a1d1784cfd835d8d2de29afa8dae226")

	koEnhanced := DeriveEnhancedKo(ko, rI, rR)
	check("ko_enhanced", koEnhanced, "4ca992f8c43d2a392bff9a84293ae909f3fd321864d50b27e496f53574fa173f")

	rkRatchet := RatchetRK(rk, ssRatchet, koEnhanced)
	check("rk_ratchet", rkRatchet, "6bfdccd72f835148db1f721d3aa7d956138de0df4d66cef82c99150bd0209f48")

	koRatchet := DeriveKo(rkRatchet, koEnhanced)
	check("ko_ratchet", koRatchet, "0c6f74f915634c9ba40146f9a2a7f9feaefa55decbece2c89d5c5d0337555a1b")

	check("resumption_psk", DeriveResumptionPSK(rkRatchet, koRatchet), "168daa8f5f91ae0e607919f3dbacc7c2604e85a926a0ce457ac2ef1bf0d315cf")
}
