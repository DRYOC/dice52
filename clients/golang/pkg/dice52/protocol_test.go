package dice52

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
		t.Error("expected error for a substituted ML-KEM prekey")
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
	bobKEM, _ := bob.kemPub.MarshalBinary()
	th := TranscriptHash(eve.idPub.Bytes(), bob.idPub.Bytes(), bobKEM, bob.ecdhPub, msg.KyberCT, msg.ECDHPub)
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

// The commit-reveal runs under keys derived from Ko, so two parties that hold
// different PSKs cannot complete it, and neither sends a message.
func TestSessionWithMismatchedPSK(t *testing.T) {
	alice, bob := createTestSessionsWithPSK(t, RandBytes(PSKLen), RandBytes(PSKLen))

	aliceCommit, err := alice.KoStartEnhancement()
	if err != nil {
		t.Fatalf("alice KoStartEnhancement failed: %v", err)
	}
	bobCommit, err := bob.KoStartEnhancement()
	if err != nil {
		t.Fatalf("bob KoStartEnhancement failed: %v", err)
	}
	if _, err := alice.KoProcessCommit(bobCommit); err == nil {
		t.Error("alice accepted a commit made under another PSK")
	}
	if _, err := bob.KoProcessCommit(aliceCommit); err == nil {
		t.Error("bob accepted a commit made under another PSK")
	}
	if _, err := alice.Send([]byte("hello")); err == nil {
		t.Error("send must be refused while Ko enhancement has not completed")
	}
}

// Section 7.1: no application message before the ordering key is enhanced
func TestSendRequiresKoEnhancement(t *testing.T) {
	alice, bob := createTestSessions(t)

	if _, err := alice.Send([]byte("too early")); err == nil {
		t.Fatal("send must be refused before Ko enhancement")
	}
	runKoEnhancement(t, alice, bob)
	exchange(t, alice, bob, "after enhancement")
	exchange(t, bob, alice, "and back")
}

// A hybrid signature verifies only if both halves do (Section 3.2), so
// holding one of a party's two signing keys is not enough to sign as it.
func TestHybridSignatureNeedsBothHalves(t *testing.T) {
	victim := newTestParty(t)
	forger := newTestParty(t)
	data := []byte("signed data")

	sig := sign(victim.idPriv, data)
	if len(sig) != SignatureSize || len(victim.idPub.Bytes()) != IdentityPublicKeySize {
		t.Fatalf("sizes = %d, %d, want %d, %d", len(sig), len(victim.idPub.Bytes()), SignatureSize, IdentityPublicKeySize)
	}
	if !verify(victim.idPub, data, sig) {
		t.Fatal("a genuine signature must verify")
	}
	if verify(victim.idPub, []byte("other data"), sig) {
		t.Error("signature verified over other data")
	}

	// An identity key survives its encoding, at the right length only
	parsed, err := ParseIdentityPublicKey(victim.idPub.Bytes())
	if err != nil || !verify(parsed, data, sig) {
		t.Errorf("a parsed identity key must verify the same signature: %v", err)
	}
	if _, err := ParseIdentityPublicKey(victim.idPub.Bytes()[1:]); err == nil {
		t.Error("a truncated identity key was parsed")
	}

	for name, half := range map[string]*IdentityPrivateKey{
		"Ed25519": {MLDSA: forger.idPriv.MLDSA, Ed25519: victim.idPriv.Ed25519},
		"ML-DSA":  {MLDSA: victim.idPriv.MLDSA, Ed25519: forger.idPriv.Ed25519},
	} {
		if verify(victim.idPub, data, sign(half, data)) {
			t.Errorf("the victim's %s key alone was enough to sign as the victim", name)
		}
	}

	for _, i := range []int{0, SignatureSize - 1} {
		bad := append([]byte(nil), sig...)
		bad[i] ^= 0x01
		if verify(victim.idPub, data, bad) {
			t.Errorf("signature verified with byte %d altered", i)
		}
	}
	if verify(victim.idPub, data, sig[:len(sig)-1]) {
		t.Error("a truncated signature verified")
	}
}

// A message that fails authentication must leave the receiver as it was
// (Section 11). Before, one forged message replaced the receiving chain key
// and every later genuine message failed.
func TestForgedMessageLeavesSessionIntact(t *testing.T) {
	alice, bob := createTestSessions(t)
	runKoEnhancement(t, alice, bob)
	exchange(t, alice, bob, "before the forgery")

	for _, n := range []uint64{1, 7, DefaultMaxMessagesPerEpoch - 1, DefaultMaxMessagesPerEpoch} {
		header, _ := json.Marshal(Header{Version: Version, MsgNum: n})
		forged := &Message{
			Header: base64.StdEncoding.EncodeToString(header),
			Body:   base64.StdEncoding.EncodeToString(RandBytes(32)),
		}
		if _, err := bob.Receive(forged); err == nil {
			t.Fatalf("forged message number %d accepted", n)
		}
	}

	exchange(t, alice, bob, "after the forgery")
}

// Lost messages are stepped over and late ones are rejected (Sections 11, 14)
func TestReceiveSkipsLostMessages(t *testing.T) {
	alice, bob := createTestSessions(t)
	runKoEnhancement(t, alice, bob)

	lost, err := alice.Send([]byte("lost"))
	if err != nil {
		t.Fatalf("send failed: %v", err)
	}
	if _, err := alice.Send([]byte("also lost")); err != nil {
		t.Fatalf("send failed: %v", err)
	}
	exchange(t, alice, bob, "arrives")

	if _, err := bob.Receive(lost); err == nil {
		t.Error("a message older than one already received must be rejected")
	}
	exchange(t, alice, bob, "next")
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
	runKoEnhancement(t, alice, bob)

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

// A ratchet response is taken only while a ratchet message of our own is
// unanswered, only with a valid key confirmation tag, and only once
// (Section 12.4).
func TestRatchetResponseIsAuthenticated(t *testing.T) {
	alice, bob := createTestSessions(t)
	runKoEnhancement(t, alice, bob)

	unsolicited := &RatchetMessage{CT: RandBytes(1088), ECDHPub: RandBytes(32), Confirm: RandBytes(KeyLen)}
	if err := alice.FinalizeRatchet(unsolicited); err == nil {
		t.Fatal("a ratchet response was accepted with no ratchet in progress")
	}

	init, err := alice.InitiateRatchet()
	if err != nil {
		t.Fatalf("InitiateRatchet failed: %v", err)
	}

	// While the ratchet is in progress, a response is taken only with the
	// tag over the new keys, which needs the session's RK and Ko
	forged := &RatchetMessage{CT: RandBytes(1088), ECDHPub: RandBytes(32), Confirm: RandBytes(KeyLen)}
	if err := alice.FinalizeRatchet(forged); err == nil {
		t.Fatal("a forged response to a ratchet in progress was accepted")
	}

	resp, err := bob.RespondRatchet(init)
	if err != nil {
		t.Fatalf("RespondRatchet failed: %v", err)
	}
	for name, altered := range map[string]RatchetMessage{
		"confirmation tag": {CT: resp.CT, ECDHPub: resp.ECDHPub, Confirm: RandBytes(KeyLen)},
		"X25519 key":       {CT: resp.CT, ECDHPub: RandBytes(32), Confirm: resp.Confirm},
		"no tag":           {CT: resp.CT, ECDHPub: resp.ECDHPub},
	} {
		if err := alice.FinalizeRatchet(&altered); err == nil {
			t.Fatalf("a response with an altered %s was accepted", name)
		}
	}

	// The rejected responses changed nothing: the genuine one still completes
	if err := alice.FinalizeRatchet(resp); err != nil {
		t.Fatalf("FinalizeRatchet failed: %v", err)
	}
	if err := alice.FinalizeRatchet(resp); err == nil {
		t.Fatal("a replayed ratchet response was accepted")
	}

	if alice.Epoch != 1 || bob.Epoch != 1 {
		t.Errorf("epochs = %d, %d, want 1, 1", alice.Epoch, bob.Epoch)
	}
	exchange(t, alice, bob, "still in step")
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
	if _, err := alice.Send([]byte("too early")); err == nil {
		t.Error("send must be refused while a Ko re-enhancement is due")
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
	runKoEnhancement(t, next1, next2)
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
	idI, idR := fill(0x07, IdentityPublicKeySize), fill(0x08, IdentityPublicKeySize)
	psk, rI, rR, ssRatchet := fill(0x09, 32), fill(0x0a, 32), fill(0x0b, 32), fill(0x0c, 32)
	const sessionID, epoch, n, dir = uint32(0x01020304), uint64(0), uint64(5), RoleInitiator

	kc := KEMContext(kemPub, ecdhPubR, kyberCT, ecdhPubI)
	check("kem_context", kc, "ebf6908a757a552d616be2e7a33dd685e37d347bc733b73c45c3b893943a854e")

	ssHybrid := DeriveHybridSharedSecret(ssPQ, ssECDH, kc)
	check("ss_hybrid", ssHybrid, "2f91202633235a49ca23eb2573ddd53daaf53cab6e619d5a7696841a2466d5ad")

	th := TranscriptHash(idI, idR, kemPub, ecdhPubR, kyberCT, ecdhPubI)
	check("transcript_hash", th, "dc19854570d443d4640e113e9f6d82162f0d8e2a91ab9e73398b9f79346d047b")

	ss0 := DeriveHandshakeSecret(ssHybrid, th)
	check("ss0", ss0, "276fde9578d5fc682ad0d2a718a9d9de31df8ac49cadc35c633037ce4916328f")

	rk, koNoPSK, _ := DeriveInitialKeys(ss0, nil)
	check("rk", rk, "67e288ca554f24a93fc00ca8de46464b5d073847ef8ac608886dd36df2c18915")
	check("ko_no_psk", koNoPSK, "767ae26e0fa0f1521e47881a432e84ec1c7e2e39e366fc91a73d7d161253fcf5")

	_, ko, _ := DeriveInitialKeys(ss0, psk)
	check("ko", ko, "cdcf880089e3ba4474cb31d8c0a9cafecd4305a36df0863bb29e6bb7a4f57095")

	cks, ckr := InitChainKeys(rk, ko)
	check("cks", cks, "66a92507bab110fd0b3c202f2c5fb63934561f11b93b19933bc71620bfd44cc9")
	check("ckr", ckr, "786123816c9ec3f47b84e81559c667199fb9f82e2d48850def487e98400ee136")

	check("associated_data", AssociatedData(epoch, n, dir), "030000000000000000000000000000000501")

	ckNext, mk := CKtoMK(cks, ko, n, dir)
	check("ck_next", ckNext, "bb10ed44318760afe18f478d8202e9c93d14f0b0d98212cad7a3aebcd435f4a4")
	check("mk", mk, "1cef43405771368fcfe124e98a8b002c4857e8e79ae915014fb063ac903aabfd")

	check("tk_initiator", DeriveKoCommitKey(rk, ko, RoleInitiator, epoch), "a18c68adc59ecfce7a3d928f6b8c948ab4ec883dc1280e1215176fe38a1929a5")
	check("tk_responder", DeriveKoCommitKey(rk, ko, RoleResponder, epoch), "0fef373853f95036971163f68f08f59cb7a45e4cc52181e36c8718fb1bd904c2")
	check("commit_initiator", CommitEntropy(sessionID, RoleInitiator, epoch, rI), "d36f44eb6cf083f091f53c55cf46cb810a1d1784cfd835d8d2de29afa8dae226")

	koEnhanced := DeriveEnhancedKo(ko, rI, rR)
	check("ko_enhanced", koEnhanced, "819b2fb48dcf3344c7e2f2fb30f998817ae172286b07219b38a040f6f3b9ffee")

	rkRatchet := RatchetRK(rk, ssRatchet, koEnhanced)
	check("rk_ratchet", rkRatchet, "54d7aaadf047ee4d97a47469e285ab76903958f3744f748a0d8b8d61ee30b8f3")

	koRatchet := DeriveKo(rkRatchet, koEnhanced)
	check("ko_ratchet", koRatchet, "077867b7c0371fcdeadfde56f4896253e85d971078811ef880a5ffe70ddba04a")

	check("ratchet_confirm", RatchetConfirm(rkRatchet, koRatchet), "11d4d96364d1a7689f2581b8e7e433a499eb934fc2acb78282fbf01a1ebb3e11")
	check("resumption_psk", DeriveResumptionPSK(rkRatchet, koRatchet), "e1935b0830a596b6b4d6c75b434c5e2ae163e140caac06ba5d339b7368b717bc")
}
