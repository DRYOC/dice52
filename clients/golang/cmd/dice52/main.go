package main

import (
	"fmt"

	"github.com/dryoc/dice52/clients/golang/pkg/dice52"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
)

func main() {
	fmt.Println("=== Dice52 PQ Ratchet Demo (Go) ===")
	fmt.Println()

	// Generate ML-KEM KEM key pairs
	fmt.Println("Generating ML-KEM-768 key pairs...")
	pubA, privA, _ := mlkem768.Scheme().GenerateKeyPair()
	pubB, privB, _ := mlkem768.Scheme().GenerateKeyPair()

	kemPubA := pubA.(*mlkem768.PublicKey)
	kemPrivA := privA.(*mlkem768.PrivateKey)
	kemPubB := pubB.(*mlkem768.PublicKey)
	kemPrivB := privB.(*mlkem768.PrivateKey)

	// Generate X25519 key pairs for hybrid KEM
	fmt.Println("Generating X25519 key pairs...")
	ecdhPubA, ecdhPrivA, err := dice52.GenerateX25519Keypair()
	if err != nil {
		fmt.Printf("X25519 key generation failed: %v\n", err)
		return
	}
	ecdhPubB, ecdhPrivB, err := dice52.GenerateX25519Keypair()
	if err != nil {
		fmt.Printf("X25519 key generation failed: %v\n", err)
		return
	}

	// Generate hybrid identity keys: a signature needs both halves to verify
	fmt.Println("Generating hybrid identity keys (ML-DSA-65 + Ed25519)...")
	idPubA, idPrivA, err := dice52.GenerateIdentity()
	if err != nil {
		fmt.Printf("Identity key generation failed: %v\n", err)
		return
	}
	idPubB, idPrivB, err := dice52.GenerateIdentity()
	if err != nil {
		fmt.Printf("Identity key generation failed: %v\n", err)
		return
	}

	// Section 4.1: Bob signs his prekeys with his identity key
	fmt.Println()
	fmt.Println("Bob signing his prekeys...")
	prekeySig, err := dice52.SignPrekeys(idPrivB, kemPubB, ecdhPubB)
	if err != nil {
		fmt.Printf("Prekey signing failed: %v\n", err)
		return
	}

	// Section 6.2: Alice verifies Bob's prekeys, encapsulates to them
	// (ML-KEM + X25519) and signs the handshake transcript
	fmt.Println("Alice performing authenticated hybrid handshake...")
	hsMsg, ssAlice, _, err := dice52.InitiatorHandshake(kemPubB, ecdhPubB, prekeySig, idPubB, idPrivA, idPubA)
	if err != nil {
		fmt.Printf("Initiator handshake failed: %v\n", err)
		return
	}

	// Section 6.3: Bob verifies Alice's signature and decapsulates
	fmt.Println("Bob verifying and completing the handshake...")
	ssBob, err := dice52.ResponderHandshake(hsMsg, kemPrivB, kemPubB, ecdhPrivB, ecdhPubB, idPubA, idPubB)
	if err != nil {
		fmt.Printf("Responder handshake failed: %v\n", err)
		return
	}

	// Verify shared secrets match
	if string(ssAlice) == string(ssBob) {
		fmt.Println("✓ Handshake secrets match!")
	} else {
		fmt.Println("✗ Handshake secrets don't match!")
		return
	}

	// Section 7: Derive RK and Ko. The pre-shared key seeds Ko, so the
	// session stays secret even if the hybrid KEM is broken. In a real
	// deployment it is exchanged out of band at pairing, or exported from
	// an earlier session with ExportResumptionPSK.
	fmt.Println()
	fmt.Println("Deriving initial keys (Ko seeded by a pre-shared key)...")
	psk := dice52.RandBytes(dice52.PSKLen)
	rkAlice, koAlice, err := dice52.DeriveInitialKeys(ssAlice, psk)
	if err != nil {
		fmt.Printf("Key derivation failed: %v\n", err)
		return
	}
	rkBob, koBob, err := dice52.DeriveInitialKeys(ssBob, psk)
	if err != nil {
		fmt.Printf("Key derivation failed: %v\n", err)
		return
	}

	// Section 8: Initialize chain keys
	cksAlice, ckrAlice := dice52.InitChainKeys(rkAlice, koAlice)
	cksBob, ckrBob := dice52.InitChainKeys(rkBob, koBob)

	alice := &dice52.Session{
		SessionID:   1,
		RK:          rkAlice,
		Ko:          koAlice,
		CKs:         cksAlice,
		CKr:         ckrAlice,
		KEMPub:      kemPubA,
		KEMPriv:     kemPrivA,
		ECDHPub:     ecdhPubA,
		ECDHPriv:    ecdhPrivA,
		PeerECDHPub: ecdhPubB,
		IDPriv:      idPrivA,
		IDPub:       idPubA,
		PeerID:      idPubB,
		Epoch:       0,
	}

	bob := &dice52.Session{
		SessionID:   1,
		RK:          rkBob,
		Ko:          koBob,
		CKs:         ckrBob, // Bob's send = Alice's receive
		CKr:         cksBob, // Bob's receive = Alice's send
		KEMPub:      kemPubB,
		KEMPriv:     kemPrivB,
		ECDHPub:     ecdhPubB,
		ECDHPriv:    ecdhPrivB,
		PeerECDHPub: ecdhPubA,
		IDPriv:      idPrivB,
		IDPub:       idPubB,
		PeerID:      idPubA,
		Epoch:       0,
	}

	// Section 7.1: Ko enhancement (commit-reveal). Each side encrypts under
	// its own direction key, so neither party can choose Ko alone. It must
	// complete before the first message: Send refuses until it has.
	fmt.Println()
	fmt.Println("--- Ko Enhancement ---")
	alice.SetInitiator(true)
	bob.SetInitiator(false)

	aliceCommit, err := alice.KoStartEnhancement()
	if err != nil {
		fmt.Printf("Ko enhancement failed: %v\n", err)
		return
	}
	bobCommit, err := bob.KoStartEnhancement()
	if err != nil {
		fmt.Printf("Ko enhancement failed: %v\n", err)
		return
	}
	aliceReveal, err := alice.KoProcessCommit(bobCommit)
	if err != nil {
		fmt.Printf("Ko enhancement failed: %v\n", err)
		return
	}
	bobReveal, err := bob.KoProcessCommit(aliceCommit)
	if err != nil {
		fmt.Printf("Ko enhancement failed: %v\n", err)
		return
	}
	if err := alice.KoFinalize(bobReveal); err != nil {
		fmt.Printf("Ko enhancement failed: %v\n", err)
		return
	}
	if err := bob.KoFinalize(aliceReveal); err != nil {
		fmt.Printf("Ko enhancement failed: %v\n", err)
		return
	}
	fmt.Println("✓ Ko enhanced with entropy from both parties")

	// Exchange messages
	fmt.Println()
	fmt.Println("--- Message Exchange ---")

	messages := []string{
		"Hello Bob! This is quantum-safe.",
		"Ready for the post-quantum era?",
		"Harvest now, decrypt never!",
	}

	for _, plaintext := range messages {
		fmt.Printf("\nAlice sends: \"%s\"\n", plaintext)
		msg, err := alice.Send([]byte(plaintext))
		if err != nil {
			fmt.Printf("Send failed: %v\n", err)
			return
		}

		pt, err := bob.Receive(msg)
		if err != nil {
			fmt.Printf("Receive failed: %v\n", err)
			return
		}
		fmt.Printf("Bob receives: \"%s\"\n", string(pt))
	}

	fmt.Println()
	fmt.Println("✓ All messages exchanged successfully!")

	// Demonstrate ratcheting with hybrid KEM
	fmt.Println()
	fmt.Println("--- Hybrid PQ Ratchet ---")
	fmt.Println("Alice initiating hybrid ratchet...")
	ratchetMsg, err := alice.InitiateRatchet()
	if err != nil {
		fmt.Printf("Ratchet initiation failed: %v\n", err)
		return
	}
	fmt.Printf("  ML-KEM public key size: %d bytes\n", len(ratchetMsg.PubKey))
	fmt.Printf("  X25519 public key size: %d bytes\n", len(ratchetMsg.ECDHPub))
	fmt.Printf("  Signature size: %d bytes\n", len(ratchetMsg.Sig))

	fmt.Println("Bob responding to hybrid ratchet...")
	response, err := bob.RespondRatchet(ratchetMsg)
	if err != nil {
		fmt.Printf("Ratchet response failed: %v\n", err)
		return
	}
	fmt.Printf("  ML-KEM ciphertext size: %d bytes\n", len(response.CT))
	fmt.Printf("  Key confirmation tag size: %d bytes\n", len(response.Confirm))

	fmt.Println("Alice finalizing hybrid ratchet...")
	err = alice.FinalizeRatchet(response)
	if err != nil {
		fmt.Printf("Ratchet finalization failed: %v\n", err)
		return
	}
	fmt.Printf("✓ Hybrid ratchet complete! New epoch: %d\n", alice.Epoch)

	// Send message after ratchet
	fmt.Println()
	fmt.Println("--- Post-Ratchet Message ---")
	postRatchetMsg := "This message uses new hybrid keys!"
	fmt.Printf("Alice sends: \"%s\"\n", postRatchetMsg)
	msg, err := alice.Send([]byte(postRatchetMsg))
	if err != nil {
		fmt.Printf("Send failed: %v\n", err)
		return
	}
	pt, err := bob.Receive(msg)
	if err != nil {
		fmt.Printf("Receive failed: %v\n", err)
		return
	}
	fmt.Printf("Bob receives: \"%s\"\n", string(pt))

	fmt.Println()
	fmt.Println("=== Demo Complete ===")
}
