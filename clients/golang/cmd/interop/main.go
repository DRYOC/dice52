// Command interop is one party of a scripted Dice52 session. It reads one
// JSON command per line on stdin and answers each with one JSON line on
// stdout, so that interop/run.py can run a session between two clients
// written in different languages. The commands are described there.
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/dryoc/dice52/clients/golang/pkg/dice52"
)

// hexBytes is a byte string that travels as hex
type hexBytes []byte

func (h hexBytes) MarshalJSON() ([]byte, error) { return json.Marshal(hex.EncodeToString(h)) }

func (h *hexBytes) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	b, err := hex.DecodeString(s)
	*h = b
	return err
}

// request holds the fields of every command; each command reads its own
type request struct {
	Cmd       string   `json:"cmd"`
	Role      string   `json:"role"`
	SessionID uint32   `json:"session_id"`
	PSK       hexBytes `json:"psk"`
	PeerID    hexBytes `json:"peer_id"`
	KEM       hexBytes `json:"kem"`
	ECDH      hexBytes `json:"ecdh"`
	PrekeySig hexBytes `json:"prekey_sig"`
	KyberCT   hexBytes `json:"kyber_ct"`
	ECDHPub   hexBytes `json:"ecdh_pub"`
	Sig       hexBytes `json:"sig"`
	Commit    hexBytes `json:"commit"`
	Reveal    hexBytes `json:"reveal"`
	Plaintext hexBytes `json:"plaintext"`
	Header    string   `json:"header"`
	Body      string   `json:"body"`
	PubKey    hexBytes `json:"pub_key"`
	CT        hexBytes `json:"ct"`
	Confirm   hexBytes `json:"confirm"`
}

type reply map[string]any

// peer is one party: its long-term keys, then its session
type peer struct {
	initiator bool
	sessionID uint32
	psk       []byte
	idPub     *dice52.IdentityPublicKey
	idPriv    *dice52.IdentityPrivateKey
	kemPub    *mlkem768.PublicKey
	kemPriv   *mlkem768.PrivateKey
	ecdhPub   []byte
	ecdhPriv  []byte
	s         *dice52.Session
}

// open builds the session from the handshake secret (Sections 7 and 8)
func (p *peer) open(ss []byte, peerID *dice52.IdentityPublicKey, peerECDH []byte) error {
	rk, ko, err := dice52.DeriveInitialKeys(ss, p.psk)
	if err != nil {
		return err
	}
	cks, ckr := dice52.InitChainKeys(rk, ko)
	if !p.initiator {
		cks, ckr = ckr, cks // Responder's send = initiator's receive
	}
	p.s = &dice52.Session{
		SessionID: p.sessionID, RK: rk, Ko: ko, CKs: cks, CKr: ckr,
		KEMPub: p.kemPub, KEMPriv: p.kemPriv,
		ECDHPub: p.ecdhPub, ECDHPriv: p.ecdhPriv, PeerECDHPub: peerECDH,
		IDPriv: p.idPriv, IDPub: p.idPub, PeerID: peerID,
	}
	p.s.SetInitiator(p.initiator)
	return nil
}

func (p *peer) handle(r *request) (reply, error) {
	if p.s == nil && r.Cmd != "init" && r.Cmd != "handshake" && r.Cmd != "accept" {
		return nil, errors.New("no session yet")
	}
	switch r.Cmd {
	case "init":
		p.initiator, p.sessionID, p.psk = r.Role == "initiator", r.SessionID, r.PSK
		var err error
		if p.idPub, p.idPriv, err = dice52.GenerateIdentity(); err != nil {
			return nil, err
		}
		kemPub, kemPriv, err := mlkem768.Scheme().GenerateKeyPair()
		if err != nil {
			return nil, err
		}
		p.kemPub, p.kemPriv = kemPub.(*mlkem768.PublicKey), kemPriv.(*mlkem768.PrivateKey)
		if p.ecdhPub, p.ecdhPriv, err = dice52.GenerateX25519Keypair(); err != nil {
			return nil, err
		}
		sig, err := dice52.SignPrekeys(p.idPriv, p.kemPub, p.ecdhPub)
		if err != nil {
			return nil, err
		}
		kem, _ := p.kemPub.MarshalBinary()
		return reply{"id": hexBytes(p.idPub.Bytes()), "kem": hexBytes(kem), "ecdh": hexBytes(p.ecdhPub), "prekey_sig": hexBytes(sig)}, nil

	case "handshake":
		peerID, err := dice52.ParseIdentityPublicKey(r.PeerID)
		if err != nil {
			return nil, err
		}
		kem, err := mlkem768.Scheme().UnmarshalBinaryPublicKey(r.KEM)
		if err != nil {
			return nil, err
		}
		msg, ss, _, err := dice52.InitiatorHandshake(kem.(*mlkem768.PublicKey), r.ECDH, r.PrekeySig, peerID, p.idPriv, p.idPub)
		if err != nil {
			return nil, err
		}
		return reply{"kyber_ct": hexBytes(msg.KyberCT), "ecdh_pub": hexBytes(msg.ECDHPub), "sig": hexBytes(msg.Sig)}, p.open(ss, peerID, r.ECDH)

	case "accept":
		peerID, err := dice52.ParseIdentityPublicKey(r.PeerID)
		if err != nil {
			return nil, err
		}
		msg := &dice52.HandshakeMessage{KyberCT: r.KyberCT, ECDHPub: r.ECDHPub, Sig: r.Sig}
		ss, err := dice52.ResponderHandshake(msg, p.kemPriv, p.kemPub, p.ecdhPriv, p.ecdhPub, peerID, p.idPub)
		if err != nil {
			return nil, err
		}
		return reply{}, p.open(ss, peerID, r.ECDHPub)

	case "ko_start":
		m, err := p.s.KoStartEnhancement()
		if err != nil {
			return nil, err
		}
		return reply{"commit": hexBytes(m.CommitCT)}, nil

	case "ko_commit":
		m, err := p.s.KoProcessCommit(&dice52.KoCommitMessage{CommitCT: r.Commit})
		if err != nil {
			return nil, err
		}
		return reply{"reveal": hexBytes(m.RevealCT)}, nil

	case "ko_finalize":
		return reply{}, p.s.KoFinalize(&dice52.KoRevealMessage{RevealCT: r.Reveal})

	case "send":
		m, err := p.s.Send(r.Plaintext)
		if err != nil {
			return nil, err
		}
		return reply{"header": m.Header, "body": m.Body}, nil

	case "receive":
		pt, err := p.s.Receive(&dice52.Message{Header: r.Header, Body: r.Body})
		if err != nil {
			return nil, err
		}
		return reply{"plaintext": hexBytes(pt)}, nil

	case "ratchet_init":
		m, err := p.s.InitiateRatchet()
		if err != nil {
			return nil, err
		}
		return reply{"pub_key": hexBytes(m.PubKey), "ecdh_pub": hexBytes(m.ECDHPub), "sig": hexBytes(m.Sig)}, nil

	case "ratchet_respond":
		m, err := p.s.RespondRatchet(&dice52.RatchetMessage{PubKey: r.PubKey, ECDHPub: r.ECDHPub, Sig: r.Sig})
		if err != nil {
			return nil, err
		}
		return reply{"ct": hexBytes(m.CT), "ecdh_pub": hexBytes(m.ECDHPub), "confirm": hexBytes(m.Confirm)}, nil

	case "ratchet_finalize":
		return reply{}, p.s.FinalizeRatchet(&dice52.RatchetMessage{CT: r.CT, ECDHPub: r.ECDHPub, Confirm: r.Confirm})

	case "export_psk":
		return reply{"psk": hexBytes(p.s.ExportResumptionPSK())}, nil
	}
	return nil, fmt.Errorf("unknown command %q", r.Cmd)
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(nil, 1<<20)
	out := json.NewEncoder(os.Stdout)
	var p peer
	for in.Scan() {
		var r request
		err := json.Unmarshal(in.Bytes(), &r)
		var answer reply
		if err == nil {
			answer, err = p.handle(&r)
		}
		if err != nil {
			answer = reply{"error": err.Error()}
		}
		out.Encode(answer)
	}
}
