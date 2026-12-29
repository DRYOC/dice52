//! One party of a scripted Dice52 session. It reads one JSON command per line
//! on stdin and answers each with one JSON line on stdout, so that
//! interop/run.py can run a session between two clients written in different
//! languages. The commands are described there.

use std::error::Error;
use std::io::{self, BufRead, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};

use dice52::{
    derive_initial_keys, generate_identity, generate_kem_keypair, generate_x25519_keypair,
    init_chain_keys, initiator_handshake, responder_handshake, sign_prekeys, HandshakeMessage,
    IdentityPrivateKey, IdentityPublicKey, KoCommitMessage, KoRevealMessage, Message,
    RatchetMessage, Session,
};
use pqcrypto_mlkem::mlkem768;
use pqcrypto_traits::kem::PublicKey as _;
use serde::Deserialize;
use serde_json::{json, Value};

/// The fields of every command; each command reads its own. Byte strings
/// travel as hex.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Request {
    cmd: String,
    role: String,
    session_id: u32,
    psk: String,
    peer_id: String,
    kem: String,
    ecdh: String,
    prekey_sig: String,
    kyber_ct: String,
    ecdh_pub: String,
    sig: String,
    commit: String,
    reveal: String,
    plaintext: String,
    header: String,
    body: String,
    pub_key: String,
    ct: String,
    confirm: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let digits: Option<Vec<u8>> = s.chars().map(|c| c.to_digit(16).map(|d| d as u8)).collect();
    match digits {
        Some(d) if d.len() % 2 == 0 => Ok(d.chunks(2).map(|p| p[0] << 4 | p[1]).collect()),
        _ => Err("invalid hex".into()),
    }
}

/// One party: its long-term keys, then its session
struct Peer {
    initiator: bool,
    session_id: u32,
    psk: Vec<u8>,
    id_pub: IdentityPublicKey,
    id_priv: IdentityPrivateKey,
    kem_pub: mlkem768::PublicKey,
    kem_priv: mlkem768::SecretKey,
    ecdh_pub: Vec<u8>,
    ecdh_priv: Vec<u8>,
    session: Option<Session>,
}

impl Peer {
    /// Builds the session from the handshake secret (Sections 7 and 8)
    fn open(
        &mut self,
        ss: &[u8],
        peer_id: IdentityPublicKey,
        peer_ecdh: Vec<u8>,
    ) -> Result<(), Box<dyn Error>> {
        // An empty PSK means none
        let (rk, ko) = derive_initial_keys(ss, Some(&self.psk))?;
        let (cks, ckr) = init_chain_keys(&rk, &ko);
        // Responder's send = initiator's receive
        let (cks, ckr) = if self.initiator {
            (cks, ckr)
        } else {
            (ckr, cks)
        };
        self.session = Some(Session::new_with_ecdh(
            self.session_id,
            rk,
            ko,
            cks,
            ckr,
            self.kem_pub,
            self.kem_priv,
            self.ecdh_pub.clone(),
            self.ecdh_priv.clone(),
            peer_ecdh,
            self.id_pub.clone(),
            self.id_priv.clone(),
            peer_id,
            self.initiator,
        ));
        Ok(())
    }

    fn session(&self) -> Result<&Session, Box<dyn Error>> {
        self.session.as_ref().ok_or("no session yet".into())
    }
}

fn handle(peer: &mut Option<Peer>, line: &[u8]) -> Result<Value, Box<dyn Error>> {
    let r: Request = serde_json::from_slice(line)?;
    if r.cmd == "init" {
        let (id_pub, id_priv) = generate_identity();
        let (kem_pub, kem_priv) = generate_kem_keypair();
        let (ecdh_pub, ecdh_priv) = generate_x25519_keypair();
        let prekey_sig = sign_prekeys(&id_priv, &kem_pub, &ecdh_pub);
        let reply = json!({
            "id": hex(&id_pub.to_bytes()),
            "kem": hex(kem_pub.as_bytes()),
            "ecdh": hex(&ecdh_pub),
            "prekey_sig": hex(&prekey_sig),
        });
        *peer = Some(Peer {
            initiator: r.role == "initiator",
            session_id: r.session_id,
            psk: unhex(&r.psk)?,
            id_pub,
            id_priv,
            kem_pub,
            kem_priv,
            ecdh_pub,
            ecdh_priv,
            session: None,
        });
        return Ok(reply);
    }

    let p = peer.as_mut().ok_or("no keys yet")?;
    Ok(match r.cmd.as_str() {
        "handshake" => {
            let peer_id = IdentityPublicKey::from_bytes(&unhex(&r.peer_id)?)?;
            let kem = mlkem768::PublicKey::from_bytes(&unhex(&r.kem)?)?;
            let ecdh = unhex(&r.ecdh)?;
            let (msg, ss, _) = initiator_handshake(
                &kem,
                &ecdh,
                &unhex(&r.prekey_sig)?,
                &peer_id,
                &p.id_priv,
                &p.id_pub,
            )?;
            p.open(&ss, peer_id, ecdh)?;
            json!({
                "kyber_ct": hex(&msg.kyber_ct),
                "ecdh_pub": hex(&msg.ecdh_pub),
                "sig": hex(&msg.sig),
            })
        }
        "accept" => {
            let peer_id = IdentityPublicKey::from_bytes(&unhex(&r.peer_id)?)?;
            let msg = HandshakeMessage {
                kyber_ct: unhex(&r.kyber_ct)?,
                ecdh_pub: unhex(&r.ecdh_pub)?,
                sig: unhex(&r.sig)?,
            };
            let ss = responder_handshake(
                &msg,
                &p.kem_priv,
                &p.kem_pub,
                &p.ecdh_priv,
                &p.ecdh_pub,
                &peer_id,
                &p.id_pub,
            )?;
            p.open(&ss, peer_id, msg.ecdh_pub)?;
            json!({})
        }
        "ko_start" => json!({"commit": hex(&p.session()?.ko_start_enhancement()?.commit_ct)}),
        "ko_commit" => {
            let commit = KoCommitMessage {
                commit_ct: unhex(&r.commit)?,
            };
            json!({"reveal": hex(&p.session()?.ko_process_commit(&commit)?.reveal_ct)})
        }
        "ko_finalize" => {
            p.session()?.ko_finalize(&KoRevealMessage {
                reveal_ct: unhex(&r.reveal)?,
            })?;
            json!({})
        }
        "send" => {
            let m = p.session()?.send(&unhex(&r.plaintext)?)?;
            json!({"header": m.header, "body": m.body})
        }
        "receive" => {
            let m = Message {
                header: r.header,
                body: r.body,
            };
            json!({"plaintext": hex(&p.session()?.receive(&m)?)})
        }
        "ratchet_init" => {
            let m = p.session()?.initiate_ratchet()?;
            json!({
                "pub_key": hex(&m.pub_key.unwrap_or_default()),
                "ecdh_pub": hex(&m.ecdh_pub.unwrap_or_default()),
                "sig": hex(&m.sig.unwrap_or_default()),
            })
        }
        "ratchet_respond" => {
            let m = p.session()?.respond_ratchet(&RatchetMessage {
                pub_key: Some(unhex(&r.pub_key)?),
                ecdh_pub: Some(unhex(&r.ecdh_pub)?),
                sig: Some(unhex(&r.sig)?),
                ct: None,
                confirm: None,
            })?;
            json!({
                "ct": hex(&m.ct.unwrap_or_default()),
                "ecdh_pub": hex(&m.ecdh_pub.unwrap_or_default()),
                "confirm": hex(&m.confirm.unwrap_or_default()),
            })
        }
        "ratchet_finalize" => {
            p.session()?.finalize_ratchet(&RatchetMessage {
                pub_key: None,
                ecdh_pub: Some(unhex(&r.ecdh_pub)?),
                sig: None,
                ct: Some(unhex(&r.ct)?),
                confirm: Some(unhex(&r.confirm)?),
            })?;
            json!({})
        }
        "export_psk" => json!({"psk": hex(&p.session()?.export_resumption_psk())}),
        cmd => return Err(format!("unknown command {cmd:?}").into()),
    })
}

fn main() {
    let mut peer = None;
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().split(b'\n').map_while(Result::ok) {
        // A panic in the library is one more error to report, not an exit
        let answer = catch_unwind(AssertUnwindSafe(|| handle(&mut peer, &line)))
            .unwrap_or_else(|_| Err("panic".into()))
            .unwrap_or_else(|e| json!({"error": e.to_string()}));
        if writeln!(out, "{answer}").is_err() || out.flush().is_err() {
            break;
        }
    }
}
