"""
One party of a scripted Dice52 session. It reads one JSON command per line
on stdin and answers each with one JSON line on stdout, so that
interop/run.py can run a session between two clients written in different
languages. The commands are described there.
"""

import json
import sys

from .handshake import (
    generate_kem_keypair,
    generate_identity,
    generate_x25519_keypair,
    sign_prekeys,
    initiator_handshake,
    responder_handshake,
)
from .kdf import derive_initial_keys, init_chain_keys
from .session import Session
from .types import (
    HandshakeMessage,
    Message,
    RatchetMessage,
    IdentityPublicKey,
    KoCommitMessage,
    KoRevealMessage,
)


class Peer:
    """One party: its long-term keys, then its session."""

    session = None

    def open(self, ss, peer_id, peer_ecdh):
        """Build the session from the handshake secret (Sections 7 and 8)."""
        rk, ko = derive_initial_keys(ss, self.psk)
        cks, ckr = init_chain_keys(rk, ko)
        if not self.initiator:
            cks, ckr = ckr, cks  # Responder's send = initiator's receive
        self.session = Session(
            session_id=self.session_id,
            rk=rk,
            ko=ko,
            cks=cks,
            ckr=ckr,
            kem_pub=self.kem_pub,
            kem_priv=self.kem_priv,
            id_pub=self.id_pub,
            id_priv=self.id_priv,
            peer_id=peer_id,
            is_initiator=self.initiator,
            ecdh_pub=self.ecdh_pub,
            ecdh_priv=self.ecdh_priv,
            peer_ecdh_pub=peer_ecdh,
        )

    def handle(self, r):
        """Run one command and return the fields of its answer."""
        cmd, s = r["cmd"], self.session

        def b(name):
            # A byte string travels as hex
            return bytes.fromhex(r[name])

        if s is None and cmd not in ("init", "handshake", "accept"):
            raise ValueError("no session yet")

        if cmd == "init":
            self.initiator = r["role"] == "initiator"
            self.session_id = r["session_id"]
            self.psk = b("psk")
            self.id_pub, self.id_priv = generate_identity()
            self.kem_pub, self.kem_priv = generate_kem_keypair()
            self.ecdh_pub, self.ecdh_priv = generate_x25519_keypair()
            sig = sign_prekeys(self.id_priv, self.kem_pub, self.ecdh_pub)
            return {
                "id": self.id_pub.to_bytes().hex(),
                "kem": self.kem_pub.hex(),
                "ecdh": self.ecdh_pub.hex(),
                "prekey_sig": sig.hex(),
            }

        if cmd == "handshake":
            peer_id = IdentityPublicKey.from_bytes(b("peer_id"))
            msg, ss, _ = initiator_handshake(
                b("kem"), b("ecdh"), b("prekey_sig"), peer_id, self.id_priv, self.id_pub
            )
            self.open(ss, peer_id, b("ecdh"))
            return {"kyber_ct": msg.kyber_ct.hex(), "ecdh_pub": msg.ecdh_pub.hex(), "sig": msg.sig.hex()}

        if cmd == "accept":
            peer_id = IdentityPublicKey.from_bytes(b("peer_id"))
            msg = HandshakeMessage(kyber_ct=b("kyber_ct"), ecdh_pub=b("ecdh_pub"), sig=b("sig"))
            ss = responder_handshake(
                msg, self.kem_priv, self.kem_pub, self.ecdh_priv, self.ecdh_pub, peer_id, self.id_pub
            )
            self.open(ss, peer_id, msg.ecdh_pub)
            return {}

        if cmd == "ko_start":
            return {"commit": s.ko_start_enhancement().commit_ct.hex()}

        if cmd == "ko_commit":
            return {"reveal": s.ko_process_commit(KoCommitMessage(commit_ct=b("commit"))).reveal_ct.hex()}

        if cmd == "ko_finalize":
            s.ko_finalize(KoRevealMessage(reveal_ct=b("reveal")))
            return {}

        if cmd == "send":
            m = s.send(b("plaintext"))
            return {"header": m.header, "body": m.body}

        if cmd == "receive":
            return {"plaintext": s.receive(Message(header=r["header"], body=r["body"])).hex()}

        if cmd == "ratchet_init":
            m = s.initiate_ratchet()
            return {"pub_key": m.pub_key.hex(), "ecdh_pub": m.ecdh_pub.hex(), "sig": m.sig.hex()}

        if cmd == "ratchet_respond":
            m = s.respond_ratchet(RatchetMessage(pub_key=b("pub_key"), ecdh_pub=b("ecdh_pub"), sig=b("sig")))
            return {"ct": m.ct.hex(), "ecdh_pub": m.ecdh_pub.hex(), "confirm": m.confirm.hex()}

        if cmd == "ratchet_finalize":
            s.finalize_ratchet(RatchetMessage(ct=b("ct"), ecdh_pub=b("ecdh_pub"), confirm=b("confirm")))
            return {}

        if cmd == "export_psk":
            return {"psk": s.export_resumption_psk().hex()}

        raise ValueError(f"unknown command {cmd!r}")


def main():
    peer = Peer()
    for line in sys.stdin:
        try:
            answer = peer.handle(json.loads(line))
        except Exception as e:
            # Whatever the other side sent, answer and go on
            answer = {"error": f"{type(e).__name__}: {e}"}
        print(json.dumps(answer), flush=True)


if __name__ == "__main__":
    main()
