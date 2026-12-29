#!/usr/bin/env python3
"""Run Dice52 sessions between clients written in different languages.

usage: run.py NAME=COMMAND [NAME=COMMAND ...]

COMMAND starts a client's interop peer. For every ordered pair of clients
(initiator, responder), a client paired with itself included, this script
starts two peers and relays one whole session between them: handshake, Ko
enhancement, messages in both directions, a lost message, a tampered
message, and a ratchet offered by each party with a forged response.

A peer reads one JSON object per line on stdin and answers each with one
JSON object on a line of stdout, or with {"error": "..."}. Byte strings are
hex. "header" and "body" are the two strings of a Dice52 message as the
client's Send returns them.

  command           takes                                   returns
  init              role, session_id, psk                   id, kem, ecdh, prekey_sig
  handshake         peer_id, kem, ecdh, prekey_sig          kyber_ct, ecdh_pub, sig
  accept            peer_id, kyber_ct, ecdh_pub, sig
  ko_start                                                  commit
  ko_commit         commit                                  reveal
  ko_finalize       reveal
  send              plaintext                               header, body
  receive           header, body                            plaintext
  ratchet_init                                              pub_key, ecdh_pub, sig
  ratchet_respond   pub_key, ecdh_pub, sig                  ct, ecdh_pub, confirm
  ratchet_finalize  ct, ecdh_pub, confirm
  export_psk                                                psk

role is "initiator" or "responder". psk is 32 bytes, or empty for none.
id is the identity public key IK, kem and ecdh are the prekeys, and
"handshake" is the initiator's command, "accept" the responder's.
"""

import base64
import json
import os
import shlex
import signal
import subprocess
import sys

SESSION_ID = 0x52D1CE52
TIMEOUT = 120  # seconds for one session


class Rejected(Exception):
    """A peer answered a command with an error."""


class Peer:
    def __init__(self, command):
        self.proc = subprocess.Popen(
            shlex.split(command), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )

    def __call__(self, cmd, **fields):
        self.proc.stdin.write(json.dumps({"cmd": cmd, **fields}) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(f"{cmd}: the peer exited")
        reply = json.loads(line)
        if "error" in reply:
            raise Rejected(f"{cmd}: {reply['error']}")
        return reply

    def rejects(self, cmd, **fields):
        """The peer must answer with an error, and must not crash."""
        try:
            self(cmd, **fields)
        except Rejected:
            return
        raise RuntimeError(f"{cmd}: accepted what it must reject")

    def close(self):
        self.proc.kill()
        self.proc.wait()


def talk(sender, receiver, text):
    plaintext = text.encode().hex()
    got = receiver("receive", **sender("send", plaintext=plaintext))
    if got["plaintext"] != plaintext:
        raise RuntimeError(f"plaintext differs: {text!r}")


def session(a, b):
    """One session with a as the initiator and b as the responder."""
    psk = os.urandom(32).hex()
    alice = a("init", role="initiator", session_id=SESSION_ID, psk=psk)
    bob = b("init", role="responder", session_id=SESSION_ID, psk=psk)
    hello = a("handshake", peer_id=bob["id"], kem=bob["kem"], ecdh=bob["ecdh"], prekey_sig=bob["prekey_sig"])
    b("accept", peer_id=alice["id"], **hello)

    commit_a, commit_b = a("ko_start"), b("ko_start")
    reveal_a, reveal_b = a("ko_commit", **commit_b), b("ko_commit", **commit_a)
    a("ko_finalize", **reveal_b)
    b("ko_finalize", **reveal_a)

    talk(a, b, "first")
    talk(b, a, "and back")

    # A lost message is stepped over
    a("send", plaintext="00")
    talk(a, b, "after a lost message")

    # A tampered message is rejected and changes nothing
    msg = a("send", plaintext="aa55")
    body = bytearray(base64.b64decode(msg["body"]))
    body[-1] ^= 1
    b.rejects("receive", header=msg["header"], body=base64.b64encode(body).decode())
    if b("receive", **msg)["plaintext"] != "aa55":
        raise RuntimeError("plaintext differs after a tampered message")

    # A ratchet offered by each party in turn. A response with a forged
    # confirmation tag is rejected, and the genuine one still completes.
    for x, y in ((a, b), (b, a)):
        answer = y("ratchet_respond", **x("ratchet_init"))
        x.rejects("ratchet_finalize", **{**answer, "confirm": "00" * 32})
        x("ratchet_finalize", **answer)
        talk(x, y, "after a ratchet")
        talk(y, x, "and back")

    if a("export_psk") != b("export_psk"):
        raise RuntimeError("resumption PSK differs")


def main():
    clients = dict(arg.split("=", 1) for arg in sys.argv[1:])
    if not clients:
        sys.exit(__doc__)
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(RuntimeError("timed out")))
    failed = 0
    for initiator in clients:
        for responder in clients:
            a, b = Peer(clients[initiator]), Peer(clients[responder])
            signal.alarm(TIMEOUT)
            try:
                session(a, b)
                result = "ok"
            except KeyError as e:
                result, failed = f"FAIL: a reply lacks the field {e}", failed + 1
            except (Rejected, RuntimeError, ValueError, OSError) as e:
                result, failed = f"FAIL: {e}", failed + 1
            finally:
                signal.alarm(0)
                a.close()
                b.close()
            print(f"{initiator:>8} -> {responder:<8} {result}", flush=True)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
